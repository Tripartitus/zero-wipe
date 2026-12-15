/*
 * ZeroWipe 4.7 -- atomic on-disk store for bundled and downloaded threat lists.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.nio.charset.StandardCharsets

interface ThreatAssetSource {
    fun bytes(name: String): ByteArray
}

class AndroidThreatAssets(context: Context) : ThreatAssetSource {
    private val assets = context.applicationContext.assets
    override fun bytes(name: String): ByteArray =
        assets.open(name).use { it.readBytes() }
}

/**
 * Files:
 *   active/ + previous/          whole-snapshot atomic swap for CERT + Scam
 *   optional/ + optional_previous/  optional Phishing.Database copy
 *   staging/, optional_staging/  private temp folders
 * The bundled APK assets are the final fallback.
 */
class ThreatStore(
    val baseDir: File,
    private val assets: ThreatAssetSource,
) {
    constructor(context: Context) : this(
        File(context.applicationContext.filesDir, "threat_lists"),
        AndroidThreatAssets(context),
    )

    val activeDir = File(baseDir, "active")
    val previousDir = File(baseDir, "previous")
    val stagingDir = File(baseDir, "staging")
    val optionalDir = File(baseDir, "optional")
    val optionalPreviousDir = File(baseDir, "optional_previous")
    val optionalStagingDir = File(baseDir, "optional_staging")

    private val lock = Any()
    private val bundledLimits = PayloadLimits(minEntries = 1)

    fun bundledMeta(): ThreatSnapshotMeta {
        val raw = try {
            String(assets.bytes("threat_lists/bundled.json"), StandardCharsets.UTF_8)
        } catch (e: Exception) {
            throw ThreatException("Bundled threat-list metadata is missing.")
        }
        return ThreatManifest.parseBundled(raw)
    }

    fun loadIndex(): ThreatIndex {
        val bundled = bundledMeta()
        val active = runCatching { loadDirSnapshot(activeDir, bundled, SnapshotOrigin.ACTIVE) }.getOrNull()
        val previous = if (active == null) {
            runCatching { loadDirSnapshot(previousDir, bundled, SnapshotOrigin.PREVIOUS) }.getOrNull()
        } else {
            null
        }
        val base = active ?: previous ?: loadBundledSnapshot(bundled)
        val optional = runCatching { loadOptional(optionalDir) }.getOrNull()
            ?: runCatching { loadOptional(optionalPreviousDir) }.getOrNull()
        if (optional == null) return base
        return ThreatIndex.fromLoaded(
            lists = base.lists + optional.lists,
            tldSet = base.tlds() + optional.tlds,
            version = base.version,
            origin = base.origin,
            generatedAt = base.generatedAt,
            bundledDate = base.bundledDate,
            activeMeta = base.activeMeta,
            phishingMeta = optional.phishingMeta,
        )
    }

    internal fun activeVersion(): Int? {
        val bundled = runCatching { bundledMeta() }.getOrNull() ?: return null
        val fromActive = runCatching { readSnapshotMeta(activeDir) }.getOrNull()
            ?.takeIf { it.version >= bundled.version && it.byId(ThreatLists.CERT_POLSKA) != null && it.byId(ThreatLists.SCAM_BLOCKLIST) != null }
        if (fromActive != null) return fromActive.version
        val fromPrevious = runCatching { readSnapshotMeta(previousDir) }.getOrNull()
            ?.takeIf { it.version >= bundled.version && it.byId(ThreatLists.CERT_POLSKA) != null && it.byId(ThreatLists.SCAM_BLOCKLIST) != null }
        return fromPrevious?.version ?: bundled.version
    }

    internal fun optionalVersion(): Int? {
        return runCatching { readOptionalMeta(optionalDir) }.getOrNull()?.version
            ?: runCatching { readOptionalMeta(optionalPreviousDir) }.getOrNull()?.version
    }

    fun prepareStaging(): File {
        synchronized(lock) {
            deleteRecursively(stagingDir)
            if (!stagingDir.mkdirs()) {
                throw ThreatException("Could not create the list staging folder.")
            }
            return stagingDir
        }
    }

    fun cleanupStaging() {
        synchronized(lock) {
            deleteRecursively(stagingDir)
            deleteRecursively(optionalStagingDir)
        }
    }

    /** Writes the verified snapshot and atomically swaps it in with rollback. */
    fun promoteStaging(snapshot: ThreatSnapshotMeta) {
        synchronized(lock) {
            if (!stagingDir.isDirectory) throw ThreatException("No staged list is ready.")
            writeSnapshotMeta(stagingDir, snapshot)
            deleteRecursively(previousDir)
            val hadActive = activeDir.exists()
            if (hadActive && !activeDir.renameTo(previousDir)) {
                throw ThreatException("Could not rotate the active lists.")
            }
            if (!stagingDir.renameTo(activeDir)) {
                if (hadActive && !activeDir.exists() && previousDir.exists()) {
                    runCatching { previousDir.renameTo(activeDir) }
                }
                throw ThreatException("Could not activate updated lists.")
            }
        }
    }

    fun prepareOptionalStaging(): File {
        synchronized(lock) {
            deleteRecursively(optionalStagingDir)
            if (!optionalStagingDir.mkdirs()) {
                throw ThreatException("Could not create the optional list staging folder.")
            }
            return optionalStagingDir
        }
    }

    fun promoteOptionalStaging(meta: ThreatListMeta, version: Int) {
        synchronized(lock) {
            if (!optionalStagingDir.isDirectory) {
                throw ThreatException("No staged optional list is ready.")
            }
            writeOptionalMeta(optionalStagingDir, meta, version)
            deleteRecursively(optionalPreviousDir)
            val hadCurrent = optionalDir.exists()
            if (hadCurrent && !optionalDir.renameTo(optionalPreviousDir)) {
                throw ThreatException("Could not rotate the downloaded Phishing.Database copy.")
            }
            if (!optionalStagingDir.renameTo(optionalDir)) {
                if (hadCurrent && !optionalDir.exists() && optionalPreviousDir.exists()) {
                    runCatching { optionalPreviousDir.renameTo(optionalDir) }
                }
                throw ThreatException("Could not activate the downloaded Phishing.Database copy.")
            }
        }
    }

    fun removeOptional() {
        synchronized(lock) {
            deleteRecursively(optionalDir)
            deleteRecursively(optionalPreviousDir)
        }
    }

    private data class Loaded(
        val lists: List<ThreatListIndex>,
        val tlds: Set<String>,
        val version: Int,
        val origin: SnapshotOrigin,
        val generatedAt: String?,
        val bundledDate: String?,
        val activeMeta: List<ThreatListMeta>,
        val phishingMeta: ThreatListMeta?,
    ) {
        fun tlds(): Set<String> = tlds
    }

    private fun loadDirSnapshot(
        dir: File,
        bundled: ThreatSnapshotMeta,
        origin: SnapshotOrigin,
    ): ThreatIndex? {
        val meta = readSnapshotMeta(dir) ?: return null
        if (meta.version < bundled.version) return null
        val lists = ArrayList<ThreatListIndex>()
        val tlds = HashSet<String>()
        for (definition in ThreatLists.BUNDLED) {
            val listMeta = meta.byId(definition.id) ?: return null
            validateMetaForDefinition(listMeta, definition)
            val file = File(dir, "${definition.id}.txt.gz")
            if (!file.isFile()) return null
            if (file.length() != listMeta.compressedBytes) return null
            if (!ThreatPayload.sha256(file).equals(listMeta.sha256, ignoreCase = true)) return null
            val parsed = ThreatPayload.parseGzipStream(
                FileInputStream(file),
                bundledLimits,
                previousEntries = null,
            )
            if (parsed.entries != listMeta.entries) return null
            if (parsed.uncompressedBytes != listMeta.uncompressedBytes) return null
            lists.add(ThreatListIndex(definition, parsed.hashes, listMeta))
            tlds.addAll(parsed.tlds)
        }
        val index = ThreatIndex.fromLoaded(
            lists = lists,
            tldSet = tlds,
            version = meta.version,
            origin = origin,
            generatedAt = meta.generatedAt,
            bundledDate = bundled.bundledDate,
            activeMeta = meta.lists,
            phishingMeta = null,
        )
        return index
    }

    private fun loadBundledSnapshot(bundled: ThreatSnapshotMeta): ThreatIndex {
        val lists = ArrayList<ThreatListIndex>()
        val tlds = HashSet<String>()
        for (definition in ThreatLists.BUNDLED) {
            val meta = bundled.byId(definition.id)
                ?: throw ThreatException("Bundled list is missing: ${definition.displayName}")
            val bytes = assets.bytes("threat_lists/${definition.id}.txt.gz.bin")
            if (bytes.size.toLong() != meta.compressedBytes) {
                throw ThreatException("Bundled list size is wrong.")
            }
            if (!ThreatPayload.sha256(bytes).equals(meta.sha256, ignoreCase = true)) {
                throw ThreatException("Bundled list hash is wrong.")
            }
            val parsed = ThreatPayload.parseGzipBytes(bytes, bundledLimits, previousEntries = null)
            if (parsed.entries != meta.entries || parsed.uncompressedBytes != meta.uncompressedBytes) {
                throw ThreatException("Bundled list metadata is wrong.")
            }
            lists.add(ThreatListIndex(definition, parsed.hashes, meta))
            tlds.addAll(parsed.tlds)
        }
        return ThreatIndex.fromLoaded(
            lists = lists,
            tldSet = tlds,
            version = bundled.version,
            origin = SnapshotOrigin.BUNDLED,
            generatedAt = bundled.generatedAt,
            bundledDate = bundled.bundledDate,
            activeMeta = bundled.lists,
            phishingMeta = null,
        )
    }

    private fun loadOptional(dir: File): Loaded? {
        val doc = readOptionalMeta(dir) ?: return null
        val meta = doc.meta
        val definition = ThreatLists.PHISHING
        validateMetaForDefinition(meta, definition)
        ThreatSources.requireAllowedHttps(meta.url ?: return null)
        val file = File(dir, "${definition.id}.txt.gz")
        if (!file.isFile()) return null
        if (file.length() != meta.compressedBytes) return null
        if (!ThreatPayload.sha256(file).equals(meta.sha256, ignoreCase = true)) return null
        val parsed = ThreatPayload.parseGzipStream(
            FileInputStream(file),
            bundledLimits,
            previousEntries = null,
        )
        if (parsed.entries != meta.entries) return null
        if (parsed.uncompressedBytes != meta.uncompressedBytes) return null
        val index = ThreatListIndex(definition, parsed.hashes, meta)
        return Loaded(
            lists = listOf(index),
            tlds = parsed.tlds,
            version = doc.version,
            origin = SnapshotOrigin.OPTIONAL,
            generatedAt = null,
            bundledDate = null,
            activeMeta = emptyList(),
            phishingMeta = meta,
        )
    }

    private fun validateMetaForDefinition(meta: ThreatListMeta, definition: ThreatListDef) {
        if (meta.id != definition.id || meta.name != definition.displayName ||
            meta.reason != definition.reason
        ) {
            throw ThreatException("List metadata does not match ${definition.displayName}.")
        }
    }

    internal fun readSnapshotMeta(dir: File): ThreatSnapshotMeta? {
        val file = File(dir, "meta.json")
        if (!file.isFile) return null
        val obj = try {
            JSONObject(String(file.readBytes(), StandardCharsets.UTF_8))
        } catch (e: Exception) {
            return null
        }
        if (obj.optInt("schema", -1) != 1) return null
        val version = obj.optInt("version", 0)
        if (version <= 0) return null
        val generatedAt = obj.optString("generatedAt", "")
        val arrays = obj.optJSONArray("lists") ?: return null
        val metas = ArrayList<ThreatListMeta>()
        for (i in 0 until arrays.length()) {
            val item = arrays.optJSONObject(i) ?: return null
            metas.add(ThreatManifest.parseMeta(item, requireUrl = true))
        }
        return ThreatSnapshotMeta(version, generatedAt, null, metas)
    }

    private fun writeSnapshotMeta(dir: File, snapshot: ThreatSnapshotMeta) {
        val obj = JSONObject().apply {
            put("schema", 1)
            put("version", snapshot.version)
            put("generatedAt", snapshot.generatedAt)
            val arrays = JSONArray()
            snapshot.lists.forEach { arrays.put(metaToJson(it)) }
            put("lists", arrays)
        }
        writeAtomic(File(dir, "meta.json"), obj.toString().toByteArray(StandardCharsets.UTF_8))
    }

    private data class OptionalDoc(val version: Int, val meta: ThreatListMeta)

    private fun readOptionalMeta(dir: File): OptionalDoc? {
        val file = File(dir, "phishing_meta.json")
        if (!file.isFile) return null
        val obj = try {
            JSONObject(String(file.readBytes(), StandardCharsets.UTF_8))
        } catch (e: Exception) {
            return null
        }
        val version = obj.optInt("version", 0)
        if (version <= 0) return null
        val item = obj.optJSONObject("list") ?: return null
        val meta = ThreatManifest.parseMeta(item, requireUrl = true)
        if (meta.id != ThreatLists.PHISHING_DATABASE) return null
        return OptionalDoc(version, meta)
    }

    private fun writeOptionalMeta(dir: File, meta: ThreatListMeta, version: Int) {
        val obj = JSONObject().apply {
            put("version", version)
            put("list", metaToJson(meta))
        }
        writeAtomic(File(dir, "phishing_meta.json"), obj.toString().toByteArray(StandardCharsets.UTF_8))
    }

    private fun metaToJson(meta: ThreatListMeta): JSONObject = JSONObject().apply {
        put("id", meta.id)
        put("name", meta.name)
        put("reason", meta.reason)
        put("date", meta.date)
        put("sourceUrl", meta.sourceUrl)
        if (meta.url == null) put("url", JSONObject.NULL) else put("url", meta.url)
        put("compressedBytes", meta.compressedBytes)
        put("uncompressedBytes", meta.uncompressedBytes)
        put("entries", meta.entries)
        put("sha256", meta.sha256)
        put("licence", meta.licence)
    }

    private fun writeAtomic(target: File, bytes: ByteArray) {
        val temp = File(target.parentFile, "${target.name}.tmp")
        temp.writeBytes(bytes)
        if (target.exists()) target.delete()
        if (!temp.renameTo(target)) {
            temp.copyTo(target, overwrite = true)
            temp.delete()
        }
    }

    internal fun deleteRecursively(file: File): Boolean {
        if (!file.exists()) return true
        if (file.isDirectory) {
            file.listFiles()?.forEach { child -> deleteRecursively(child) }
        }
        return file.delete()
    }
}

/*
 * ZeroWipe 4.7 -- signed manifest update flow and optional Phishing.Database.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.io.File

data class ThreatUpdateOutcome(
    val ok: Boolean,
    val updated: Int,
    val message: String,
)

class ThreatUpdater(
    @Suppress("unused") private val context: Context,
    private val fetcher: ThreatFetcher = HttpThreatFetcher(),
    private val repository: ThreatRepository = ThreatRepository.get(context),
    private val statuses: ThreatStatusStore? = ThreatStatusStore(context),
    private val now: () -> Long = { System.currentTimeMillis() },
    private val publicKey: ByteArray = Ed25519.hex(ThreatManifest.PUBLIC_KEY_HEX)!!,
) {
    private val store: ThreatStore get() = repository.store()

    fun fetchManifest(): ThreatSnapshotMeta {
        val cap = ThreatLimits.MAX_MANIFEST_BYTES.toLong()
        fetcher.open(ThreatSources.MANIFEST_URL, cap).use { response ->
            if (response.code != 200) throw ThreatException("HTTP ${response.code} from update server.")
            if (response.contentLength > cap) {
                throw ThreatException("Manifest size cap exceeded.")
            }
            val bytes = ThreatHttpSupport.readAllLimited(response.stream, cap)
            return ThreatManifest.parseAndVerify(bytes, publicKey)
        }
    }

    /**
     * Updates only CERT Polska and Scam Blocklist. Phishing.Database is never
     * touched here, so auto-update can never download it.
     */
    suspend fun updateBundled(
        onProgress: suspend (String, Int, Int) -> Unit = { _, _, _ -> },
    ): ThreatUpdateOutcome = withContext(Dispatchers.IO) {
        updateBundledCore(onProgress)
    }

    internal fun updateBundledBlocking(): ThreatUpdateOutcome =
        runBlocking(Dispatchers.IO) { updateBundledCore { _, _, _ -> } }

    private suspend fun updateBundledCore(
        onProgress: suspend (String, Int, Int) -> Unit,
    ): ThreatUpdateOutcome {
        val at = now()
        try {
            onProgress("Manifest", 0, 3)
            val manifest = fetchManifest()
            val before = repository.index()
            if (manifest.version < before.version) {
                throw ThreatException(
                    "Update manifest is older than the installed lists (${manifest.version} < ${before.version})."
                )
            }
            val bundled = store.bundledMeta()
            val previousEntries = ThreatLists.BUNDLED.associate { definition ->
                definition.id to (
                    before.activeMeta.firstOrNull { it.id == definition.id }?.entries
                        ?: bundled.byId(definition.id)?.entries
                    )
            }
            val staging = store.prepareStaging()
            val metas = ArrayList<ThreatListMeta>()
            ThreatLists.BUNDLED.forEachIndexed { index, definition ->
                val meta = manifest.byId(definition.id)
                    ?: throw ThreatException("Manifest is missing ${definition.displayName}.")
                onProgress(definition.displayName, index, 3)
                val target = File(staging, "${definition.id}.txt.gz")
                ThreatPayload.downloadAndValidate(
                    fetcher = fetcher,
                    meta = meta,
                    target = target,
                    limits = PayloadLimits(minEntries = ThreatLimits.MIN_UPDATE_ENTRIES),
                    previousEntries = previousEntries[definition.id],
                )
                metas.add(meta)
            }
            onProgress("Activate lists", 3, 3)
            store.promoteStaging(
                ThreatSnapshotMeta(
                    version = manifest.version,
                    generatedAt = manifest.generatedAt,
                    lists = metas,
                )
            )
            repository.refresh()
            val loaded = repository.index()
            if (loaded.origin != SnapshotOrigin.ACTIVE || loaded.version != manifest.version) {
                throw ThreatException("Updated lists did not verify after activation.")
            }
            for (definition in ThreatLists.BUNDLED) {
                statuses?.record(
                    definition.id,
                    true,
                    "Updated to ${manifest.version}.",
                    at,
                )
            }
            return ThreatUpdateOutcome(
                ok = true,
                updated = metas.size,
                message = "Updated CERT Polska and Scam Blocklist.",
            )
        } catch (e: Exception) {
            store.cleanupStaging()
            val message = friendly(e)
            for (definition in ThreatLists.BUNDLED) {
                statuses?.record(definition.id, false, message, at)
            }
            return ThreatUpdateOutcome(false, 0, message)
        }
    }

    /**
     * Optional manual Phishing.Database download. This method is only called
     * from the Settings download button, never from the periodic worker.
     */
    suspend fun downloadPhishing(
        onProgress: suspend (String, Int, Int) -> Unit = { _, _, _ -> },
    ): ThreatUpdateOutcome = withContext(Dispatchers.IO) {
        downloadPhishingCore(onProgress)
    }

    internal fun downloadPhishingBlocking(): ThreatUpdateOutcome =
        runBlocking(Dispatchers.IO) { downloadPhishingCore { _, _, _ -> } }

    private suspend fun downloadPhishingCore(
        onProgress: suspend (String, Int, Int) -> Unit,
    ): ThreatUpdateOutcome {
        val at = now()
        try {
            onProgress("Manifest", 0, 3)
            val manifest = fetchManifest()
            val definition = ThreatLists.PHISHING
            val meta = manifest.byId(definition.id)
                ?: throw ThreatException("The update manifest does not list Phishing.Database.")
            val installed = maxOf(
                repository.index().version,
                store.optionalVersion() ?: 0,
            )
            if (manifest.version < installed) {
                throw ThreatException(
                    "Update manifest is older than the installed lists (${manifest.version} < $installed)."
                )
            }
            val previousEntries = repository.index().phishingMeta?.entries
            val staging = store.prepareOptionalStaging()
            onProgress(definition.displayName, 1, 3)
            val target = File(staging, "${definition.id}.txt.gz")
            ThreatPayload.downloadAndValidate(
                fetcher = fetcher,
                meta = meta,
                target = target,
                limits = PayloadLimits(minEntries = ThreatLimits.MIN_UPDATE_ENTRIES),
                previousEntries = previousEntries,
            )
            onProgress("Activate Phishing.Database", 2, 3)
            store.promoteOptionalStaging(meta, manifest.version)
            repository.refresh()
            val loaded = repository.index()
            if (loaded.phishingMeta?.sha256 != meta.sha256) {
                throw ThreatException("Phishing.Database did not verify after activation.")
            }
            statuses?.record(
                definition.id,
                true,
                "Downloaded ${meta.entries} entries (${meta.date}).",
                at,
            )
            return ThreatUpdateOutcome(
                ok = true,
                updated = 1,
                message = "Phishing.Database downloaded.",
            )
        } catch (e: Exception) {
            store.cleanupStaging()
            val message = friendly(e)
            statuses?.record(ThreatLists.PHISHING_DATABASE, false, message, at)
            return ThreatUpdateOutcome(false, 0, message)
        }
    }

    fun removePhishing() {
        store.removeOptional()
        repository.refresh()
        statuses?.record(
            ThreatLists.PHISHING_DATABASE,
            true,
            "Downloaded copy removed. ZeroWipe uses the bundled lists only for this list.",
            now(),
        )
    }

    private fun friendly(e: Exception): String =
        when (e) {
            is ThreatException -> e.message ?: "Update failed."
            else -> e.message ?: "Update failed."
        }
}

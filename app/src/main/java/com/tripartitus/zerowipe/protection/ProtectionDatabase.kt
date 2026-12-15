/*
 * ZeroWipe 4.7 -- threat-list integration and real-time link checks.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/**
 * One local database for the threat lists, the last report, the allow list and
 * the signing reputation. It never stores a downloaded list in the APK.
 */
class ProtectionDatabase private constructor(
    context: Context,
    name: String,
    private val loadStarter: Boolean,
) : SQLiteOpenHelper(context.applicationContext, name, null, VERSION) {

    private val appContext = context.applicationContext

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            "CREATE TABLE domains (" +
                "domain TEXT PRIMARY KEY, token TEXT, source TEXT NOT NULL, added INTEGER NOT NULL)"
        )
        db.execSQL("CREATE INDEX idx_domains_token ON domains(token)")
        db.execSQL(
            "CREATE TABLE packages (" +
                "package TEXT PRIMARY KEY, source TEXT NOT NULL, added INTEGER NOT NULL)"
        )
        db.execSQL("CREATE TABLE known_hashes (hash TEXT PRIMARY KEY, source TEXT NOT NULL)")
        db.execSQL("CREATE TABLE allowlist (package TEXT PRIMARY KEY, added INTEGER NOT NULL)")
        db.execSQL(
            "CREATE TABLE reputation (" +
                "package TEXT PRIMARY KEY, cert_sha256 TEXT, apk_sha256 TEXT, " +
                "first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL)"
        )
        db.execSQL(
            "CREATE TABLE reports (" +
                "id INTEGER PRIMARY KEY AUTOINCREMENT, created INTEGER NOT NULL, " +
                "deep INTEGER NOT NULL, json TEXT NOT NULL)"
        )
        db.execSQL(
            "CREATE TABLE list_sources (" +
                "id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, " +
                "licence TEXT NOT NULL, status TEXT NOT NULL, error TEXT, " +
                "bytes INTEGER NOT NULL, sha256 TEXT, entries INTEGER NOT NULL, " +
                "fetched_at INTEGER)"
        )
        db.execSQL("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        if (loadStarter) loadStarter(db)
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        db.execSQL("DROP TABLE IF EXISTS domains")
        db.execSQL("DROP TABLE IF EXISTS packages")
        db.execSQL("DROP TABLE IF EXISTS known_hashes")
        db.execSQL("DROP TABLE IF EXISTS allowlist")
        db.execSQL("DROP TABLE IF EXISTS reputation")
        db.execSQL("DROP TABLE IF EXISTS reports")
        db.execSQL("DROP TABLE IF EXISTS list_sources")
        db.execSQL("DROP TABLE IF EXISTS meta")
        onCreate(db)
    }

    fun mergeDomains(domains: Collection<String>, source: String, now: Long): Int =
        mergeDomains(writableDatabase, domains, source, now)

    fun mergePackages(packages: Collection<String>, source: String, now: Long): Int =
        mergePackages(writableDatabase, packages, source, now)

    fun mergeHashes(hashes: Collection<String>, source: String): Int {
        if (hashes.isEmpty()) return 0
        val db = writableDatabase
        var inserted = 0
        db.beginTransaction()
        try {
            val stmt = db.compileStatement(
                "INSERT OR IGNORE INTO known_hashes(hash, source) VALUES(?,?)"
            )
            try {
                for (hash in hashes) {
                    stmt.clearBindings()
                    stmt.bindString(1, hash)
                    stmt.bindString(2, source)
                    if (stmt.executeInsert() != -1L) inserted++
                }
            } finally {
                stmt.close()
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return inserted
    }

    fun domainCount(): Int = count("domains")

    fun packageCount(): Int = count("packages")

    fun isKnownDomain(domain: String): Boolean =
        exists("SELECT 1 FROM domains WHERE domain = ? LIMIT 1", domain)

    fun isKnownPackage(packageName: String): Boolean =
        exists("SELECT 1 FROM packages WHERE package = ? LIMIT 1", packageName)

    fun adwareToken(token: String): String? = firstString(
        "SELECT domain FROM domains WHERE token = ? " +
            "AND source = 'starter' LIMIT 1",
        token,
    )

    // The old runtime phishing feeds were retired in 4.7. Threat-list matches
    // now come from ThreatRepository and the signed lists, not from this table.
    fun phishingToken(@Suppress("UNUSED_PARAMETER") token: String): String? = null

    fun knownHash(hash: String): String? = firstString(
        "SELECT source FROM known_hashes WHERE hash = ? LIMIT 1",
        hash,
    )

    fun addAllowed(key: String) {
        val values = ContentValues().apply {
            put("package", key)
            put("added", System.currentTimeMillis())
        }
        writableDatabase.insertWithOnConflict(
            "allowlist", null, values, SQLiteDatabase.CONFLICT_IGNORE
        )
    }

    fun removeAllowed(key: String) {
        writableDatabase.delete("allowlist", "package = ?", arrayOf(key))
    }

    fun isAllowed(key: String): Boolean =
        exists("SELECT 1 FROM allowlist WHERE package = ? LIMIT 1", key)

    fun allowedPackages(): Set<String> {
        val out = LinkedHashSet<String>()
        readableDatabase.rawQuery("SELECT package FROM allowlist", null).use { cursor ->
            while (cursor.moveToNext()) out.add(cursor.getString(0))
        }
        return out
    }

    fun allowedCount(): Int = count("allowlist")

    fun clearAllowed() {
        writableDatabase.delete("allowlist", null, null)
    }

    fun getReputation(packageName: String): Reputation? {
        readableDatabase.rawQuery(
            "SELECT package, cert_sha256, apk_sha256, first_seen, last_seen " +
                "FROM reputation WHERE package = ? LIMIT 1",
            arrayOf(packageName),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return Reputation(
                packageName = cursor.getString(0),
                certSha256 = if (cursor.isNull(1)) null else cursor.getString(1),
                apkSha256 = if (cursor.isNull(2)) null else cursor.getString(2),
                firstSeen = cursor.getLong(3),
                lastSeen = cursor.getLong(4),
            )
        }
    }

    fun saveReputation(packageName: String, cert: String?, apk: String?, now: Long) {
        val existing = getReputation(packageName)
        val values = ContentValues().apply {
            put("package", packageName)
            if (cert == null) putNull("cert_sha256") else put("cert_sha256", cert)
            if (apk == null) putNull("apk_sha256") else put("apk_sha256", apk)
            put("first_seen", existing?.firstSeen ?: now)
            put("last_seen", now)
        }
        writableDatabase.insertWithOnConflict(
            "reputation", null, values, SQLiteDatabase.CONFLICT_REPLACE
        )
    }

    fun saveReport(report: ScanReport): Long {
        val values = ContentValues().apply {
            put("created", report.created)
            put("deep", if (report.deep) 1 else 0)
            put("json", report.toJson())
        }
        return writableDatabase.insert("reports", null, values)
    }

    fun lastReport(): ScanReport? = reportQuery(
        "SELECT id, json FROM reports ORDER BY id DESC LIMIT 1"
    )

    fun report(id: Long): ScanReport? = reportQuery(
        "SELECT id, json FROM reports WHERE id = ? LIMIT 1",
        id.toString(),
    )

    fun updateSource(status: SourceStatus) {
        val values = ContentValues().apply {
            put("id", status.id)
            put("name", status.name)
            put("url", status.url)
            put("licence", status.licence)
            put("status", status.status)
            if (status.error == null) putNull("error") else put("error", status.error)
            put("bytes", status.bytes)
            if (status.sha256 == null) putNull("sha256") else put("sha256", status.sha256)
            put("entries", status.entries)
            if (status.fetchedAt == null) putNull("fetched_at") else put("fetched_at", status.fetchedAt)
        }
        writableDatabase.insertWithOnConflict(
            "list_sources", null, values, SQLiteDatabase.CONFLICT_REPLACE
        )
    }

    fun sources(): List<SourceStatus> {
        val out = ArrayList<SourceStatus>()
        readableDatabase.rawQuery(
            "SELECT id, name, url, licence, status, error, bytes, sha256, entries, fetched_at " +
                "FROM list_sources",
            null,
        ).use { cursor ->
            while (cursor.moveToNext()) {
                out.add(
                    SourceStatus(
                        id = cursor.getString(0),
                        name = cursor.getString(1),
                        url = cursor.getString(2),
                        licence = cursor.getString(3),
                        status = cursor.getString(4),
                        error = if (cursor.isNull(5)) null else cursor.getString(5),
                        bytes = cursor.getLong(6),
                        sha256 = if (cursor.isNull(7)) null else cursor.getString(7),
                        entries = cursor.getInt(8),
                        fetchedAt = if (cursor.isNull(9)) null else cursor.getLong(9),
                    )
                )
            }
        }
        return out
    }

    fun lastUpdate(): Long? {
        readableDatabase.rawQuery(
            "SELECT MAX(fetched_at) FROM list_sources WHERE status = 'ok'",
            null,
        ).use { cursor ->
            if (cursor.moveToFirst() && !cursor.isNull(0)) return cursor.getLong(0)
        }
        return null
    }

    fun sampleDomains(limit: Int): List<String> {
        val out = ArrayList<String>()
        readableDatabase.rawQuery(
            "SELECT domain FROM domains WHERE source = 'starter' ORDER BY RANDOM() LIMIT ?",
            arrayOf(limit.toString()),
        ).use { cursor ->
            while (cursor.moveToNext()) out.add(cursor.getString(0))
        }
        return out
    }

    fun starterLoaded(): Boolean = getMeta("starter_loaded") == "1"

    fun setMeta(key: String, value: String) {
        val values = ContentValues().apply {
            put("key", key)
            put("value", value)
        }
        writableDatabase.insertWithOnConflict(
            "meta", null, values, SQLiteDatabase.CONFLICT_REPLACE
        )
    }

    fun getMeta(key: String): String? {
        readableDatabase.rawQuery(
            "SELECT value FROM meta WHERE key = ? LIMIT 1",
            arrayOf(key),
        ).use { cursor ->
            if (cursor.moveToFirst()) return cursor.getString(0)
        }
        return null
    }

    fun clearAllForTest() {
        val db = writableDatabase
        db.beginTransaction()
        try {
            listOf(
                "domains", "packages", "known_hashes", "allowlist",
                "reputation", "reports", "list_sources", "meta",
            ).forEach { db.delete(it, null, null) }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    private fun mergeDomains(
        db: SQLiteDatabase,
        domains: Collection<String>,
        source: String,
        now: Long,
    ): Int {
        if (domains.isEmpty()) return 0
        var inserted = 0
        db.beginTransaction()
        try {
            val stmt = db.compileStatement(
                "INSERT OR IGNORE INTO domains(domain, token, source, added) VALUES(?,?,?,?)"
            )
            try {
                for (domain in domains) {
                    stmt.clearBindings()
                    stmt.bindString(1, domain)
                    val token = ListParser.token(domain)
                    if (token == null) stmt.bindNull(2) else stmt.bindString(2, token)
                    stmt.bindString(3, source)
                    stmt.bindLong(4, now)
                    if (stmt.executeInsert() != -1L) inserted++
                }
            } finally {
                stmt.close()
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return inserted
    }

    private fun mergePackages(
        db: SQLiteDatabase,
        packages: Collection<String>,
        source: String,
        now: Long,
    ): Int {
        if (packages.isEmpty()) return 0
        var inserted = 0
        db.beginTransaction()
        try {
            val stmt = db.compileStatement(
                "INSERT OR IGNORE INTO packages(package, source, added) VALUES(?,?,?)"
            )
            try {
                for (packageName in packages) {
                    stmt.clearBindings()
                    stmt.bindString(1, packageName)
                    stmt.bindString(2, source)
                    stmt.bindLong(3, now)
                    if (stmt.executeInsert() != -1L) inserted++
                }
            } finally {
                stmt.close()
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return inserted
    }

    private fun loadStarter(db: SQLiteDatabase) {
        val parsed = try {
            appContext.assets.open("starter_blocklist.txt").bufferedReader(Charsets.UTF_8).use { reader ->
                ListParser.parse(reader.readLines().asSequence())
            }
        } catch (e: Exception) {
            ListParser.ParsedList(emptySet(), emptySet())
        }
        val now = System.currentTimeMillis()
        mergeDomains(db, parsed.domains, "starter", now)
        mergePackages(db, parsed.packages, "starter", now)
        db.execSQL("INSERT OR REPLACE INTO meta(key, value) VALUES('starter_loaded', '1')")
    }

    private fun count(table: String): Int {
        readableDatabase.rawQuery("SELECT COUNT(*) FROM $table", null).use { cursor ->
            if (cursor.moveToFirst()) return cursor.getInt(0)
        }
        return 0
    }

    private fun exists(sql: String, value: String): Boolean {
        readableDatabase.rawQuery(sql, arrayOf(value)).use { cursor ->
            return cursor.moveToFirst()
        }
    }

    private fun firstString(sql: String, value: String): String? {
        readableDatabase.rawQuery(sql, arrayOf(value)).use { cursor ->
            if (cursor.moveToFirst()) return cursor.getString(0)
        }
        return null
    }

    private fun reportQuery(sql: String, vararg args: String): ScanReport? {
        readableDatabase.rawQuery(sql, args).use { cursor ->
            if (!cursor.moveToFirst()) return null
            val id = cursor.getLong(0)
            val json = cursor.getString(1)
            return runCatching { ScanReport.fromJson(json).copy(id = id) }.getOrNull()
        }
    }

    companion object {
        private const val VERSION = 1
        private const val DB_NAME = "protection.db"

        @Volatile
        private var instance: ProtectionDatabase? = null

        fun get(context: Context): ProtectionDatabase {
            val current = instance
            if (current != null) return current
            return synchronized(this) {
                instance ?: ProtectionDatabase(context.applicationContext, DB_NAME, true)
                    .also { instance = it }
            }
        }

        fun forTest(context: Context, name: String): ProtectionDatabase =
            ProtectionDatabase(context.applicationContext, name, false)
    }
}

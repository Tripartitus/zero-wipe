package com.tripartitus.zerowipe.protection

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.DigestOutputStream
import java.security.MessageDigest

/**
 * Downloads the free keyless lists, keeps one raw copy per source, and merges
 * the parsed domains into the local database. A failed source never stops the
 * other sources.
 */
object ProtectionLists {

    val SOURCES = listOf(
        ProtectionSource(
            id = "hagezi_pro",
            name = "Hagezi Pro",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt",
            licence = "GPL-3.0 (list data)",
            category = SourceCategory.MIXED,
        ),
        ProtectionSource(
            id = "hagezi_tif",
            name = "Hagezi TIF",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.txt",
            licence = "GPL-3.0 (list data)",
            category = SourceCategory.MIXED,
        ),
        ProtectionSource(
            id = "phishingarmy",
            name = "Phishing Army",
            url = "https://phishing.army/download/phishing_army_blocklist_extended.txt",
            licence = "CC BY-NC 4.0 (generated feed; upstream sources vary)",
            category = SourceCategory.PHISHING,
        ),
        ProtectionSource(
            id = "stevenblack",
            name = "StevenBlack hosts",
            url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            licence = "MIT",
            category = SourceCategory.MIXED,
        ),
        ProtectionSource(
            id = "kadhosts",
            name = "KADhosts",
            url = "https://raw.githubusercontent.com/PolishFiltersTeam/KADhosts/master/KADhosts.txt",
            licence = "CC BY-SA 4.0",
            category = SourceCategory.ADWARE,
        ),
        ProtectionSource(
            id = "badd_boyz",
            name = "Badd-Boyz Hosts",
            url = "https://raw.githubusercontent.com/mitchellkrogza/Badd-Boyz-Hosts/master/hosts",
            licence = "MIT",
            category = SourceCategory.MIXED,
        ),
        ProtectionSource(
            id = "dandelionsprout",
            name = "DandelionSprout Anti-Malware",
            url = "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt",
            licence = "Dandelicence 1.4",
            category = SourceCategory.MIXED,
        ),
    )

    data class UpdateResult(val ok: Int, val failed: Int, val totalEntries: Int)

    suspend fun updateAll(
        context: Context,
        onProgress: suspend (String, Int, Int) -> Unit,
    ): UpdateResult {
        val db = ProtectionDatabase.get(context)
        var ok = 0
        var failed = 0
        SOURCES.forEachIndexed { index, source ->
            onProgress(source.name, index, SOURCES.size)
            val status = download(context, source)
            db.updateSource(status)
            if (status.status == "ok") ok++ else failed++
            onProgress(source.name, index + 1, SOURCES.size)
        }
        return UpdateResult(ok, failed, db.domainCount())
    }

    private suspend fun download(context: Context, source: ProtectionSource): SourceStatus =
        withContext(Dispatchers.IO) {
            val dir = File(context.filesDir, "lists").apply { mkdirs() }
            val target = File(dir, "${source.id}.txt")
            val temp = File(dir, "${source.id}.tmp")
            val now = System.currentTimeMillis()
            var connection: HttpURLConnection? = null
            try {
                connection = (URL(source.url).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 20_000
                    readTimeout = 60_000
                    instanceFollowRedirects = true
                    setRequestProperty("User-Agent", "ZeroWipe/1.3")
                }
                val code = connection.responseCode
                if (code !in 200..299) throw IOException("HTTP $code")

                val digest = MessageDigest.getInstance("SHA-256")
                val domains = LinkedHashSet<String>()
                val packages = LinkedHashSet<String>()
                var bytes = 0L
                connection.inputStream.use { input ->
                    DigestOutputStream(
                        BufferedOutputStream(FileOutputStream(temp)),
                        digest,
                    ).use { output ->
                        input.bufferedReader(Charsets.UTF_8).useLines { lines ->
                            for (line in lines) {
                                val encoded = (line + "\n").toByteArray(Charsets.UTF_8)
                                output.write(encoded)
                                bytes += encoded.size
                                val domain = ListParser.parseLine(line) ?: continue
                                domains.add(domain)
                                if (ListParser.isPackageLike(domain)) packages.add(domain)
                            }
                        }
                    }
                }
                val sha = digest.digest().joinToString("") { "%02x".format(it) }
                if (target.exists()) target.delete()
                if (!temp.renameTo(target)) {
                    temp.copyTo(target, overwrite = true)
                    temp.delete()
                }
                val db = ProtectionDatabase.get(context)
                db.mergeDomains(domains, source.id, now)
                db.mergePackages(packages, source.id, now)
                SourceStatus(
                    id = source.id,
                    name = source.name,
                    url = source.url,
                    licence = source.licence,
                    status = "ok",
                    error = null,
                    bytes = bytes,
                    sha256 = sha,
                    entries = domains.size,
                    fetchedAt = now,
                )
            } catch (e: Exception) {
                runCatching { temp.delete() }
                SourceStatus(
                    id = source.id,
                    name = source.name,
                    url = source.url,
                    licence = source.licence,
                    status = "failed",
                    error = e.message ?: e.javaClass.simpleName,
                    bytes = 0,
                    sha256 = null,
                    entries = 0,
                    fetchedAt = now,
                )
            } finally {
                runCatching { connection?.disconnect() }
            }
        }
}

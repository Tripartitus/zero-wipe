package com.tripartitus.zerowipe.protection

import org.json.JSONArray
import org.json.JSONObject

enum class FindingCategory(val label: String) {
    MALWARE("Malware"),
    RANSOMWARE("Ransomware"),
    SPYWARE("Spyware"),
    ADWARE("Adware"),
    RISKWARE("Riskware / Unwanted"),
    ROOTKIT("Rootkit"),
    WEIRD("Weird behaviour"),
}

enum class Severity(val label: String, val rank: Int) {
    HIGH("High", 3),
    MEDIUM("Medium", 2),
    LOW("Low", 1),
}

data class Finding(
    val id: String,
    val packageName: String?,
    val appLabel: String,
    val category: FindingCategory,
    val severity: Severity,
    val title: String,
    val evidence: String,
    val advice: String,
    val permission: String? = null,
    val systemApp: Boolean = false,
    val canDisable: Boolean = true,
    val canRemove: Boolean = true,
    val canRevoke: Boolean = false,
    val apkPath: String? = null,
    val source: String? = null,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("packageName", packageName ?: JSONObject.NULL)
        put("appLabel", appLabel)
        put("category", category.name)
        put("severity", severity.name)
        put("title", title)
        put("evidence", evidence)
        put("advice", advice)
        put("permission", permission ?: JSONObject.NULL)
        put("systemApp", systemApp)
        put("canDisable", canDisable)
        put("canRemove", canRemove)
        put("canRevoke", canRevoke)
        put("apkPath", apkPath ?: JSONObject.NULL)
        put("source", source ?: JSONObject.NULL)
    }

    companion object {
        fun fromJson(o: JSONObject): Finding = Finding(
            id = o.optString("id"),
            packageName = o.optString("packageName").takeIf { it.isNotEmpty() && it != "null" },
            appLabel = o.optString("appLabel"),
            category = runCatching { FindingCategory.valueOf(o.optString("category")) }
                .getOrDefault(FindingCategory.RISKWARE),
            severity = runCatching { Severity.valueOf(o.optString("severity")) }
                .getOrDefault(Severity.LOW),
            title = o.optString("title"),
            evidence = o.optString("evidence"),
            advice = o.optString("advice"),
            permission = o.optString("permission").takeIf { it.isNotEmpty() && it != "null" },
            systemApp = o.optBoolean("systemApp"),
            canDisable = o.optBoolean("canDisable", true),
            canRemove = o.optBoolean("canRemove", true),
            canRevoke = o.optBoolean("canRevoke"),
            apkPath = o.optString("apkPath").takeIf { it.isNotEmpty() && it != "null" },
            source = o.optString("source").takeIf { it.isNotEmpty() && it != "null" },
        )
    }
}

data class ScanReport(
    val id: Long = 0,
    val created: Long,
    val deep: Boolean,
    val scannedApps: Int,
    val findings: List<Finding>,
    val durationMs: Long,
) {
    fun toJson(): String = JSONObject().apply {
        put("id", id)
        put("created", created)
        put("deep", deep)
        put("scannedApps", scannedApps)
        put("durationMs", durationMs)
        val array = JSONArray()
        findings.forEach { array.put(it.toJson()) }
        put("findings", array)
    }.toString()

    companion object {
        fun fromJson(json: String): ScanReport {
            val o = JSONObject(json)
            val array = o.optJSONArray("findings") ?: JSONArray()
            val list = (0 until array.length()).mapNotNull { index ->
                runCatching { Finding.fromJson(array.getJSONObject(index)) }.getOrNull()
            }
            return ScanReport(
                id = o.optLong("id"),
                created = o.optLong("created"),
                deep = o.optBoolean("deep"),
                scannedApps = o.optInt("scannedApps"),
                findings = list,
                durationMs = o.optLong("durationMs"),
            )
        }
    }
}

data class ScanProgress(val stage: String, val current: Int, val total: Int)

enum class SourceCategory { MALWARE, PHISHING, ADWARE, MIXED }

data class ProtectionSource(
    val id: String,
    val name: String,
    val url: String,
    val licence: String,
    val category: SourceCategory,
)

data class SourceStatus(
    val id: String,
    val name: String,
    val url: String,
    val licence: String,
    val status: String,
    val error: String?,
    val bytes: Long,
    val sha256: String?,
    val entries: Int,
    val fetchedAt: Long?,
)

data class Reputation(
    val packageName: String,
    val certSha256: String?,
    val apkSha256: String?,
    val firstSeen: Long,
    val lastSeen: Long,
)

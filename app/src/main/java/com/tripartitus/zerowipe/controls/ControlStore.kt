package com.tripartitus.zerowipe.controls

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/** One change ZeroWipe made to another app, kept so it can be undone. */
enum class ChangeType(val label: String) {
    SUSPENDED("Frozen (suspended)"),
    DISABLED("Disabled"),
    BACKGROUND_BLOCKED("Background blocked"),
    FIREWALL_BLOCKED("Internet blocked"),
    REMOVED_SYSTEM("Removed for this user"),
}

data class ChangeRecord(
    val packageName: String,
    val label: String,
    val type: ChangeType,
    val time: Long,
)

/**
 * A small local list of changes that can be undone. No account and no network.
 */
class ControlStore(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun records(): List<ChangeRecord> {
        val raw = prefs.getString(KEY_RECORDS, null) ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            (0 until array.length()).mapNotNull { index ->
                val o = array.optJSONObject(index) ?: return@mapNotNull null
                val type = runCatching { ChangeType.valueOf(o.optString("type")) }.getOrNull()
                    ?: return@mapNotNull null
                val pkg = o.optString("package")
                if (pkg.isBlank()) return@mapNotNull null
                ChangeRecord(
                    packageName = pkg,
                    label = o.optString("label").ifBlank { pkg },
                    type = type,
                    time = o.optLong("time"),
                )
            }
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun forPackage(packageName: String): List<ChangeRecord> =
        records().filter { it.packageName == packageName }

    /** Adds or replaces the record for one package and one kind of change. */
    fun record(packageName: String, label: String, type: ChangeType) {
        val list = records().filterNot { it.packageName == packageName && it.type == type }
            .toMutableList()
        list.add(ChangeRecord(packageName, label, type, System.currentTimeMillis()))
        save(list.takeLast(MAX_RECORDS))
    }

    fun remove(packageName: String, type: ChangeType) {
        save(records().filterNot { it.packageName == packageName && it.type == type })
    }

    fun removeAll(packageName: String) {
        save(records().filterNot { it.packageName == packageName })
    }

    fun clear() {
        prefs.edit().remove(KEY_RECORDS).apply()
    }

    private fun save(list: List<ChangeRecord>) {
        val array = JSONArray()
        for (record in list) {
            array.put(
                JSONObject().apply {
                    put("package", record.packageName)
                    put("label", record.label)
                    put("type", record.type.name)
                    put("time", record.time)
                }
            )
        }
        prefs.edit().putString(KEY_RECORDS, array.toString()).apply()
    }

    private companion object {
        const val PREFS = "feature_control_changes"
        const val KEY_RECORDS = "records"
        const val MAX_RECORDS = 300
    }
}

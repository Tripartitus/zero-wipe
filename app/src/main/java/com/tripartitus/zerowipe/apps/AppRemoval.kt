package com.tripartitus.zerowipe.apps

import android.content.Context
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.deep.DeepCleanConnectionStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/**
 * The only place that removes an app from the All apps screen and the scan
 * report. It uses the existing ADB holder and never runs pm clear.
 */
object AppRemoval {

    suspend fun run(
        context: Context,
        apps: List<AppEntry>,
        onStart: (AppEntry) -> Unit = {},
        onResult: (RemovalResult) -> Unit,
    ) {
        for (app in apps) {
            onStart(app)
            val result = remove(context, app)
            RemovalLog.add(context, result)
            onResult(result)
        }
    }

    suspend fun remove(context: Context, app: AppEntry): RemovalResult =
        withContext(Dispatchers.IO) {
            val commands = RemovalRules.commandsFor(app, context.packageName)
            if (commands.isEmpty()) {
                return@withContext RemovalResult(
                    app = app,
                    ok = false,
                    message = "This app is protected.",
                )
            }
            val connection = DeepCleanConnectionHolder.get(context)
            if (connection.state.value.status != DeepCleanConnectionStatus.READY) {
                return@withContext RemovalResult(
                    app = app,
                    ok = false,
                    message = "Connect ADB first.",
                )
            }

            var lastMessage = ""
            for (command in commands) {
                val output = try {
                    connection.shell(command)
                } catch (e: Exception) {
                    lastMessage = e.message ?: "The removal failed."
                    continue
                }
                if (!isFailure(output)) {
                    return@withContext RemovalResult(
                        app = app,
                        ok = true,
                        message = "Removed.",
                    )
                }
                lastMessage = cleanMessage(output)
            }
            RemovalResult(
                app = app,
                ok = false,
                message = lastMessage.ifBlank { "The removal failed." },
            )
        }

    private fun isFailure(output: String): Boolean {
        val text = output.lowercase()
        return text.contains("failure") ||
            text.contains("error") ||
            text.contains("exception") ||
            text.contains("not installed") ||
            text.contains("denied")
    }

    private fun cleanMessage(output: String): String {
        val line = output.lineSequence()
            .map { it.trim() }
            .firstOrNull { it.isNotEmpty() }
            .orEmpty()
        return line.take(180)
    }
}

object RemovalLog {

    private const val PREFS = "app_removal_log"
    private const val KEY_ENTRIES = "entries"
    private const val MAX_ENTRIES = 20

    fun add(context: Context, result: RemovalResult) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val entries = readArray(prefs.getString(KEY_ENTRIES, null))
        entries.put(
            JSONObject().apply {
                put("time", System.currentTimeMillis())
                put("label", result.app.label)
                put("package", result.app.packageName)
                put("ok", result.ok)
                put("message", result.message)
                put("freed", if (result.ok) result.app.totalBytes else 0L)
            }
        )
        val trimmed = JSONArray()
        val start = (entries.length() - MAX_ENTRIES).coerceAtLeast(0)
        for (index in start until entries.length()) trimmed.put(entries.get(index))
        prefs.edit().putString(KEY_ENTRIES, trimmed.toString()).apply()
    }

    fun recent(context: Context, limit: Int = 5): List<RemovalLogEntry> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val entries = readArray(prefs.getString(KEY_ENTRIES, null))
        val out = ArrayList<RemovalLogEntry>()
        val last = (entries.length() - 1).coerceAtLeast(0)
        for (index in last downTo 0) {
            if (out.size >= limit) break
            val item = entries.optJSONObject(index) ?: continue
            out += RemovalLogEntry(
                time = item.optLong("time"),
                label = item.optString("label"),
                packageName = item.optString("package"),
                ok = item.optBoolean("ok"),
                message = item.optString("message"),
                freedBytes = item.optLong("freed"),
            )
        }
        return out
    }

    fun clear(context: Context) {
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_ENTRIES)
            .apply()
    }

    private fun readArray(raw: String?): JSONArray = try {
        if (raw.isNullOrBlank()) JSONArray() else JSONArray(raw)
    } catch (e: Exception) {
        JSONArray()
    }
}

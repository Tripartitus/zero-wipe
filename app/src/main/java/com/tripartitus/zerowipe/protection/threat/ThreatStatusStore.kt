/*
 * ZeroWipe 4.7 -- persistent last-result status for each threat list.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import android.content.Context
import org.json.JSONObject

class ThreatStatusStore(context: Context) {
    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun record(id: String, ok: Boolean, message: String, at: Long = System.currentTimeMillis()) {
        val json = JSONObject().apply {
            put("ok", ok)
            put("message", message)
            put("at", at)
        }.toString()
        prefs.edit().putString(id, json).apply()
    }

    fun get(id: String): ThreatAttempt? {
        val raw = prefs.getString(id, null) ?: return null
        return try {
            val obj = JSONObject(raw)
            ThreatAttempt(
                ok = obj.optBoolean("ok"),
                message = obj.optString("message"),
                at = obj.optLong("at"),
            )
        } catch (e: Exception) {
            null
        }
    }

    fun clearForTest() {
        prefs.edit().clear().apply()
    }

    companion object {
        const val PREFS = "threat_list_status"
    }
}

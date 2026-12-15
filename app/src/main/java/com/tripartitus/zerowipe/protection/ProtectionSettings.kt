package com.tripartitus.zerowipe.protection

import android.content.Context

/**
 * The safety defaults are part of the product:
 * ask before remove = on, real time = off, auto update = off, auto remove = off.
 */
class ProtectionSettings(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    var askBeforeRemove: Boolean
        get() = prefs.getBoolean(KEY_ASK, true)
        set(value) {
            prefs.edit().putBoolean(KEY_ASK, value).apply()
            if (value) prefs.edit().putBoolean(KEY_AUTO_REMOVE, false).apply()
        }

    var autoRemoveHigh: Boolean
        get() = !askBeforeRemove && prefs.getBoolean(KEY_AUTO_REMOVE, false)
        set(value) {
            prefs.edit().putBoolean(KEY_AUTO_REMOVE, value).apply()
        }

    var realTime: Boolean
        get() = prefs.getBoolean(KEY_REAL_TIME, false)
        set(value) {
            prefs.edit().putBoolean(KEY_REAL_TIME, value).apply()
        }

    var autoUpdate: Boolean
        get() = prefs.getBoolean(KEY_AUTO_UPDATE, false)
        set(value) {
            prefs.edit().putBoolean(KEY_AUTO_UPDATE, value).apply()
        }

    var scanIntervalHours: Int
        get() = prefs.getInt(KEY_INTERVAL, DEFAULT_INTERVAL).let {
            if (it in ALLOWED_INTERVALS) it else DEFAULT_INTERVAL
        }
        set(value) {
            val safe = if (value in ALLOWED_INTERVALS) value else DEFAULT_INTERVAL
            prefs.edit().putInt(KEY_INTERVAL, safe).apply()
        }

    fun clearForTest() {
        prefs.edit().clear().apply()
    }

    companion object {
        const val PREFS = "protection_settings"
        const val DEFAULT_INTERVAL = 12
        val ALLOWED_INTERVALS = setOf(6, 12, 24, 48)

        private const val KEY_ASK = "ask_before_remove"
        private const val KEY_AUTO_REMOVE = "auto_remove_high"
        private const val KEY_REAL_TIME = "real_time"
        private const val KEY_AUTO_UPDATE = "auto_update"
        private const val KEY_INTERVAL = "scan_interval_hours"
    }
}

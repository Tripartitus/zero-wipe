package com.tripartitus.zerowipe.core

import android.content.Context

class SettingsStore(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** Number of fill-and-delete cycles for one sweep. */
    var passes: Int
        get() = prefs.getInt(KEY_PASSES, DEFAULT_PASSES).coerceIn(MIN_PASSES, MAX_PASSES)
        set(value) {
            prefs.edit().putInt(KEY_PASSES, value.coerceIn(MIN_PASSES, MAX_PASSES)).apply()
        }

    /** When true, the sweep button first opens the system cache dialog. */
    var clearCachesFirst: Boolean
        get() = prefs.getBoolean(KEY_CLEAR_FIRST, true)
        set(value) {
            prefs.edit().putBoolean(KEY_CLEAR_FIRST, value).apply()
        }

    /** 0 = follow system, 1 = light, 2 = dark. */
    var themeMode: Int
        get() = prefs.getInt(KEY_THEME, ThemeMode.FOLLOW_SYSTEM)
        set(value) {
            prefs.edit().putInt(KEY_THEME, value).apply()
        }

    companion object {
        const val MIN_PASSES = 1
        const val MAX_PASSES = 7
        const val DEFAULT_PASSES = 1

        private const val PREFS_NAME = "zerowipe"
        private const val KEY_PASSES = "passes"
        private const val KEY_CLEAR_FIRST = "clear_caches_first"
        private const val KEY_THEME = "theme_mode"
    }
}

package com.tripartitus.zerowipe.core

import androidx.appcompat.app.AppCompatDelegate

/** The three theme choices. The stored value is stable across app updates. */
object ThemeMode {
    const val FOLLOW_SYSTEM = 0
    const val LIGHT = 1
    const val DARK = 2

    fun nightMode(value: Int): Int = when (value) {
        LIGHT -> AppCompatDelegate.MODE_NIGHT_NO
        DARK -> AppCompatDelegate.MODE_NIGHT_YES
        else -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
    }
}

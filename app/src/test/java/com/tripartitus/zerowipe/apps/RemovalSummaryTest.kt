package com.tripartitus.zerowipe.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RemovalSummaryTest {

    private val own = "com.tripartitus.zerowipe"

    @Test
    fun confirmListsEveryAppAndTheWarning() {
        val apps = listOf(
            app("com.example.notes", "Notes", 100, 50),
            app("com.example.game", "Game", 300, 200),
        )
        val text = RemovalRules.confirmMessage(apps, own)

        assertTrue(text.contains("Notes (com.example.notes)"))
        assertTrue(text.contains("Game (com.example.game)"))
        assertTrue(text.contains("Space freed:"))
        assertTrue(text.contains(RemovalRules.WARNING))
        assertFalse(text.contains("System warning:"))
    }

    @Test
    fun confirmWarnsForSystemApps() {
        val apps = listOf(app("com.example.system", "System", 100, 50, system = true))
        val text = RemovalRules.confirmMessage(apps, own)
        assertTrue(text.contains("System warning:"))
    }

    @Test
    fun confirmSaysApkOnlyWhenDataWasNotRead() {
        val apps = listOf(app("com.example.notes", "Notes", 100, null))
        val text = RemovalRules.confirmMessage(apps, own)
        assertTrue(text.contains("APK only"))
    }

    @Test
    fun freedSpaceSumsKnownDataSizes() {
        val apps = listOf(
            app("com.example.notes", "Notes", 100, 50),
            app("com.example.game", "Game", 300, 200),
        )
        assertEquals(650L, RemovalRules.totalBytes(apps))
    }

    private fun app(
        packageName: String,
        label: String,
        bytes: Long,
        dataBytes: Long?,
        system: Boolean = false,
    ): AppEntry = AppEntry(
        packageName = packageName,
        label = label,
        version = "1.0",
        apkPath = "/data/app/$packageName/base.apk",
        apkBytes = bytes,
        dataBytes = dataBytes,
        isSystem = system,
    )
}

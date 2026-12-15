package com.tripartitus.zerowipe.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RemovalRulesTest {

    private val own = "com.tripartitus.zerowipe"

    @Test
    fun userAppTriesNormalUninstallThenUserUninstall() {
        val app = app("com.example.notes", system = false)
        assertEquals(
            listOf(
                "pm uninstall com.example.notes",
                "pm uninstall --user 0 com.example.notes",
            ),
            RemovalRules.commandsFor(app, own),
        )
    }

    @Test
    fun systemAppUsesOnlyUserUninstall() {
        val app = app("com.example.system", system = true)
        assertEquals(
            listOf("pm uninstall --user 0 com.example.system"),
            RemovalRules.commandsFor(app, own),
        )
    }

    @Test
    fun protectedAndOwnAppsHaveNoCommands() {
        assertTrue(RemovalRules.commandsFor(app("com.android.settings"), own).isEmpty())
        assertTrue(RemovalRules.commandsFor(app(own), own).isEmpty())
    }

    @Test
    fun freedSpaceAddsApkAndData() {
        val apps = listOf(
            app("com.example.a", bytes = 100, dataBytes = 50),
            app("com.example.b", bytes = 300, dataBytes = 200),
        )
        assertEquals(650L, RemovalRules.totalBytes(apps))
    }

    private fun app(
        packageName: String,
        bytes: Long = 0L,
        dataBytes: Long? = null,
        system: Boolean = false,
    ): AppEntry = AppEntry(
        packageName = packageName,
        label = packageName,
        version = "1.0",
        apkPath = "/data/app/$packageName/base.apk",
        apkBytes = bytes,
        dataBytes = dataBytes,
        isSystem = system,
    )
}

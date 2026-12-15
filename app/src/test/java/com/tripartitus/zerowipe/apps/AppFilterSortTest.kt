package com.tripartitus.zerowipe.apps

import org.junit.Assert.assertEquals
import org.junit.Test
import java.time.Instant
import java.time.ZoneOffset

class AppFilterSortTest {

    private val now = Instant.parse("2026-12-14T12:00:00Z").toEpochMilli()
    private val utc = ZoneOffset.UTC

    @Test
    fun filterAndSearchUseNameAndPackage() {
        val apps = listOf(
            app("com.example.notes", "Notes", bytes = 100),
            app("com.example.chrome", "Chrome", bytes = 300),
            app("com.example.system", "System", bytes = 200, system = true),
        )

        assertEquals(3, AppQuery.apply(apps, AppFilter.ALL, AppSort.SIZE, "", now).size)
        assertEquals(
            listOf("com.example.chrome", "com.example.notes"),
            AppQuery.apply(apps, AppFilter.USER, AppSort.NAME, "", now)
                .map { it.packageName },
        )
        assertEquals(
            listOf("com.example.system"),
            AppQuery.apply(apps, AppFilter.SYSTEM, AppSort.NAME, "", now)
                .map { it.packageName },
        )
        assertEquals(
            listOf("com.example.chrome"),
            AppQuery.apply(apps, AppFilter.ALL, AppSort.NAME, "chrome", now)
                .map { it.packageName },
        )
        assertEquals(
            listOf("com.example.notes"),
            AppQuery.apply(apps, AppFilter.ALL, AppSort.NAME, "com.example.notes", now)
                .map { it.packageName },
        )
    }

    @Test
    fun sideloadedAndRecentFilters() {
        val apps = listOf(
            app("com.example.store", "Store app", installer = "com.android.vending"),
            app("com.example.side", "Side app", installer = null),
            app("com.example.system", "System", system = true, installer = null),
            app(
                "com.example.new",
                "New app",
                installer = "com.android.vending",
                firstInstallTime = now - 24L * 60L * 60L * 1000L,
            ),
        )

        assertEquals(
            listOf("com.example.side"),
            AppQuery.apply(apps, AppFilter.SIDELOADED, AppSort.NAME, "", now)
                .map { it.packageName },
        )
        assertEquals(
            listOf("com.example.new"),
            AppQuery.apply(apps, AppFilter.RECENT, AppSort.NAME, "", now)
                .map { it.packageName },
        )
    }

    @Test
    fun defaultSizeSortIsLargestFirst() {
        val apps = listOf(
            app("a", "A", bytes = 100),
            app("b", "B", bytes = 300),
            app("c", "C", bytes = 200),
        )
        assertEquals(
            listOf("b", "c", "a"),
            AppQuery.apply(apps, AppFilter.ALL, AppSort.SIZE, "", now)
                .map { it.packageName },
        )
    }

    @Test
    fun nameAndDateSorts() {
        val apps = listOf(
            app("a", "Beta", firstInstallTime = 200, lastUpdateTime = 100),
            app("b", "Alpha", firstInstallTime = 100, lastUpdateTime = 300),
            app("c", "Gamma", firstInstallTime = 300, lastUpdateTime = 200),
        )
        assertEquals(
            listOf("b", "a", "c"),
            AppQuery.apply(apps, AppFilter.ALL, AppSort.NAME, "", now)
                .map { it.packageName },
        )
        assertEquals(
            listOf("c", "a", "b"),
            AppQuery.apply(apps, AppFilter.ALL, AppSort.INSTALLED, "", now)
                .map { it.packageName },
        )
        assertEquals(
            listOf("b", "c", "a"),
            AppQuery.apply(apps, AppFilter.ALL, AppSort.UPDATED, "", now)
                .map { it.packageName },
        )
    }

    @Test
    fun oneLabelForEachKindOfApp() {
        val updated = app(
            "com.example.updated",
            "Updated",
            system = true,
            lastUpdateTime = now,
        )
        val system = app("com.example.system", "System", system = true)
        val side = app("com.example.side", "Side", installer = null)
        val store = app("com.example.store", "Store", installer = "com.android.vending")

        assertEquals("Updated today", AppRules.tag(updated, now, utc))
        assertEquals("System", AppRules.tag(system, now, utc))
        assertEquals("Sideloaded", AppRules.tag(side, now, utc))
        assertEquals("User", AppRules.tag(store, now, utc))
    }

    private fun app(
        packageName: String,
        label: String,
        bytes: Long = 0L,
        dataBytes: Long? = null,
        system: Boolean = false,
        installer: String? = "com.android.vending",
        firstInstallTime: Long = 0L,
        lastUpdateTime: Long = 0L,
    ): AppEntry = AppEntry(
        packageName = packageName,
        label = label,
        version = "1.0",
        apkPath = "/data/app/$packageName/base.apk",
        apkBytes = bytes,
        dataBytes = dataBytes,
        installer = installer,
        isSystem = system,
        firstInstallTime = firstInstallTime,
        lastUpdateTime = lastUpdateTime,
    )
}

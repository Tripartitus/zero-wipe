package com.tripartitus.zerowipe.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.ZoneOffset

class SmartCleanTest {

    private val own = "com.tripartitus.zerowipe"
    private val utc = ZoneOffset.UTC
    private val catalog: DebloatCatalog = DebloatCatalog.parse(
        """
        {
          "com.miui.securitycenter":{"b":"xiaomi","c":"telemetry","r":"careful"},
          "com.samsung.android.app.spage":{"b":"samsung","c":"telemetry","r":"low"},
          "com.oplus.statistics.rom":{"b":"oneplus","c":"telemetry","r":"low"},
          "com.google.android.gms":{"b":"google","c":"bloatware","r":"keep"},
          "com.amazon.kindle":{"b":"amazon","c":"bloatware","r":"low"},
          "com.example.clean":{"b":"","c":"bloatware","r":"low"},
          "com.miui.analytics":{"b":"","c":"telemetry","r":"risky"},
          "com.android.settings.overlay.test":{"b":"samsung","c":"bloatware","r":"low"},
          "com.oplus.logkit":{"b":"oneplus","c":"bloatware","r":"careful"}
        }
        """.trimIndent()
    )

    private fun apps(system: Set<String> = emptySet()): List<AppEntry> =
        listOf(
            "com.miui.securitycenter",
            "com.samsung.android.app.spage",
            "com.oplus.statistics.rom",
            "com.google.android.gms",
            "com.amazon.kindle",
            "com.example.clean",
            "com.miui.analytics",
            "com.android.settings.overlay.test",
            "com.oplus.logkit",
            "com.example.unknown",
        ).map { packageName ->
            app(
                packageName = packageName,
                label = packageName.substringAfterLast('.').replaceFirstChar { it.uppercase() },
                system = packageName in system,
            )
        }

    private fun app(
        packageName: String,
        label: String,
        system: Boolean = false,
    ) = AppEntry(
        packageName = packageName,
        label = label,
        version = "1.0",
        apkPath = "/data/app/$packageName/base.apk",
        apkBytes = 1000,
        installer = if (system) null else "com.android.vending",
        isSystem = system,
    )

    @Test
    fun chipsCountOnlyInstalledApps() {
        val chips = SmartClean.chips(apps(), catalog, DebloatBrand.ONEPLUS)
        assertEquals(
            listOf(
                SmartClean.TELEMETRY to 4,
                SmartClean.BLOATWARE to 5,
                SmartClean.LOW to 5,
                SmartClean.RISKY to 2,
                SmartClean.BRAND_PREFIX + "oneplus" to 2,
                SmartClean.BRAND_PREFIX + "samsung" to 2,
                SmartClean.BRAND_PREFIX + "xiaomi" to 2,
                SmartClean.BRAND_PREFIX + "amazon" to 1,
                SmartClean.BRAND_PREFIX + "google" to 1,
            ),
            chips.map { it.id to it.count },
        )
        assertEquals("Telemetry on this phone (4)", "${chips[0].label} (${chips[0].count})")
        assertEquals("OnePlus bloat (2)", "${chips[4].label} (${chips[4].count})")
    }

    @Test
    fun thePhoneBrandComesFirst() {
        val onePlus = SmartClean.chips(apps(), catalog, DebloatBrand.ONEPLUS)
        assertEquals(
            SmartClean.BRAND_PREFIX + "oneplus",
            onePlus.first { it.id.startsWith(SmartClean.BRAND_PREFIX) }.id,
        )
        val samsung = SmartClean.chips(apps(), catalog, DebloatBrand.SAMSUNG)
        assertEquals(
            SmartClean.BRAND_PREFIX + "samsung",
            samsung.first { it.id.startsWith(SmartClean.BRAND_PREFIX) }.id,
        )
    }

    @Test
    fun unknownPhoneBrandShowsOtherTelemetry() {
        val chips = SmartClean.chips(apps(), catalog, DebloatBrand.UNKNOWN)
        val other = chips.firstOrNull { it.id == SmartClean.OTHER_TELEMETRY }
        assertEquals(4, other?.count)
        assertEquals("Other telemetry", other?.label)
        assertFalse(chips.any { it.id == SmartClean.BRAND_PREFIX + "unknown" })
    }

    @Test
    fun countsFollowTheInstalledList() {
        val installed = apps().filter { it.packageName != "com.miui.securitycenter" }
        val chips = SmartClean.chips(installed, catalog, DebloatBrand.XIAOMI)
        assertEquals(3, chips.first { it.id == SmartClean.TELEMETRY }.count)
        assertEquals(1, chips.first { it.id == SmartClean.BRAND_PREFIX + "xiaomi" }.count)
    }

    @Test
    fun noCatalogMeansNoChipsAndNoError() {
        val empty = DebloatCatalog.empty()
        assertTrue(SmartClean.chips(apps(), empty, DebloatBrand.XIAOMI).isEmpty())
        assertTrue(SmartClean.passes(apps().first(), setOf(SmartClean.TELEMETRY), empty,
            DebloatBrand.XIAOMI).not())
        assertTrue(SmartClean.passes(apps().first(), emptySet(), empty, DebloatBrand.XIAOMI))
        assertTrue(SmartClean.lowRiskSelection(apps(), empty, own).isEmpty())
    }

    @Test
    fun chipsStackWithSearchAndTheUserFilter() {
        val all = apps()
        val now = 1_000L
        val telemetryXiaomi = AppQuery.apply(
            apps = all,
            filter = AppFilter.ALL,
            sort = AppSort.NAME,
            search = "",
            now = now,
            zone = utc,
            extra = {
                SmartClean.passes(
                    it,
                    setOf(SmartClean.TELEMETRY, SmartClean.BRAND_PREFIX + "xiaomi"),
                    catalog,
                    DebloatBrand.XIAOMI,
                )
            },
        )
        assertEquals(
            listOf("com.miui.analytics", "com.miui.securitycenter"),
            telemetryXiaomi.map { it.packageName },
        )

        val withSearch = AppQuery.apply(
            apps = all,
            filter = AppFilter.ALL,
            sort = AppSort.NAME,
            search = "security",
            now = now,
            zone = utc,
            extra = {
                SmartClean.passes(
                    it,
                    setOf(SmartClean.TELEMETRY, SmartClean.BRAND_PREFIX + "xiaomi"),
                    catalog,
                    DebloatBrand.XIAOMI,
                )
            },
        )
        assertEquals(listOf("com.miui.securitycenter"), withSearch.map { it.packageName })

        val userOnly = AppQuery.apply(
            apps = apps(system = setOf("com.miui.securitycenter")),
            filter = AppFilter.USER,
            sort = AppSort.NAME,
            search = "",
            now = now,
            zone = utc,
            extra = {
                SmartClean.passes(
                    it,
                    setOf(SmartClean.TELEMETRY),
                    catalog,
                    DebloatBrand.XIAOMI,
                )
            },
        )
        assertEquals(
            listOf(
                "com.miui.analytics",
                "com.oplus.statistics.rom",
                "com.samsung.android.app.spage",
            ),
            userOnly.map { it.packageName },
        )
    }

    @Test
    fun twoBrandChipsNeedBothBrands() {
        val filtered = apps().filter {
            SmartClean.passes(
                it,
                setOf(
                    SmartClean.BRAND_PREFIX + "xiaomi",
                    SmartClean.BRAND_PREFIX + "oneplus",
                ),
                catalog,
                DebloatBrand.XIAOMI,
            )
        }
        assertTrue(filtered.isEmpty())
    }

    @Test
    fun safeToRemoveChipUsesLowRiskOnly() {
        val low = apps().filter {
            SmartClean.passes(it, setOf(SmartClean.LOW), catalog, DebloatBrand.XIAOMI)
        }
        assertEquals(
            listOf(
                "com.samsung.android.app.spage",
                "com.oplus.statistics.rom",
                "com.amazon.kindle",
                "com.example.clean",
                "com.android.settings.overlay.test",
            ),
            low.map { it.packageName },
        )
        val risky = apps().filter {
            SmartClean.passes(it, setOf(SmartClean.RISKY), catalog, DebloatBrand.XIAOMI)
        }
        assertEquals(
            listOf("com.google.android.gms", "com.miui.analytics"),
            risky.map { it.packageName },
        )
    }

    @Test
    fun selectAllLowRiskTakesOnlyLowAndNeverAProtectedApp() {
        val selection = SmartClean.lowRiskSelection(apps(), catalog, own)
        assertEquals(
            listOf(
                "com.samsung.android.app.spage",
                "com.oplus.statistics.rom",
                "com.amazon.kindle",
                "com.example.clean",
            ),
            selection.map { it.packageName },
        )
        assertFalse(selection.any { it.packageName == "com.android.settings.overlay.test" })
        assertFalse(selection.any { it.packageName == "com.miui.analytics" })
        assertTrue(AppRules.isProtected("com.android.settings.overlay.test", own))
    }

    @Test
    fun lowRiskMessageListsEveryPackageAndTheWarning() {
        val selection = SmartClean.lowRiskSelection(apps(), catalog, own)
        val message = SmartClean.lowRiskMessage(selection)
        for (app in selection) {
            assertTrue("missing ${app.packageName}", message.contains(app.packageName))
        }
        assertTrue(message.contains(SmartClean.LOW_RISK_WARNING))
        assertTrue(message.contains("Its data is lost"))
        assertTrue(message.contains("System apps are removed for this user only"))
        assertFalse(message.contains("com.miui.analytics"))
    }

    @Test
    fun ourOwnTextIsShortAndClear() {
        val telemetry = SmartClean.describe(catalog.find("com.miui.securitycenter")!!)
        assertTrue(telemetry.contains("data"))
        assertTrue(telemetry.contains("Calls and messages"))
        assertTrue(telemetry.contains("Most people can remove it") ||
            telemetry.contains("Check that you use none"))
        val bloat = SmartClean.describe(catalog.find("com.example.clean")!!)
        assertTrue(bloat.contains("comes with the phone"))
        assertTrue(bloat.contains("Most people can remove it"))
        val keep = SmartClean.describe(catalog.find("com.google.android.gms")!!)
        assertTrue(keep.contains("Keep this app"))
        assertFalse(telemetry.contains("debloat list"))
    }

    @Test
    fun labelsForTheDetailSheet() {
        val samsung = catalog.find("com.samsung.android.app.spage")!!
        assertEquals("Samsung", SmartClean.brandLabel(samsung))
        assertEquals("Telemetry", SmartClean.categoryLabel(samsung))
        assertEquals("Low risk", SmartClean.riskLabel(samsung))
        assertEquals("Other", SmartClean.brandLabel(catalog.find("com.example.clean")!!))
    }

    @Test
    fun unknownPackageHasNoRowTagButStillPassesWithoutChips() {
        val unknown = apps().first { it.packageName == "com.example.unknown" }
        assertTrue(SmartClean.passes(unknown, emptySet(), catalog, DebloatBrand.XIAOMI))
        assertFalse(
            SmartClean.passes(unknown, setOf(SmartClean.TELEMETRY), catalog, DebloatBrand.XIAOMI),
        )
        assertEquals(null, SmartClean.tagFor(unknown, catalog))
    }
}

package com.tripartitus.zerowipe.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DebloatCatalogTest {

    private fun testAsset(): String =
        DebloatCatalogTest::class.java.classLoader!!
            .getResourceAsStream("debloat_catalog_test.json")!!
            .bufferedReader()
            .use { it.readText() }

    private fun catalog(): DebloatCatalog = DebloatCatalog.parse(testAsset())

    @Test
    fun parsesTheTestAsset() {
        val catalog = catalog()
        assertEquals(9, catalog.size)
        val telemetry = catalog.find("com.miui.securitycenter")
        assertNotNull(telemetry)
        assertEquals(DebloatBrand.XIAOMI, telemetry!!.brand)
        assertEquals(DebloatCategory.TELEMETRY, telemetry.category)
        assertEquals(DebloatRisk.CAREFUL, telemetry.risk)

        val clean = catalog.find("com.example.clean")
        assertEquals(DebloatCategory.BLOATWARE, clean!!.category)
        assertEquals(DebloatRisk.LOW, clean.risk)
        assertEquals("Bloatware - Low risk", clean.rowLabel)

        val risky = catalog.find("com.miui.analytics")
        assertEquals(DebloatRisk.RISKY, risky!!.risk)
        assertEquals("Xiaomi telemetry - Risky", risky.rowLabel)

        assertEquals(
            "Xiaomi telemetry - Careful",
            telemetry.rowLabel,
        )
    }

    @Test
    fun theShippedAssetParses() {
        val file = listOf(
            java.io.File("src/main/assets/debloat_catalog.json"),
            java.io.File("app/src/main/assets/debloat_catalog.json"),
        ).firstOrNull { it.isFile }
        assertNotNull(
            "asset not found from " + java.io.File(".").absolutePath,
            file,
        )
        val catalog = DebloatCatalog.parse(file!!.readText())
        assertEquals(5399, catalog.size)
        assertEquals(
            203,
            catalog.values().count { it.category == DebloatCategory.TELEMETRY },
        )
        assertEquals(
            2497,
            catalog.values().count { it.category == DebloatCategory.BLOATWARE },
        )
        assertEquals(
            248,
            catalog.values().count { it.brand == DebloatBrand.XIAOMI },
        )
        assertEquals(
            820,
            catalog.values().count { it.brand == DebloatBrand.SAMSUNG },
        )

        val analytics = catalog.find("com.miui.analytics")!!
        assertEquals(DebloatBrand.XIAOMI, analytics.brand)
        assertEquals(DebloatCategory.TELEMETRY, analytics.category)
        assertEquals(DebloatRisk.LOW, analytics.risk)

        val gms = catalog.find("com.google.android.gms")!!
        assertEquals(DebloatBrand.GOOGLE, gms.brand)
        assertEquals(DebloatCategory.GOOGLE, gms.category)
        assertEquals(DebloatRisk.RISKY, gms.risk)
        assertEquals("Google app - Risky", gms.rowLabel)

        val spage = catalog.find("com.samsung.android.app.spage")!!
        assertEquals(DebloatBrand.SAMSUNG, spage.brand)
        assertEquals(DebloatCategory.BLOATWARE, spage.category)
        assertEquals("Samsung bloatware - Low risk", spage.rowLabel)
    }

    @Test
    fun unknownPackageHasNoTag() {
        val catalog = catalog()
        assertNull(catalog.find("com.example.not.in.the.list"))
        assertNull(catalog.find(null))
        assertNull(catalog.find(""))
    }

    @Test
    fun emptyBrandComesFromThePackagePrefix() {
        val catalog = catalog()
        assertEquals(DebloatBrand.XIAOMI, catalog.find("com.miui.analytics")!!.brand)
        assertEquals(DebloatBrand.UNKNOWN, catalog.find("com.example.clean")!!.brand)
    }

    @Test
    fun brokenAssetGivesAnEmptyCatalog() {
        val broken = listOf(
            "",
            "   ",
            "{",
            "[]",
            "not json at all",
            "{\"a\":",
            "{\"com.a.b\":{\"b\":\"xiaomi\",\"c\":\"unknown\",\"r\":\"low\"}}",
            "{\"com.a.b\":{\"b\":\"xiaomi\",\"c\":\"telemetry\"}}",
        )
        for (text in broken) {
            assertEquals("should be empty: $text", 0, DebloatCatalog.parse(text).size)
        }
    }

    @Test
    fun badEntriesAreSkippedButGoodOnesStay() {
        val catalog = DebloatCatalog.parse(
            "{\"com.good.one\":{\"b\":\"samsung\",\"c\":\"bloatware\",\"r\":\"low\"}," +
                "\"com.bad.one\":{\"b\":\"\",\"c\":\"nope\",\"r\":\"low\"}," +
                "\"com.bad.two\":42}"
        )
        assertEquals(1, catalog.size)
        assertNotNull(catalog.find("com.good.one"))
        assertNull(catalog.find("com.bad.one"))
        assertNull(catalog.find("com.bad.two"))
    }

    @Test
    fun brandComesFromThePackagePrefix() {
        assertEquals(DebloatBrand.XIAOMI, DebloatBrand.fromPackage("com.miui.home"))
        assertEquals(DebloatBrand.XIAOMI, DebloatBrand.fromPackage("com.xiaomi.aiservice"))
        assertEquals(DebloatBrand.SAMSUNG, DebloatBrand.fromPackage("com.samsung.android.app.tips"))
        assertEquals(DebloatBrand.SAMSUNG, DebloatBrand.fromPackage("com.sec.android.app.sbrowser"))
        assertEquals(DebloatBrand.ONEPLUS, DebloatBrand.fromPackage("com.oneplus.brickmode"))
        assertEquals(DebloatBrand.ONEPLUS, DebloatBrand.fromPackage("net.oneplus.weather"))
        assertEquals(DebloatBrand.HUAWEI, DebloatBrand.fromPackage("com.huawei.hwid"))
        assertEquals(DebloatBrand.VIVO, DebloatBrand.fromPackage("com.vivo.appstore"))
        assertEquals(DebloatBrand.MOTOROLA, DebloatBrand.fromPackage("com.motorola.audiomonitor"))
        assertEquals(DebloatBrand.LG, DebloatBrand.fromPackage("com.lge.exchange"))
        assertEquals(DebloatBrand.SONY, DebloatBrand.fromPackage("com.sonymobile.entrance"))
        assertEquals(DebloatBrand.NOKIA, DebloatBrand.fromPackage("com.hmdglobal.app.camera"))
        assertEquals(DebloatBrand.ASUS, DebloatBrand.fromPackage("com.asus.zenui"))
        assertEquals(DebloatBrand.ZTE, DebloatBrand.fromPackage("com.zte.zdm"))
        assertEquals(DebloatBrand.TRANSSION, DebloatBrand.fromPackage("com.transsion.phoenix"))
        assertEquals(DebloatBrand.REALME, DebloatBrand.fromPackage("com.realme.link"))
        assertEquals(DebloatBrand.GOOGLE, DebloatBrand.fromPackage("com.google.android.apps.turbo"))
        assertEquals(DebloatBrand.AMAZON, DebloatBrand.fromPackage("com.amazon.kindle"))
        assertEquals(DebloatBrand.UNKNOWN, DebloatBrand.fromPackage("com.example.app"))
        assertEquals(DebloatBrand.UNKNOWN, DebloatBrand.fromPackage(null))
    }

    @Test
    fun pocoIsXiaomi() {
        assertEquals(DebloatBrand.XIAOMI, DebloatBrand.fromDevice("POCO", "Xiaomi"))
        assertEquals(DebloatBrand.XIAOMI, DebloatBrand.fromDevice("Redmi", "Xiaomi"))
        assertEquals(DebloatBrand.XIAOMI, DebloatBrand.fromDevice("xiaomi", "Xiaomi"))
        assertEquals(DebloatBrand.SAMSUNG, DebloatBrand.fromDevice("Samsung", "samsung"))
        assertEquals(DebloatBrand.ONEPLUS, DebloatBrand.fromDevice("OnePlus", "OnePlus"))
        assertEquals(DebloatBrand.HUAWEI, DebloatBrand.fromDevice("HONOR", "HONOR"))
        assertEquals(DebloatBrand.UNKNOWN, DebloatBrand.fromDevice(null, null))
        assertEquals(DebloatBrand.UNKNOWN, DebloatBrand.fromDevice("", "unknown maker"))
    }

    @Test
    fun brandFromDeviceFallsBackToTheMaker() {
        assertEquals(DebloatBrand.MOTOROLA, DebloatBrand.fromDevice("", "motorola"))
        assertEquals(DebloatBrand.SONY, DebloatBrand.fromDevice("unknown", "Sony"))
    }

    @Test
    fun categoryAndRiskMapping() {
        assertEquals(DebloatCategory.TELEMETRY, DebloatCategory.from("telemetry"))
        assertEquals(DebloatCategory.BLOATWARE, DebloatCategory.from("BLOATWARE"))
        assertEquals(DebloatCategory.CARRIER, DebloatCategory.from("carrier"))
        assertEquals(DebloatCategory.GOOGLE, DebloatCategory.from("google"))
        assertEquals(DebloatCategory.AOSP, DebloatCategory.from("aosp"))
        assertEquals(DebloatCategory.OEM, DebloatCategory.from("oem"))
        assertNull(DebloatCategory.from("other"))
        assertEquals(DebloatRisk.LOW, DebloatRisk.from("low"))
        assertEquals(DebloatRisk.CAREFUL, DebloatRisk.from("careful"))
        assertEquals(DebloatRisk.RISKY, DebloatRisk.from("risky"))
        assertEquals(DebloatRisk.KEEP, DebloatRisk.from("keep"))
        assertNull(DebloatRisk.from("danger"))
        assertTrue(DebloatRisk.LOW.isLow)
        assertFalse(DebloatRisk.CAREFUL.isLow)
        assertTrue(DebloatRisk.RISKY.isDanger)
        assertTrue(DebloatRisk.KEEP.isDanger)
        assertFalse(DebloatRisk.LOW.isDanger)
    }
}

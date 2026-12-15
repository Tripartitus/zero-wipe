package com.tripartitus.zerowipe.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AppListParserTest {

    @Test
    fun parsesPackagePathAndInstaller() {
        val output = """
            package:/data/app/~~a/base.apk=com.example.notes uid:10123 installer=com.android.vending
            package:/system/priv-app/Settings/Settings.apk=com.android.settings uid:1000 installer=null
        """.trimIndent()
        val rows = AppListParser.parsePackages(output)
        assertEquals(2, rows.size)
        assertEquals("/data/app/~~a/base.apk", rows[0].path)
        assertEquals("com.example.notes", rows[0].packageName)
        assertEquals("com.android.vending", rows[0].installer)
        assertEquals("com.android.settings", rows[1].packageName)
        assertNull(rows[1].installer)
    }

    @Test
    fun parsesStatAndDuOutput() {
        val sizes = AppListParser.parseFileSizes(
            "12345 /data/app/a/base.apk\n99 /system/app/Settings/Settings.apk"
        )
        assertEquals(12345L, sizes["/data/app/a/base.apk"])
        assertEquals(99L, sizes["/system/app/Settings/Settings.apk"])

        val data = AppListParser.parseDataSizes(
            "2\t/data/data/com.example.notes\n10\t/data/data/com.example.game"
        )
        assertEquals(2L * 1024L, data["com.example.notes"])
        assertEquals(10L * 1024L, data["com.example.game"])
    }

    @Test
    fun detectsSystemPaths() {
        assertEquals(true, AppListParser.isSystemPath("/system/priv-app/Settings/Settings.apk"))
        assertEquals(true, AppListParser.isSystemPath("/product/app/Foo/Foo.apk"))
        assertEquals(false, AppListParser.isSystemPath("/data/app/foo/base.apk"))
    }
}

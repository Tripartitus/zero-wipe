package com.tripartitus.zerowipe.protection

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ProtectionDatabaseTest {

    private lateinit var context: Context
    private lateinit var db: ProtectionDatabase
    private lateinit var name: String

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        name = "protection-test-${System.nanoTime()}.db"
        db = ProtectionDatabase.forTest(context, name)
    }

    @After
    fun tearDown() {
        db.close()
        context.deleteDatabase(name)
    }

    @Test
    fun mergeDomainsAddsUniqueRowsAndKeepsFirstSource() {
        val inserted = db.mergeDomains(
            listOf("bad.example.com", "bad.example.com", "other.example.net"),
            "stevenblack",
            1L,
        )
        assertEquals(2, inserted)
        assertEquals(2, db.domainCount())
        assertTrue(db.isKnownDomain("bad.example.com"))
        assertTrue(db.isKnownDomain("other.example.net"))

        assertEquals(0, db.mergeDomains(listOf("bad.example.com"), "kadhosts", 2L))
        assertEquals(2, db.domainCount())
    }

    @Test
    fun mergePackagesAndAllowListWork() {
        assertEquals(1, db.mergePackages(listOf("com.bad.app"), "stevenblack", 1L))
        assertTrue(db.isKnownPackage("com.bad.app"))
        assertEquals(1, db.packageCount())

        assertFalse(db.isAllowed("com.bad.app"))
        db.addAllowed("com.bad.app")
        assertTrue(db.isAllowed("com.bad.app"))
        assertEquals(1, db.allowedCount())

        db.addAllowed("com.bad.app")
        assertEquals(1, db.allowedCount())

        db.removeAllowed("com.bad.app")
        assertFalse(db.isAllowed("com.bad.app"))
        assertEquals(0, db.allowedCount())
    }

    @Test
    fun allowListCanHoldAFileKey() {
        db.addAllowed("file:/sdcard/Download/sample.apk")
        assertTrue(db.isAllowed("file:/sdcard/Download/sample.apk"))
        db.clearAllowed()
        assertFalse(db.isAllowed("file:/sdcard/Download/sample.apk"))
        assertEquals(0, db.allowedCount())
    }
}

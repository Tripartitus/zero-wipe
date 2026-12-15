package com.tripartitus.zerowipe.protection

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ProtectionSettingsTest {

    @Test
    fun defaultsAreTheSafeDefaults() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val settings = ProtectionSettings(context)
        settings.clearForTest()

        assertTrue(settings.askBeforeRemove)
        assertFalse(settings.autoRemoveHigh)
        assertFalse(settings.realTime)
        assertFalse(settings.autoUpdate)
        assertEquals(12, settings.scanIntervalHours)
    }

    @Test
    fun turningAskBackOnTurnsAutomaticRemovalOff() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val settings = ProtectionSettings(context)
        settings.clearForTest()

        settings.askBeforeRemove = false
        settings.autoRemoveHigh = true
        assertTrue(settings.autoRemoveHigh)

        settings.askBeforeRemove = true
        assertTrue(settings.askBeforeRemove)
        assertFalse(settings.autoRemoveHigh)
    }
}

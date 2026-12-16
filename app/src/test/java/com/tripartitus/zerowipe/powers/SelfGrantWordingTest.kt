package com.tripartitus.zerowipe.powers

import com.tripartitus.zerowipe.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SelfGrantWordingTest {

    private fun text(id: Int): String = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun activeRootWordingSaysWhatRootDoesAndKeepsTheLimitsHonest() {
        val note = text(R.string.powers_root_note_active)
        assertFalse(note.contains("cannot do this safely", ignoreCase = true))
        assertFalse(note.contains("Cannot do this", ignoreCase = true))
        assertTrue(note.contains("Root lets ZeroWipe", ignoreCase = true))
        assertTrue(note.contains("grants", ignoreCase = true))
        assertTrue(note.contains("three system operations", ignoreCase = true))
        assertTrue(note.contains("root shell", ignoreCase = true))
        assertTrue(note.contains("normal system signature", ignoreCase = true))
        assertTrue(note.contains("true system app", ignoreCase = true))
        assertTrue(note.contains("installing apps silently", ignoreCase = true))
    }

    @Test
    fun activeRootStatusAndButtonShowTheRootPathWithNoAdb() {
        val status = text(R.string.powers_root_active)
        assertTrue(status.contains("Root is active", ignoreCase = true))
        assertTrue(status.contains("no ADB is needed", ignoreCase = true))
        val grant = text(R.string.powers_grant_root)
        assertTrue(grant.contains("Grant now", ignoreCase = true))
        assertTrue(grant.contains("root", ignoreCase = true))
        assertTrue(text(R.string.powers_intro_root).contains("No ADB connection is needed"))
        assertTrue(text(R.string.powers_path_root).contains("root shell", ignoreCase = true))
    }

    @Test
    fun noRootWordingKeepsAdbOnlyAndThePlainTemporaryRootLimit() {
        val note = text(R.string.powers_root_note_no_root)
        assertFalse(note.contains("cannot do this safely", ignoreCase = true))
        assertTrue(note.contains("ADB", ignoreCase = true))
        assertTrue(note.contains("true system app", ignoreCase = true))
        assertTrue(note.contains("more than temporary root", ignoreCase = true))
        assertTrue(note.contains("normal system signature", ignoreCase = true))
        assertEquals("Grant now (needs ADB)", text(R.string.powers_grant))
        assertTrue(text(R.string.powers_path_adb).contains("ADB shell", ignoreCase = true))
    }
}

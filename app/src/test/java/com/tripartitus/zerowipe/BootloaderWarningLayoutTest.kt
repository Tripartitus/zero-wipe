package com.tripartitus.zerowipe

import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ScrollView
import android.widget.TextView
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class BootloaderWarningLayoutTest {

    private fun isInside(view: View, ancestor: View): Boolean {
        var current = view.parent
        while (current != null) {
            if (current === ancestor) return true
            current = current.parent
        }
        return false
    }

    @Test
    fun warningTextScrollsAndTypedWordAndButtonsStayOutsideTheScroll() {
        val activity = Robolectric.buildActivity(BootloaderWarningActivity::class.java).setup().get()
        val scroll = activity.findViewById<ScrollView>(R.id.bootloaderWarningScroll)
        val warning = activity.findViewById<TextView>(R.id.bootloaderWarningText)
        val word = activity.findViewById<EditText>(R.id.bootloaderConfirmWord)
        val cancel = activity.findViewById<Button>(R.id.bootloaderConfirmCancel)
        val go = activity.findViewById<Button>(R.id.bootloaderConfirmContinue)

        assertNotNull(scroll)
        assertNotNull(warning)
        assertTrue("the warning text must be inside the scroll area", isInside(warning, scroll))
        for (view in listOf<View>(word, cancel, go)) {
            val name = activity.resources.getResourceEntryName(view.id)
            assertFalse("$name must be outside the warning scroll", isInside(view, scroll))
        }
        val text = warning.text.toString()
        for (part in listOf("cannot be repaired at home", "No auto-flash", "UNLOCK", "reboot the phone at once")) {
            assertTrue("missing warning: $part", text.contains(part, ignoreCase = true))
        }
    }

    @Test
    fun continueTurnsOnOnlyAfterTheTypedWordUnlock() {
        val activity = Robolectric.buildActivity(BootloaderWarningActivity::class.java).setup().get()
        val word = activity.findViewById<EditText>(R.id.bootloaderConfirmWord)
        val go = activity.findViewById<Button>(R.id.bootloaderConfirmContinue)

        assertFalse(go.isEnabled)
        go.performClick()
        assertFalse("Continue must do nothing while disabled", activity.isFinishing)

        word.setText("")
        assertFalse(go.isEnabled)
        word.setText("unlock")
        assertFalse(go.isEnabled)
        word.setText("UNLOCKED")
        assertFalse(go.isEnabled)
        word.setText("NOLOCK")
        assertFalse(go.isEnabled)

        word.setText("UNLOCK")
        assertTrue(go.isEnabled)
        word.setText("UNLOC")
        assertFalse(go.isEnabled)
        word.setText("UNLOCK")
        assertTrue(go.isEnabled)
    }
}

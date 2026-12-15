package com.tripartitus.zerowipe

import android.content.Context
import android.view.ContextThemeWrapper
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.ScrollView
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import com.tripartitus.zerowipe.root.RootConsent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class RootConfirmDialogTest {

    private fun themedContext(): Context = ContextThemeWrapper(
        ApplicationProvider.getApplicationContext(),
        R.style.Theme_ZeroWipe,
    )

    private fun panel(onRun: () -> Unit = {}): RootConfirmDialog =
        RootConfirmDialog(themedContext(), onRun).also { it.create() }

    private fun isInside(view: View, ancestor: View): Boolean {
        var current = view.parent
        while (current != null) {
            if (current === ancestor) return true
            current = current.parent
        }
        return false
    }

    @Test
    fun bothCheckboxesAndBothButtonsAreOutsideTheWarningScroll() {
        val root = panel().view
        val scroll = root.findViewById<ScrollView>(R.id.rootConfirmScroll)
        val warning = root.findViewById<TextView>(R.id.rootConfirmWarning)
        assertNotNull(scroll)
        assertNotNull(warning)
        assertTrue("the warning text must be inside the scroll area", isInside(warning, scroll))

        val controls = listOf(
            R.id.rootConfirmFirst,
            R.id.rootConfirmSecond,
            R.id.rootConfirmCancel,
            R.id.rootConfirmRun,
        )
        for (id in controls) {
            val control = root.findViewById<View>(id)
            val name = root.resources.getResourceEntryName(id)
            assertNotNull("$name is missing", control)
            assertFalse("$name must be outside the warning scroll", isInside(control, scroll))
        }
    }

    @Test
    fun theWarningTextKeepsEveryRequiredWarning() {
        val warning = panel().view.findViewById<TextView>(R.id.rootConfirmWarning)
        val text = warning.text.toString()
        assertEquals(RootConsent.warningText(), text)
        for (part in listOf(RootConsent.RISK, RootConsent.REBOOT_LINE) +
            RootConsent.GIVES + RootConsent.DOES_NOT) {
            assertTrue("missing warning: $part", text.contains(part))
        }
        for (part in listOf(
            "has not been tested on a real phone for this kernel",
            "lose data or brick",
            "Reboot at once if cleanup fails",
            "What this build does:",
            "What it does not do:",
        )) {
            assertTrue("missing warning: $part", text.contains(part))
        }
    }

    @Test
    fun runStaysDisabledUntilBothCheckboxesAreTicked() {
        var runs = 0
        val root = panel { runs++ }.view
        val first = root.findViewById<CheckBox>(R.id.rootConfirmFirst)
        val second = root.findViewById<CheckBox>(R.id.rootConfirmSecond)
        val run = root.findViewById<Button>(R.id.rootConfirmRun)

        assertFalse(run.isEnabled)
        run.performClick()
        assertEquals(0, runs)

        first.performClick()
        assertTrue(first.isChecked)
        assertFalse(run.isEnabled)
        run.performClick()
        assertEquals(0, runs)

        first.performClick()
        assertFalse(first.isChecked)
        second.performClick()
        assertTrue(second.isChecked)
        assertFalse(run.isEnabled)
        run.performClick()
        assertEquals(0, runs)

        first.performClick()
        assertTrue(first.isChecked)
        assertTrue(second.isChecked)
        assertTrue(run.isEnabled)
        run.performClick()
        assertEquals(1, runs)
    }
}

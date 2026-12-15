package com.tripartitus.zerowipe

import android.content.Context
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.test.core.app.ApplicationProvider
import com.tripartitus.zerowipe.root.Bootloader45
import com.tripartitus.zerowipe.root.WriteOperation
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
class BootloaderWriteLayoutTest {

    private fun context(): Context = ApplicationProvider.getApplicationContext()

    private fun themed(): Context = ContextThemeWrapper(context(), R.style.Theme_ZeroWipe)

    @Test
    fun stepThreeCardIsHiddenUntilBackupAndHasBothPickButtonsAndRestore() {
        val root = LayoutInflater.from(themed()).inflate(R.layout.activity_bootloader, null)
        val card = root.findViewById<View>(R.id.bootloaderWriteCard)
        assertNotNull(card)
        assertEquals(View.GONE, card.visibility)

        val patch = root.findViewById<Button>(R.id.bootloaderWritePatchButton)
        val write = root.findViewById<Button>(R.id.bootloaderWriteButton)
        val restore = root.findViewById<Button>(R.id.bootloaderRestoreButton)
        assertEquals("Patch verified backups on phone", patch.text.toString())
        assertEquals("Write patched bootloader", write.text.toString())
        assertEquals("Restore original bootloader from backup", restore.text.toString())
        assertFalse(patch.isEnabled)
        assertFalse(write.isEnabled)
        assertFalse(restore.isEnabled)
        assertNotNull(root.findViewById<TextView>(R.id.bootloaderWritePatchStatus))

        val warning = root.findViewById<TextView>(R.id.bootloaderWriteWarning).text.toString()
        assertTrue(warning.contains("writes the bootloader"))
        assertTrue(warning.contains("wrong write can stop the phone from booting"))
        assertTrue(warning.contains("cannot be repaired at home"))

        val info = root.findViewById<TextView>(R.id.bootloaderWriteInfo).text.toString()
        assertTrue(info.contains("files/bootloader/"))
        assertTrue(info.contains("16,777,216"))
        assertTrue(info.contains("separate verified path"))
        assertTrue(info.contains("does not use ready-made patched files"))
        val titleA = root.findViewById<TextView>(R.id.bootloaderWritePatchedTitleA).text.toString()
        val titleB = root.findViewById<TextView>(R.id.bootloaderWritePatchedTitleB).text.toString()
        assertTrue(titleA.contains("lk_a-patched.img"))
        assertTrue(titleB.contains("lk_b-patched.img"))

        assertNotNull(root.findViewById<TextView>(R.id.bootloaderWriteExpectedA))
        assertNotNull(root.findViewById<TextView>(R.id.bootloaderWriteExpectedB))
        assertEquals(
            "Expected SHA-256: ${Bootloader45.SHA_A}",
            context().getString(R.string.bootloader_write_expected_sha, Bootloader45.SHA_A),
        )
        assertEquals(
            "Expected SHA-256: ${Bootloader45.SHA_B}",
            context().getString(R.string.bootloader_write_expected_sha, Bootloader45.SHA_B),
        )
        val noFlash = root.findViewById<TextView>(R.id.bootloaderWriteNoFlash).text.toString()
        assertTrue(noFlash.contains("does not flash"))
        assertTrue(noFlash.contains("does not reboot into fastboot"))
    }

    @Test
    fun writeConfirmDialogNeedsTheCheckBoxAndExactWordBeforeTheButtonTurnsOn() {
        val dialog = BootloaderWriteConfirmDialog(themed(), WriteOperation.WRITE) {}
        dialog.create()
        val view = dialog.view
        val warning = view.findViewById<TextView>(R.id.bootloaderWriteConfirmWarning)
        val check = view.findViewById<CheckBox>(R.id.bootloaderWriteConfirmCheck)
        val word = view.findViewById<EditText>(R.id.bootloaderWriteConfirmWord)
        val go = view.findViewById<Button>(R.id.bootloaderWriteConfirmGo)
        val cancel = view.findViewById<Button>(R.id.bootloaderWriteConfirmCancel)

        assertTrue(warning.text.toString().contains("writes lk_a and lk_b"))
        assertTrue(warning.text.toString().contains("wrong write can stop the phone from booting"))
        assertEquals("Cancel", cancel.text.toString())
        assertEquals("Write bootloader", go.text.toString())
        assertFalse(go.isEnabled)

        word.setText("WRITE")
        assertFalse("unchecked box must keep the button off", go.isEnabled)
        check.performClick() // unchecked -> checked, runs the listener
        assertTrue(check.isChecked)
        assertTrue(go.isEnabled)
        check.performClick() // checked -> unchecked
        assertFalse(check.isChecked)
        assertFalse(go.isEnabled)
        check.performClick() // unchecked -> checked again
        assertTrue(go.isEnabled)

        word.setText("write")
        assertFalse(go.isEnabled)
        word.setText("WRITE")
        assertTrue(go.isEnabled)
        word.setText("WRITE ")
        assertTrue(go.isEnabled)
        word.setText("WRITE!")
        assertFalse(go.isEnabled)
    }

    @Test
    fun restoreConfirmDialogUsesRestoreWordAndWarning() {
        val dialog = BootloaderWriteConfirmDialog(themed(), WriteOperation.RESTORE) {}
        dialog.create()
        val view = dialog.view
        val warning = view.findViewById<TextView>(R.id.bootloaderWriteConfirmWarning)
        val check = view.findViewById<CheckBox>(R.id.bootloaderWriteConfirmCheck)
        val word = view.findViewById<EditText>(R.id.bootloaderWriteConfirmWord)
        val go = view.findViewById<Button>(R.id.bootloaderWriteConfirmGo)

        assertTrue(warning.text.toString().contains("original backup files"))
        assertEquals("Restore bootloader", go.text.toString())
        check.isChecked = true
        word.setText("WRITE")
        assertFalse(go.isEnabled)
        word.setText("RESTORE")
        assertTrue(go.isEnabled)
        check.isChecked = false
        // Trigger the checkbox listener with a click (checked -> unchecked already set);
        // call the public dialog flow via a fresh instance to avoid relying on click state.
        val fresh = BootloaderWriteConfirmDialog(themed(), WriteOperation.RESTORE) {}
        fresh.create()
        val freshCheck = fresh.view.findViewById<CheckBox>(R.id.bootloaderWriteConfirmCheck)
        val freshWord = fresh.view.findViewById<EditText>(R.id.bootloaderWriteConfirmWord)
        val freshGo = fresh.view.findViewById<Button>(R.id.bootloaderWriteConfirmGo)
        freshCheck.isChecked = true
        freshWord.setText("RESTORE")
        assertTrue(freshGo.isEnabled)
        freshCheck.performClick()
        assertFalse(freshGo.isEnabled)
    }

    @Test
    fun stepTwoStillWorksWithTheOfflineNoteAndNewNextStepText() {
        val string = context().resources
        assertEquals("Step 2: Patch the file", string.getString(R.string.bootloader_patch_title))
        assertTrue(
            string.getString(R.string.bootloader_patch_offline_note)
                .contains("Step 3 does not wait for Step 2"),
        )
        assertTrue(
            string.getString(R.string.bootloader_write_patch_result_sha)
                .contains("Patch result SHA-256"),
        )
        assertEquals(
            "Step 2 done. Step 3 is below.",
            string.getString(R.string.bootloader_patch_next_later),
        )
        val root = LayoutInflater.from(themed()).inflate(R.layout.activity_bootloader, null)
        assertNotNull(root.findViewById<TextView>(R.id.bootloaderPatchOfflineNote))
    }
}

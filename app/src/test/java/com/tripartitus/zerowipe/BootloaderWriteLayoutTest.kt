package com.tripartitus.zerowipe

import android.content.Context
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import com.tripartitus.zerowipe.root.BootloaderTest46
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
    fun stepThreeIsTestOnlyAndWriteAndRestoreAreHardLocked() {
        val root = LayoutInflater.from(themed()).inflate(R.layout.activity_bootloader, null)
        val card = root.findViewById<View>(R.id.bootloaderWriteCard)
        assertNotNull(card)
        assertEquals(View.GONE, card.visibility)

        val patch = root.findViewById<Button>(R.id.bootloaderWritePatchButton)
        val write = root.findViewById<Button>(R.id.bootloaderWriteButton)
        val restore = root.findViewById<Button>(R.id.bootloaderRestoreButton)
        val copy = root.findViewById<Button>(R.id.bootloaderTestCopyButton)
        val share = root.findViewById<Button>(R.id.bootloaderTestShareButton)
        assertEquals("Test patch on the phone", patch.text.toString())
        assertEquals("Write patched bootloader", write.text.toString())
        assertEquals("Restore original bootloader from backup", restore.text.toString())
        assertEquals("Copy summary", copy.text.toString())
        assertEquals("Share files", share.text.toString())
        assertFalse(patch.isEnabled)
        assertFalse(write.isEnabled)
        assertFalse(restore.isEnabled)
        assertFalse(copy.isEnabled)
        assertFalse(share.isEnabled)
        assertNotNull(root.findViewById<TextView>(R.id.bootloaderWritePatchStatus))

        val warning = root.findViewById<TextView>(R.id.bootloaderWriteWarning).text.toString()
        assertTrue(warning.contains("Test only"))
        assertTrue(warning.contains("does not write lk_a or lk_b"))
        assertTrue(warning.contains("wrong bootloader write can stop the phone from booting"))
        assertTrue(warning.contains("cannot be repaired at home"))
        assertTrue(warning.contains("writing is turned off"))

        val info = root.findViewById<TextView>(R.id.bootloaderWriteInfo).text.toString()
        assertTrue(info.contains("files/bootloader/"))
        assertTrue(info.contains("16,777,216"))
        assertTrue(info.contains("does not ask for root"))
        assertTrue(info.contains("Android/data/com.tripartitus.zerowipe/files/bootloader-test/"))
        assertTrue(info.contains("nothing is saved in Downloads"))

        val folder = root.findViewById<TextView>(R.id.bootloaderTestFolderPath).text.toString()
        assertEquals("Android/data/com.tripartitus.zerowipe/files/bootloader-test/", folder)
        val lockNote = root.findViewById<TextView>(R.id.bootloaderWriteButtonNote).text.toString()
        assertTrue(lockNote.contains("Writing is turned off until the patched file is checked"))
        assertTrue(lockNote.contains(BootloaderTest46.WRITE_LOCK_NOTE))
        val restoreNote = root.findViewById<TextView>(R.id.bootloaderWriteRestoreNote).text.toString()
        assertTrue(restoreNote.contains("turned off"))
        val shareNote = root.findViewById<TextView>(R.id.bootloaderTestShareNote).text.toString()
        assertTrue(shareNote.contains("Nothing is copied to Downloads"))
    }

    @Test
    fun testOnlyCopyAndFolderStringsMatchTheContract() {
        val res = context().resources
        assertEquals("Test patch on the phone", res.getString(R.string.bootloader_write_patch_button))
        assertEquals(
            "Write patched bootloader",
            res.getString(R.string.bootloader_write_button),
        )
        assertTrue(
            res.getString(R.string.bootloader_write_button_note)
                .contains("Writing is turned off until the patched file is checked"),
        )
        assertTrue(
            res.getString(R.string.bootloader_write_restore_note).contains("turned off"),
        )
        assertEquals(
            "Android/data/com.tripartitus.zerowipe/files/bootloader-test/",
            res.getString(R.string.bootloader_test_folder_path),
        )
        assertEquals("Copy summary", res.getString(R.string.bootloader_test_copy_button))
        assertEquals("Share files", res.getString(R.string.bootloader_test_share_button))
        assertTrue(res.getString(R.string.bootloader_test_ok).contains("self-check OK"))
        assertTrue(res.getString(R.string.bootloader_test_failed).contains("self-check FAILED"))
        assertTrue(res.getString(R.string.bootloader_test_failed_share).contains("self-check FAILED"))
        assertTrue(
            res.getString(R.string.bootloader_test_share_note).contains("Nothing is copied to Downloads"),
        )
        val noFlash = res.getString(R.string.bootloader_write_no_flash)
        assertTrue(noFlash.contains("does not flash"))
        assertTrue(noFlash.contains("does not reboot into fastboot"))
        assertTrue(noFlash.contains("No bootloader partition is written"))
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

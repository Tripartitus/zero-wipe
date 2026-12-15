package com.tripartitus.zerowipe

import android.content.Context
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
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

    private fun isInside(view: View, ancestor: View): Boolean {
        var current = view.parent
        while (current != null) {
            if (current === ancestor) return true
            current = current.parent
        }
        return false
    }

    private fun collectText(view: View, out: MutableList<String>) {
        if (view is TextView) out += view.text?.toString().orEmpty()
        if (view is ViewGroup) {
            for (index in 0 until view.childCount) {
                collectText(view.getChildAt(index), out)
            }
        }
    }

    @Test
    fun stepThreeWriteCardIsHardLocked() {
        val root = LayoutInflater.from(themed()).inflate(R.layout.activity_bootloader, null)
        val step2 = root.findViewById<View>(R.id.bootloaderPatchCard)
        val step3 = root.findViewById<View>(R.id.bootloaderWriteCard)
        assertNotNull(step2)
        assertNotNull(step3)
        assertEquals(View.GONE, step2.visibility)
        assertEquals(View.GONE, step3.visibility)

        val patch = root.findViewById<Button>(R.id.bootloaderWritePatchButton)
        val write = root.findViewById<Button>(R.id.bootloaderWriteButton)
        val restore = root.findViewById<Button>(R.id.bootloaderRestoreButton)
        val copy = root.findViewById<Button>(R.id.bootloaderTestCopyButton)
        val share = root.findViewById<Button>(R.id.bootloaderTestShareButton)
        assertEquals("Patch on the phone", patch.text.toString())
        assertEquals("Write patched bootloader", write.text.toString())
        assertEquals("Restore original bootloader from backup", restore.text.toString())
        assertEquals("Copy summary", copy.text.toString())
        assertEquals("Share files", share.text.toString())
        assertFalse(patch.isEnabled)
        assertFalse(write.isEnabled)
        assertFalse(restore.isEnabled)
        assertFalse(copy.isEnabled)
        assertFalse(share.isEnabled)

        assertTrue("patch button belongs to Step 2", isInside(patch, step2))
        assertTrue("copy button belongs to Step 2", isInside(copy, step2))
        assertTrue("share button belongs to Step 2", isInside(share, step2))
        assertTrue("write button belongs to Step 3", isInside(write, step3))
        assertTrue("restore button belongs to Step 3", isInside(restore, step3))

        val warning = root.findViewById<TextView>(R.id.bootloaderWriteWarning).text.toString()
        assertTrue(warning.contains("Writing is turned off in this build"))
        assertTrue(warning.contains("does not write lk_a or lk_b"))
        assertTrue(warning.contains("wrong bootloader write can stop the phone from booting"))
        assertTrue(warning.contains("cannot be repaired at home"))
        assertTrue(warning.contains("Writing and restoring stay locked in 4.8"))

        val info = root.findViewById<TextView>(R.id.bootloaderWriteInfo).text.toString()
        assertTrue(info.contains("ZeroWipe 4.8"))
        assertTrue(info.contains("disabled and have no action"))
        assertTrue(info.contains("do not ask for root"))
        assertTrue(info.contains("does not flash"))

        val lockNote = root.findViewById<TextView>(R.id.bootloaderWriteButtonNote).text.toString()
        assertTrue(lockNote.contains("Writing is turned off until the patched file is checked"))
        assertTrue(lockNote.contains(BootloaderTest46.WRITE_LOCK_NOTE))
        val restoreNote = root.findViewById<TextView>(R.id.bootloaderWriteRestoreNote).text.toString()
        assertTrue(restoreNote.contains("turned off and locked"))
        val backupNote = root.findViewById<TextView>(R.id.bootloaderWriteBackupNote).text.toString()
        assertTrue(backupNote.contains("files/bootloader/"))
        val noFlash = root.findViewById<TextView>(R.id.bootloaderWriteNoFlash).text.toString()
        assertTrue(noFlash.contains("does not flash"))
        assertTrue(noFlash.contains("does not reboot into fastboot"))
        assertTrue(noFlash.contains("No bootloader partition is written"))

        assertFalse(BootloaderTest46.WRITE_ENABLED)
        assertFalse(BootloaderTest46.writeAllowed())
        assertFalse(BootloaderTest46.writeConfirmAllowed("WRITE", true))
        assertTrue(BootloaderTest46.writeEnvBlocked(mapOf("ZW_BOOTLOADER_WRITE" to "1")))
    }

    @Test
    fun copyAndFolderStringsMatchTheContract() {
        val res = context().resources
        assertEquals("Patch on the phone", res.getString(R.string.bootloader_write_patch_button))
        assertEquals("Write patched bootloader", res.getString(R.string.bootloader_write_button))
        assertEquals("Restore original bootloader from backup", res.getString(R.string.bootloader_write_restore_button))
        assertEquals(
            "Android/data/com.tripartitus.zerowipe/files/bootloader-test/",
            res.getString(R.string.bootloader_test_folder_path),
        )
        assertEquals("Copy summary", res.getString(R.string.bootloader_test_copy_button))
        assertEquals("Share files", res.getString(R.string.bootloader_test_share_button))
        assertTrue(res.getString(R.string.bootloader_test_ok).contains("self-check OK"))
        assertTrue(res.getString(R.string.bootloader_test_failed).contains("self-check FAILED"))
        assertTrue(res.getString(R.string.bootloader_test_failed_share).contains("self-check FAILED"))
        val shareNote = res.getString(R.string.bootloader_test_share_note)
        assertTrue(shareNote.contains("Share files sends the four images and the log to another app"))
        assertTrue(shareNote.contains("does not copy them to Downloads"))
        assertTrue(shareNote.contains("Android/data/com.tripartitus.zerowipe/files/bootloader-test/"))
        val noFlash = res.getString(R.string.bootloader_write_no_flash)
        assertTrue(noFlash.contains("does not flash"))
        assertTrue(noFlash.contains("does not reboot into fastboot"))
        assertTrue(noFlash.contains("No bootloader partition is written"))
    }

    @Test
    fun screenTextDescribesOfflineThreeStepFlowAndNoWebsiteUpload() {
        val res = context().resources
        val root = LayoutInflater.from(themed()).inflate(R.layout.activity_bootloader, null)
        val allText = ArrayList<String>()
        collectText(root, allText)
        val text = allText.joinToString("\n")
        assertTrue(text.contains("Step 1: Back up bootloader files"))
        assertTrue(text.contains("Step 2: Patch on the phone"))
        assertTrue(text.contains("Step 3: Write the patched bootloader"))
        assertTrue(text.contains("Export a copy"))
        assertTrue(text.contains("Share files sends the four images and the log to another app"))
        assertTrue(text.contains("Android/data/com.tripartitus.zerowipe/files/bootloader-test/"))
        assertTrue(text.contains("Copy path"))
        assertFalse(text.lowercase().contains("web tool"))
        assertFalse(text.lowercase().contains("i have the patched file"))
        assertFalse(text.lowercase().contains("upload lk"))

        for (name in listOf(
            R.string.settings_bootloader_help,
            R.string.bootloader_warning_text,
            R.string.bootloader_intro,
            R.string.bootloader_risk,
        )) {
            val value = res.getString(name)
            assertFalse("string $name must not mention web tool", value.lowercase().contains("web tool"))
            assertFalse("string $name must not mention upload", value.lowercase().contains("upload"))
        }
        val help = res.getString(R.string.settings_bootloader_help)
        assertTrue(help.contains("Export a copy"))
        assertTrue(help.contains("Download/ZeroWipeBootloader/"))
        assertTrue(help.contains("Android/data/com.tripartitus.zerowipe/files/bootloader-test/"))
        assertTrue(help.contains("Step 2"))
        assertTrue(help.contains("Step 3"))
        val risk = res.getString(R.string.bootloader_risk)
        assertTrue(risk.contains("4.8"))
        assertTrue(risk.contains("Step 3 Write and Restore stay locked"))
    }
}

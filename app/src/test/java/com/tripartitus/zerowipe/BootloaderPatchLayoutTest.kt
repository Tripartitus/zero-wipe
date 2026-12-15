package com.tripartitus.zerowipe

import android.content.Context
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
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
class BootloaderPatchLayoutTest {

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
    fun stepTwoIsTheInAppPhonePatchAndHasNoWebsiteSteps() {
        val res = context().resources
        assertEquals("Step 2: Patch on the phone", res.getString(R.string.bootloader_patch_title))
        val warning = res.getString(R.string.bootloader_patch_warning)
        assertTrue(warning.contains("main patch step"))
        assertTrue(warning.contains("lk-unlock v2.0"))
        assertTrue(warning.contains("does not write lk_a or lk_b"))
        assertTrue(warning.contains("Step 3 writing stays turned off"))

        val info = res.getString(R.string.bootloader_patch_info)
        assertTrue(info.contains("lk_a-original.img"))
        assertTrue(info.contains("lk_b-patched.img"))
        assertTrue(info.contains("Android/data/com.tripartitus.zerowipe/files/bootloader-test/"))
        assertTrue(info.contains("does not ask for root"))
        assertTrue(info.contains("original backups are never changed"))

        assertEquals("Patch on the phone", res.getString(R.string.bootloader_write_patch_button))
        val note = res.getString(R.string.bootloader_write_patch_note)
        assertTrue(note.contains("No root and no partition write"))
        assertTrue(note.contains("Share files sends the four images and the log to another app"))

        val shareNote = res.getString(R.string.bootloader_test_share_note)
        assertTrue(shareNote.contains("Share files sends the four images and the log to another app"))
        assertTrue(shareNote.contains("does not copy them to Downloads"))
        assertTrue(shareNote.contains("Android/data/com.tripartitus.zerowipe/files/bootloader-test/"))
        val folderNote = res.getString(R.string.bootloader_test_folder_note)
        assertTrue(folderNote.contains("Android/data/com.tripartitus.zerowipe/files/bootloader-test/"))
        assertEquals("Patched files folder", res.getString(R.string.bootloader_test_folder_title))
        assertTrue(res.getString(R.string.bootloader_test_no_share).contains("Patch on the phone"))
        assertEquals("Step 3: Write the patched bootloader", res.getString(R.string.bootloader_write_title))

        val root = LayoutInflater.from(themed()).inflate(R.layout.activity_bootloader, null)
        val allText = ArrayList<String>()
        collectText(root, allText)
        val layoutText = allText.joinToString("\n").lowercase()
        for (blocked in listOf(
            "web tool",
            "upload lk",
            "upload the",
            "i have the patched file",
            "tap browse",
            "spoof lock state",
            "unlock fastboot",
            "open the web",
        )) {
            assertFalse("screen text must not mention: $blocked", layoutText.contains(blocked))
        }
        for (oldId in listOf(
            "bootloaderOpenWebButton",
            "bootloaderPickPatchButton",
            "bootloaderUploadName",
            "bootloaderUploadSize",
            "bootloaderUploadSha",
            "bootloaderUploadNote",
            "bootloaderPatchSteps",
            "bootloaderPatchSpoofNote",
            "bootloaderPatchOfflineNote",
            "bootloaderPatchStatus",
            "bootloaderPatchDetail",
        )) {
            assertEquals("old view must be gone: $oldId", 0, res.getIdentifier(oldId, "id", context().packageName))
        }
        for (oldString in listOf(
            "bootloader_open_web_tool",
            "bootloader_have_patched_file",
            "bootloader_patch_steps",
            "bootloader_patch_spoof_note",
            "bootloader_patch_do_not_upload",
            "bootloader_patch_error_stop",
            "bootloader_patch_risk_title",
            "bootloader_patch_risk",
            "bootloader_patch_offline_note",
            "bootloader_upload_title",
            "bootloader_upload_note",
            "bootloader_upload_waiting",
            "bootloader_patch_next_later",
            "bootloader_patch_saved",
        )) {
            assertEquals("old string must be gone: $oldString", 0, res.getIdentifier(oldString, "string", context().packageName))
        }
    }

    @Test
    fun stepTwoCardStartsHiddenAndHasTheMainPatchControls() {
        val root = LayoutInflater.from(themed()).inflate(R.layout.activity_bootloader, null)
        val card = root.findViewById<View>(R.id.bootloaderPatchCard)
        assertNotNull(card)
        assertEquals(View.GONE, card.visibility)
        val patch = root.findViewById<Button>(R.id.bootloaderWritePatchButton)
        assertEquals("Patch on the phone", patch.text.toString())
        assertFalse(patch.isEnabled)
        val copy = root.findViewById<Button>(R.id.bootloaderTestCopyButton)
        val share = root.findViewById<Button>(R.id.bootloaderTestShareButton)
        assertEquals("Copy summary", copy.text.toString())
        assertEquals("Share files", share.text.toString())
        assertFalse(copy.isEnabled)
        assertFalse(share.isEnabled)
        assertEquals(
            "Android/data/com.tripartitus.zerowipe/files/bootloader-test/",
            root.findViewById<TextView>(R.id.bootloaderTestFolderPath).text.toString(),
        )
        assertNotNull(root.findViewById<TextView>(R.id.bootloaderWriteStatus))
        assertNotNull(root.findViewById<TextView>(R.id.bootloaderWriteDetail))
        assertNotNull(root.findViewById<TextView>(R.id.bootloaderWritePatchStatus))
        assertTrue(isInside(patch, card))
        assertTrue(isInside(copy, card))
        assertTrue(isInside(share, card))
    }

    @Test
    fun exportButtonSitsInStepOneBackupCardAndKeepsCopyPath() {
        val root = LayoutInflater.from(themed()).inflate(R.layout.activity_bootloader, null)
        val group = root.findViewById<View>(R.id.bootloaderFilesGroup)
        assertNotNull(group)
        assertEquals(View.GONE, group.visibility)

        val export = root.findViewById<Button>(R.id.bootloaderExportButton)
        assertNotNull(export)
        assertEquals("Export a copy", export.text.toString())
        assertFalse(export.isEnabled)
        assertTrue("export button must be in the Step 1 backup files group", isInside(export, group))

        val note = root.findViewById<TextView>(R.id.bootloaderExportNote)
        val text = note.text.toString()
        assertTrue(text.contains("Download/ZeroWipeBootloader/"))
        assertTrue(text.contains("Android 10"))
        assertTrue(text.contains("no new permission"))
        assertTrue(text.contains("Copy path"))
        assertTrue(isInside(note, group))

        val status = root.findViewById<TextView>(R.id.bootloaderExportStatus)
        assertNotNull(status)
        assertEquals(View.GONE, status.visibility)
        val copyA = root.findViewById<Button>(R.id.bootloaderCopyLkA)
        val copyB = root.findViewById<Button>(R.id.bootloaderCopyLkB)
        assertEquals("Copy path", copyA.text.toString())
        assertEquals("Copy path", copyB.text.toString())
        assertTrue(isInside(copyA, group))
        assertTrue(isInside(copyB, group))
    }
}

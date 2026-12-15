package com.tripartitus.zerowipe

import android.content.Context
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.view.View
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

    @Test
    fun stepTwoUsesTheExactWordsForTheLiveWebPage() {
        val string = context().resources
        assertEquals("Step 2: Patch the file", string.getString(R.string.bootloader_patch_title))
        assertEquals(
            "ZeroWipe saved a copy of your bootloader file. Now the web tool must change it. " +
                "After the change, your phone will trust your own key instead of Xiaomi's key.",
            string.getString(R.string.bootloader_patch_warning),
        )
        assertEquals(
            "The file leaves your phone. It goes to the web tool page. It holds no personal data.",
            string.getString(R.string.bootloader_patch_info),
        )
        val stepTexts = listOf(
            "Tap Open the web tool. Your browser opens the page.",
            "Tap Browse. Pick the small file ZeroWipe saved. " +
                "Check the name, the size and the hash on this screen.",
            "Tap Upload LK. Wait for the log to say the file uploaded.",
            "Tap Unlock Fastboot. Wait for the log to say it is done.",
            "Tap Download LK. The browser saves the new file in Downloads.",
            "Come back to ZeroWipe. Tap I have the patched file.",
        )
        val expectedSteps = stepTexts.mapIndexed { index, text -> "${index + 1}. $text" }
            .joinToString("\n")
        assertEquals(expectedSteps, string.getString(R.string.bootloader_patch_steps))
        assertFalse(string.getString(R.string.bootloader_patch_steps).contains("Spoof Lock State"))
        assertEquals(
            "Spoof Lock State is on the page but it is not ready yet. It says coming soon. Skip it.",
            string.getString(R.string.bootloader_patch_spoof_note),
        )
        assertEquals(
            "Do not upload the second slot file. Step 3 patches the verified backups " +
                "on the phone and does not use Step 2 output.",
            string.getString(R.string.bootloader_patch_do_not_upload),
        )
        assertEquals(
            "If the page shows an error, stop. Send the log text to me.",
            string.getString(R.string.bootloader_patch_error_stop),
        )
        assertEquals("What can go wrong", string.getString(R.string.bootloader_patch_risk_title))
        assertEquals(
            "A wrong file can stop the phone from booting.",
            string.getString(R.string.bootloader_patch_risk),
        )
        assertEquals("Open the web tool", string.getString(R.string.bootloader_open_web_tool))
        assertEquals(
            "I have the patched file",
            string.getString(R.string.bootloader_have_patched_file),
        )
        assertEquals("File looks right", string.getString(R.string.bootloader_patch_ok))
        assertEquals(
            "This file is not right. Nothing was written.",
            string.getString(R.string.bootloader_patch_fail),
        )
        assertEquals(
            "Step 2 done. Step 3 is below.",
            string.getString(R.string.bootloader_patch_next_later),
        )
        assertEquals(
            "Saved the 16,777,216-byte ready file and patch.txt in files/bootloader/patched/.",
            string.getString(R.string.bootloader_patch_saved),
        )
        assertEquals(
            "Ready file: %1\$s (%2\$d bytes), padded with zeros.",
            string.getString(R.string.bootloader_patch_ready_size),
        )
        assertEquals(
            "This small copy has the zero bytes removed from the end. " +
                "The backup files on your phone are not changed.",
            string.getString(R.string.bootloader_upload_note),
        )
        assertEquals(
            "This is the full backup file. Do not upload this file.",
            string.getString(R.string.bootloader_patch_source_ready),
        )
        assertEquals(
            "Active slot file (%1\$s)",
            string.getString(R.string.bootloader_patch_source_title),
        )
        assertEquals(
            "File to upload in the web tool",
            string.getString(R.string.bootloader_upload_title),
        )
        assertTrue(string.getString(R.string.bootloader_upload_waiting).contains("upload copy"))
    }

    @Test
    fun stepTwoCardIsHiddenUntilTheBackupVerifies() {
        val context = ContextThemeWrapper(context(), R.style.Theme_ZeroWipe)
        val root = LayoutInflater.from(context).inflate(R.layout.activity_bootloader, null)
        assertNotNull(root.findViewById(R.id.bootloaderSlotText))
        val card = root.findViewById<View>(R.id.bootloaderPatchCard)
        assertNotNull(card)
        assertEquals(View.GONE, card.visibility)
        val open = root.findViewById<Button>(R.id.bootloaderOpenWebButton)
        val pick = root.findViewById<Button>(R.id.bootloaderPickPatchButton)
        assertEquals("Open the web tool", open.text.toString())
        assertEquals("I have the patched file", pick.text.toString())
        assertEquals(false, open.isEnabled)
        assertEquals(false, pick.isEnabled)
        assertNotNull(root.findViewById(R.id.bootloaderPatchSourceName))
        assertNotNull(root.findViewById(R.id.bootloaderPatchSourceSha))
        assertNotNull(root.findViewById(R.id.bootloaderPatchStatus))
        assertNotNull(root.findViewById(R.id.bootloaderPatchDetail))
        assertNotNull(root.findViewById(R.id.bootloaderUploadName))
        assertNotNull(root.findViewById(R.id.bootloaderUploadSize))
        assertNotNull(root.findViewById(R.id.bootloaderUploadSha))
        assertNotNull(root.findViewById(R.id.bootloaderUploadNote))
        assertNotNull(root.findViewById(R.id.bootloaderPatchSpoofNote))
        val uploadName = root.findViewById<TextView>(R.id.bootloaderUploadName)
        val uploadSize = root.findViewById<TextView>(R.id.bootloaderUploadSize)
        val uploadSha = root.findViewById<TextView>(R.id.bootloaderUploadSha)
        assertEquals("Unknown", uploadName.text.toString())
        assertEquals("Unknown", uploadSize.text.toString())
        assertEquals("Unknown", uploadSha.text.toString())
        assertEquals(
            "Spoof Lock State is on the page but it is not ready yet. It says coming soon. Skip it.",
            root.findViewById<TextView>(R.id.bootloaderPatchSpoofNote).text.toString(),
        )
    }
}

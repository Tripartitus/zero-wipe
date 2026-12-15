package com.tripartitus.zerowipe

import android.content.Context
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class BootloaderBackupExportTest {

    private fun context(): Context = ApplicationProvider.getApplicationContext()

    @Test
    fun exportTargetsDownloadFolderWithBothBackupNames() {
        assertEquals("Download/ZeroWipeBootloader/", BootloaderBackupExport.DISPLAY_FOLDER)
        assertEquals("Download/ZeroWipeBootloader/", BootloaderBackupExport.RELATIVE_PATH)
        assertEquals("ZeroWipeBootloader", BootloaderBackupExport.FOLDER_NAME)
        assertEquals(listOf("lk_a.img", "lk_b.img"), BootloaderBackupExport.FILE_NAMES)
        assertEquals("application/octet-stream", BootloaderBackupExport.MIME_TYPE)
        assertEquals(29, Build.VERSION_CODES.Q)
        assertFalse(BootloaderBackupExport.isSupportedAt(28))
        assertTrue(BootloaderBackupExport.isSupportedAt(29))
        assertEquals(
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q,
            BootloaderBackupExport.isSupported(),
        )
    }

    @Test
    @Config(sdk = [34])
    fun exportRefusesWithoutAVerifiedBackup() {
        assertTrue(BootloaderBackupExport.isSupported())
        val dir = File(context().cacheDir, "missing-backup-${System.nanoTime()}")
        val result = BootloaderBackupExport.export(context(), dir)
        assertTrue(result.isFailure)
        assertTrue(result.exceptionOrNull()?.message?.contains("verified backup is not valid") == true)
    }
}

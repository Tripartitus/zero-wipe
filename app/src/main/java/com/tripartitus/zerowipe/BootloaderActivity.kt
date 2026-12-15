/*
 * ZeroWipe
 * Copyright (C) 2026 Tripartitus
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
package com.tripartitus.zerowipe

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.os.Bundle
import android.view.MenuItem
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.google.android.material.color.MaterialColors
import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.databinding.ActivityBootloaderBinding
import com.tripartitus.zerowipe.root.BackupCheck
import com.tripartitus.zerowipe.root.BackupFileInfo
import com.tripartitus.zerowipe.root.BootloaderBackup
import com.tripartitus.zerowipe.root.BootloaderRunOutcome
import com.tripartitus.zerowipe.root.BootloaderSlot
import com.tripartitus.zerowipe.root.BootloaderTest46
import com.tripartitus.zerowipe.root.BootloaderTestResult
import com.tripartitus.zerowipe.root.BootloaderTestWriter
import com.tripartitus.zerowipe.root.BootloaderUnlockGate
import com.tripartitus.zerowipe.root.RootAnswer
import com.tripartitus.zerowipe.root.RootEngine
import com.tripartitus.zerowipe.root.RootLog
import com.tripartitus.zerowipe.root.RootProfile
import com.tripartitus.zerowipe.root.RootProfiles
import com.tripartitus.zerowipe.root.RootRunGate
import com.tripartitus.zerowipe.root.RootStatus
import com.tripartitus.zerowipe.root.RunGate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Bootloader unlock, advanced screen. Step 1: device check, a verified
 * read-only backup of lk_a and lk_b, and an optional export to
 * Download/ZeroWipeBootloader/. Step 2: patch the two verified backups on
 * the phone, saving four image files and a log in files/bootloader-test/.
 * Step 3: write the patched bootloader, hard-locked in 4.8: writing and
 * restoring stay turned off and no code here asks for root in Step 2 or 3.
 * Nothing here flashes or reboots.
 */
class BootloaderActivity : AppCompatActivity() {

    private lateinit var binding: ActivityBootloaderBinding
    private lateinit var prefs: SharedPreferences
    private lateinit var log: RootLog
    private lateinit var engine: RootEngine

    private var busy = false
    private var supported = false
    private var backupCheck: BackupCheck = BackupCheck.Refused("No verified backup yet.")
    private var lastRunCleanupOk = true
    private var pathA = ""
    private var pathB = ""

    private var slotSuffix = ""
    private var activePartition: String? = null
    private var loggedSlot: String? = null

    private var exporting = false
    private var exportMessage: String? = null
    private var exportOk = true

    private var testPatching = false
    private var testResult: BootloaderTestResult? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityBootloaderBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)

        prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
        log = RootLog()
        engine = RootEngine(
            bundled = RootProfiles.parse(RootDevice.readBundled(this)),
            log = log,
            facts = { RootDevice.readFacts() },
            access = { RootDevice.detectAccess(this) },
            lastSupported = { prefs.getString(KEY_LAST_KERNEL, null) },
            rememberSupported = {
                prefs.edit().putString(KEY_LAST_KERNEL, it).apply()
            },
            askRoot = { RootAnswer.FAILED },
        )

        binding.bootloaderBackupButton.isEnabled = false
        binding.bootloaderBackupButton.setOnClickListener { confirmBackup() }
        binding.bootloaderCopyLkA.setOnClickListener { copyPath("lk_a") }
        binding.bootloaderCopyLkB.setOnClickListener { copyPath("lk_b") }
        binding.bootloaderExportButton.setOnClickListener { exportBackup() }
        binding.bootloaderWritePatchButton.setOnClickListener { startTestPatch() }
        binding.bootloaderTestCopyButton.setOnClickListener { copyTestSummary() }
        binding.bootloaderTestShareButton.setOnClickListener { shareTestFiles() }
        // Hard lock: no click listener and the buttons stay disabled in this
        // build. There is no write or restore code path in 4.8.
        binding.bootloaderWriteButton.isEnabled = false
        binding.bootloaderRestoreButton.isEnabled = false
        binding.bootloaderTestCopyButton.isEnabled = false
        binding.bootloaderTestShareButton.isEnabled = false
        binding.bootloaderWriteCard.isVisible = false
        binding.bootloaderTestFolderPath.text = BootloaderTest46.folderDisplay(packageName)
        binding.bootloaderWriteStatus.text = ""
        binding.bootloaderWriteDetail.text = ""
        binding.bootloaderWritePatchStatus.text = ""
        binding.bootloaderWritePatchStatus.isVisible = false
        binding.bootloaderRestoreStatus.text = ""
        binding.bootloaderRunText.text = ""
        binding.bootloaderPatchCard.isVisible = false
        renderFileRows(null)
        renderBackup(backupCheck)
        renderLog()
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    private fun refresh() {
        lifecycleScope.launch {
            val status = withContext(Dispatchers.IO) { engine.refresh() }
            val suffix = withContext(Dispatchers.IO) { RootDevice.readSlotSuffix() }
            val partition = BootloaderSlot.partitionForSuffix(suffix)
            val check = withContext(Dispatchers.IO) {
                BootloaderBackup.verifyExisting(backupDir())
            }
            slotSuffix = suffix
            activePartition = partition
            if (loggedSlot != suffix) {
                loggedSlot = suffix
                val shown = suffix.ifBlank { "(empty)" }
                if (partition != null) {
                    log.add(
                        "slot",
                        "ro.boot.slot_suffix=$shown, active file ${BootloaderBackup.imageName(partition)}",
                    )
                } else {
                    log.add(
                        "slot",
                        "ro.boot.slot_suffix=$shown is not _a or _b; active slot unknown",
                        ok = false,
                    )
                }
            }
            backupCheck = check
            renderDevice(status)
            renderSlot()
            renderBackup(check)
            renderLog()
            updateButtons()
        }
    }

    private fun renderDevice(status: RootStatus) {
        val facts = engine.device
        val match = (status as? RootStatus.Matched)?.profile
        binding.bootloaderModelText.text = if (match != null) {
            "${match.name}, ${match.model}" +
                (if (match.codename.isNotBlank()) " (${match.codename})" else "")
        } else {
            getString(
                R.string.bootloader_model_no_match,
                facts.model.ifBlank { getString(R.string.root_not_read) },
            )
        }
        binding.bootloaderKernelText.text =
            facts.kernel.ifBlank { getString(R.string.root_not_read) }
        binding.bootloaderPatchText.text =
            facts.patch.ifBlank { getString(R.string.root_patch_unknown) }

        val gate = RootRunGate.check(status)
        supported = gate is RunGate.Open
        if (gate is RunGate.Open) {
            binding.bootloaderSupportText.text = getString(R.string.bootloader_support_yes)
            binding.bootloaderSupportText.setTextColor(
                MaterialColors.getColor(
                    binding.root,
                    com.google.android.material.R.attr.colorPrimary,
                ),
            )
        } else {
            binding.bootloaderSupportText.text = getString(
                R.string.bootloader_support_no,
                (gate as RunGate.Closed).reason,
            )
            binding.bootloaderSupportText.setTextColor(
                MaterialColors.getColor(
                    binding.root,
                    com.google.android.material.R.attr.colorError,
                ),
            )
        }
    }

    private fun renderSlot() {
        val primary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorPrimary,
        )
        val error = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorError,
        )
        val partition = activePartition
        if (partition != null) {
            binding.bootloaderSlotText.text = getString(
                R.string.bootloader_slot_known,
                BootloaderSlot.suffixForPartition(partition).orEmpty(),
                BootloaderBackup.imageName(partition),
            )
            binding.bootloaderSlotText.setTextColor(primary)
        } else if (slotSuffix.isBlank()) {
            binding.bootloaderSlotText.text =
                getString(R.string.bootloader_slot_unknown_empty)
            binding.bootloaderSlotText.setTextColor(error)
        } else {
            binding.bootloaderSlotText.text =
                getString(R.string.bootloader_slot_unknown, slotSuffix)
            binding.bootloaderSlotText.setTextColor(error)
        }
    }

    private fun renderBackup(check: BackupCheck) {
        val primary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorPrimary,
        )
        val error = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorError,
        )
        when (check) {
            is BackupCheck.Verified -> {
                binding.bootloaderBackupStatus.text = getString(R.string.bootloader_backup_verified)
                binding.bootloaderBackupStatus.setTextColor(primary)
                renderFileRows(check.files)
                binding.bootloaderNextStep.text =
                    BootloaderUnlockGate.nextStepMessage(check, lastRunCleanupOk)
                binding.bootloaderNextStep.setTextColor(if (lastRunCleanupOk) primary else error)
            }
            is BackupCheck.Refused -> {
                binding.bootloaderBackupStatus.text =
                    getString(R.string.bootloader_backup_not_verified, check.reason)
                binding.bootloaderBackupStatus.setTextColor(error)
                renderFileRows(null)
                binding.bootloaderNextStep.text = BootloaderUnlockGate.nextStepMessage(check)
                binding.bootloaderNextStep.setTextColor(error)
            }
        }
        renderExportStatus()
        renderPatchStep()
        renderWriteStep()
    }

    private fun renderExportStatus() {
        val view = binding.bootloaderExportStatus
        val secondary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorOnSurfaceVariant,
        )
        if (exporting) {
            view.isVisible = true
            view.text = getString(R.string.bootloader_export_running)
            view.setTextColor(secondary)
            return
        }
        val message = exportMessage
        if (message.isNullOrBlank()) {
            view.isVisible = false
            view.text = ""
            return
        }
        val color = if (exportOk) {
            MaterialColors.getColor(
                binding.root,
                com.google.android.material.R.attr.colorPrimary,
            )
        } else {
            MaterialColors.getColor(
                binding.root,
                com.google.android.material.R.attr.colorError,
            )
        }
        view.isVisible = true
        view.text = message
        view.setTextColor(color)
    }

    private fun renderPatchStep() {
        if (backupCheck !is BackupCheck.Verified) {
            binding.bootloaderPatchCard.isVisible = false
            return
        }
        binding.bootloaderPatchCard.isVisible = true
        val primary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorPrimary,
        )
        val error = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorError,
        )
        val secondary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorOnSurfaceVariant,
        )
        binding.bootloaderTestFolderPath.text = BootloaderTest46.folderDisplay(packageName)

        val patchStatus = binding.bootloaderWritePatchStatus
        if (testPatching) {
            patchStatus.isVisible = true
            patchStatus.text = getString(R.string.bootloader_write_patching)
            patchStatus.setTextColor(secondary)
        } else {
            patchStatus.isVisible = false
            patchStatus.text = ""
        }

        val status = binding.bootloaderWriteStatus
        val detail = binding.bootloaderWriteDetail
        val result = testResult
        when {
            testPatching -> {
                status.isVisible = true
                status.text = getString(R.string.bootloader_write_patching)
                status.setTextColor(secondary)
                detail.isVisible = false
                detail.text = ""
            }
            result == null -> {
                status.isVisible = false
                status.text = ""
                detail.isVisible = false
                detail.text = ""
            }
            else -> {
                status.isVisible = true
                val color = if (result.selfCheckOk) primary else error
                status.setTextColor(color)
                status.text = if (result.selfCheckOk) {
                    getString(R.string.bootloader_test_ok)
                } else {
                    getString(R.string.bootloader_test_failed_share)
                }
                detail.isVisible = true
                detail.text = result.summary
                detail.setTextColor(if (result.selfCheckOk) secondary else error)
            }
        }
        binding.bootloaderTestCopyButton.isEnabled = !testPatching &&
            result != null && result.summary.isNotBlank()
        binding.bootloaderTestShareButton.isEnabled = !testPatching &&
            result != null && result.files.isNotEmpty()
    }

    private fun renderWriteStep() {
        if (backupCheck !is BackupCheck.Verified) {
            binding.bootloaderWriteCard.isVisible = false
            return
        }
        binding.bootloaderWriteCard.isVisible = true
        val secondary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorOnSurfaceVariant,
        )
        // Hard lock: writing and restoring are turned off in this build.
        binding.bootloaderWriteButton.isEnabled = false
        binding.bootloaderRestoreButton.isEnabled = false
        binding.bootloaderRestoreStatus.text = ""
        binding.bootloaderRestoreStatus.setTextColor(secondary)
    }

    private fun renderFileRows(files: List<BackupFileInfo>?) {
        binding.bootloaderFilesGroup.isVisible = files != null
        if (files == null) {
            pathA = ""
            pathB = ""
            return
        }
        val base = getExternalFilesDir(null) ?: filesDir
        val a = files.firstOrNull { it.partition == "lk_a" }
        if (a != null) {
            pathA = BootloaderBackup.displayPath(base, "lk_a")
            binding.bootloaderLkAName.text = a.name
            binding.bootloaderLkASize.text =
                getString(R.string.bootloader_file_size, formatBytes(a.size), a.size)
            binding.bootloaderLkASha.text = a.sha256
            binding.bootloaderLkAPath.text = pathA
        }
        val b = files.firstOrNull { it.partition == "lk_b" }
        if (b != null) {
            pathB = BootloaderBackup.displayPath(base, "lk_b")
            binding.bootloaderLkBName.text = b.name
            binding.bootloaderLkBSize.text =
                getString(R.string.bootloader_file_size, formatBytes(b.size), b.size)
            binding.bootloaderLkBSha.text = b.sha256
            binding.bootloaderLkBPath.text = pathB
        }
    }

    private fun updateButtons() {
        binding.bootloaderBackupButton.isEnabled = supported && !busy
        binding.bootloaderExportButton.isEnabled =
            backupCheck is BackupCheck.Verified && !busy && !exporting
        val patchAllowed = backupCheck is BackupCheck.Verified &&
            supported &&
            lastRunCleanupOk &&
            !busy &&
            !testPatching
        binding.bootloaderWritePatchButton.isEnabled = patchAllowed
        // Hard lock: writing and restoring are turned off in this build.
        binding.bootloaderWriteButton.isEnabled = false
        binding.bootloaderRestoreButton.isEnabled = false
        binding.bootloaderTestCopyButton.isEnabled = !testPatching &&
            testResult?.summary?.isNotBlank() == true
        binding.bootloaderTestShareButton.isEnabled = !testPatching &&
            testResult?.files?.isNotEmpty() == true
    }

    private fun renderLog() {
        val entries = log.last(80)
        binding.bootloaderLogText.text = if (entries.isEmpty()) {
            getString(R.string.root_log_empty)
        } else {
            entries.joinToString("\n") { entry ->
                val mark = if (entry.ok) "" else "  [!]"
                "${entry.event}: ${entry.detail}$mark"
            }
        }
    }

    private fun confirmBackup() {
        if (busy) return
        val status = engine.status
        val gate = RootRunGate.check(status)
        if (gate is RunGate.Closed) {
            log.add("run", gate.reason, ok = false)
            renderLog()
            return
        }
        val profile = (status as RootStatus.Matched).profile
        val facts = RootDevice.readFacts()
        if (facts.kernel.trim() != profile.kernel) {
            log.add("run", "Kernel changed since the match. Run refused.", ok = false)
            renderLog()
            return
        }
        // Same warning dialog, checkboxes and buttons as the Root screen.
        RootConfirmDialog(this) { startBackup(profile) }.show()
    }

    private fun startBackup(profile: RootProfile) {
        if (busy) return
        busy = true
        exportMessage = null
        exportOk = true
        renderExportStatus()
        updateButtons()
        lastRunCleanupOk = true
        binding.bootloaderRunText.text = getString(R.string.bootloader_run_running)
        binding.bootloaderRunText.setTextColor(
            MaterialColors.getColor(
                binding.root,
                com.google.android.material.R.attr.colorOnSurfaceVariant,
            ),
        )
        log.add("run", "Backup run confirmed for ${profile.name} (${profile.kernel}).")
        log.add("backup", "Start: read lk_a and lk_b only. No patch, no write, no flash.")
        renderLog()

        val stageDir = File(filesDir, STAGE_DIR)
        val targetDir = backupDir()
        lifecycleScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                runCatching { stageDir.deleteRecursively() }
                stageDir.mkdirs()
                RootRunRunner(this@BootloaderActivity, log).run(
                    profile,
                    mapOf("ZW_BOOTLOADER_DIR" to stageDir.absolutePath),
                )
            }
            val cleanupOk = BootloaderRunOutcome.cleanupConfirmed(outcome)
            lastRunCleanupOk = cleanupOk
            val check = withContext(Dispatchers.IO) {
                finishBackup(stageDir, targetDir, profile, outcome, cleanupOk)
            }
            busy = false
            backupCheck = check
            binding.bootloaderRunText.text = buildString {
                append(outcome)
                when (check) {
                    is BackupCheck.Verified -> append("\n")
                        .append(getString(R.string.bootloader_run_backup_ok))
                    is BackupCheck.Refused -> append("\n")
                        .append(getString(R.string.bootloader_run_backup_failed, check.reason))
                }
                if (!cleanupOk) append("\n").append(getString(R.string.bootloader_reboot_now))
            }
            binding.bootloaderRunText.setTextColor(
                if (cleanupOk && check is BackupCheck.Verified) {
                    MaterialColors.getColor(
                        binding.root,
                        com.google.android.material.R.attr.colorPrimary,
                    )
                } else {
                    MaterialColors.getColor(
                        binding.root,
                        com.google.android.material.R.attr.colorError,
                    )
                },
            )
            renderDevice(engine.status)
            renderBackup(check)
            updateButtons()
            renderLog()
        }
    }

    /** Runs off the main thread. Every step is logged in plain English. */
    private fun finishBackup(
        stageDir: File,
        targetDir: File,
        profile: RootProfile,
        outcome: String,
        cleanupOk: Boolean,
    ): BackupCheck {
        log.add("run", "Root run result: $outcome", ok = cleanupOk)
        val staged = BootloaderBackup.readFiles(stageDir)
        if (staged is BackupCheck.Refused) {
            log.add("backup", "No complete backup from the run: ${staged.reason}", ok = false)
            runCatching { stageDir.deleteRecursively() }
            return BackupCheck.Refused("The run did not save both files. ${staged.reason}")
        }
        staged as BackupCheck.Verified
        for (file in staged.files) {
            log.add("backup", "${file.name}: ${file.size} bytes saved by uid 0.")
            log.add("backup", "${file.name} SHA-256: ${file.sha256}")
        }
        val copied = runCatching {
            targetDir.mkdirs()
            for (file in staged.files) {
                val source = File(stageDir, file.name)
                val temp = File(targetDir, file.name + ".new")
                val target = File(targetDir, file.name)
                source.inputStream().use { input ->
                    temp.outputStream().use { output -> input.copyTo(output) }
                }
                if (target.exists()) target.delete()
                if (!temp.renameTo(target)) error("rename failed for ${file.name}")
            }
        }
        if (copied.isFailure) {
            log.add("backup", "Could not copy the files to files/bootloader/.", ok = false)
            runCatching { stageDir.deleteRecursively() }
            return BackupCheck.Refused(
                "The files could not be copied to the backup folder. Run the backup again.",
            )
        }
        log.add("backup", "Copied lk_a.img and lk_b.img to files/bootloader/.")
        val check = BootloaderBackup.createAndVerify(
            dir = targetDir,
            model = "${profile.name}, ${profile.model}",
            kernel = profile.kernel,
            expected = staged.files,
            createdAt = System.currentTimeMillis(),
        )
        runCatching { stageDir.deleteRecursively() }
        if (check is BackupCheck.Refused) {
            log.add("verify", "Backup not accepted: ${check.reason}", ok = false)
            return check
        }
        check as BackupCheck.Verified
        for (file in check.files) {
            log.add("verify", "${file.name} re-read hash matches: ${file.sha256}")
        }
        log.add("verify", "Backup record saved: files/bootloader/${BootloaderBackup.MANIFEST_NAME}")
        log.add("backup", "Backup verified for ${check.files.size} files.")
        return check
    }

    private fun exportBackup() {
        if (busy || exporting) return
        if (backupCheck !is BackupCheck.Verified) return
        exporting = true
        exportMessage = null
        renderExportStatus()
        updateButtons()
        log.add("export", "Export copy start: the two verified backup files.")
        renderLog()
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                BootloaderBackupExport.export(this@BootloaderActivity, backupDir())
            }
            exporting = false
            result.onSuccess { folder ->
                exportOk = true
                exportMessage = getString(R.string.bootloader_export_ok, folder)
                log.add("export", "Exported lk_a.img and lk_b.img to $folder")
            }.onFailure { error ->
                exportOk = false
                val reason = error.message ?: "unknown error"
                exportMessage = getString(R.string.bootloader_export_failed, reason)
                log.add("export", "Export failed: $reason", ok = false)
            }
            renderBackup(backupCheck)
            updateButtons()
            renderLog()
        }
    }

    private fun startTestPatch() {
        if (busy || testPatching) return
        if (backupCheck !is BackupCheck.Verified) {
            log.add("test", "No verified backup. Nothing was patched.", ok = false)
            renderLog()
            return
        }
        if (!supported || !lastRunCleanupOk) {
            log.add("test", "Step 2 is locked until the device check and cleanup pass.", ok = false)
            renderLog()
            return
        }
        testPatching = true
        testResult = null
        updateButtons()
        renderPatchStep()
        log.add(
            "test",
            "Step 2 patch start: read only the verified backups in files/bootloader/. " +
                "No root, no partition write.",
        )
        renderLog()
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { runTestPatch() }
            testPatching = false
            testResult = result
            for (file in result.files) {
                log.add("test", "Saved ${file.name}: ${file.length()} bytes")
            }
            if (result.selfCheckOk) {
                log.add("test", "self-check OK")
            } else {
                log.add(
                    "test",
                    "self-check FAILED: ${result.error ?: "see the summary"}",
                    ok = false,
                )
            }
            updateButtons()
            renderPatchStep()
            renderLog()
        }
    }

    /** Runs off the main thread. Patches only the two verified backups and
     * saves four files plus the log in files/bootloader-test/. It never calls
     * root and never opens a block device. */
    private fun runTestPatch(): BootloaderTestResult {
        val packageInfo = runCatching { packageManager.getPackageInfo(packageName, 0) }.getOrNull()
        @Suppress("DEPRECATION")
        val codeFromPackage = packageInfo?.versionCode?.toLong()
        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            packageInfo?.longVersionCode ?: BootloaderTest46.VERSION_CODE
        } else {
            codeFromPackage ?: BootloaderTest46.VERSION_CODE
        }
        val folder = File(getExternalFilesDir(null) ?: filesDir, BootloaderTest46.DIR_NAME)
        return BootloaderTestWriter.run(
            dir = folder,
            backupDir = backupDir(),
            appVersion = packageInfo?.versionName ?: BootloaderTest46.VERSION_NAME,
            versionCode = versionCode,
            codename = Build.DEVICE ?: BootloaderTest46.UNKNOWN,
            build = Build.DISPLAY ?: BootloaderTest46.UNKNOWN,
            buildFingerprint = Build.FINGERPRINT ?: BootloaderTest46.UNKNOWN,
            slotSuffix = slotSuffix.ifBlank { BootloaderTest46.UNKNOWN },
            activePartition = activePartition,
            packageName = packageName,
        )
    }

    private fun copyTestSummary() {
        val result = testResult ?: return
        if (result.summary.isBlank()) return
        val manager = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        manager.setPrimaryClip(ClipData.newPlainText("ZeroWipe bootloader test summary", result.summary))
        Toast.makeText(this, R.string.bootloader_test_copied, Toast.LENGTH_SHORT).show()
        log.add("test", "Copied the test summary.")
        renderLog()
    }

    private fun shareTestFiles() {
        val result = testResult
        val files = result?.files?.filter { it.isFile }.orEmpty()
        if (files.isEmpty()) {
            Toast.makeText(this, R.string.bootloader_test_no_share, Toast.LENGTH_SHORT).show()
            return
        }
        val failure = runCatching { BootloaderTestShare.share(this, files) }.exceptionOrNull()
        if (failure != null) {
            val reason = failure.message ?: "unknown error"
            log.add("test", "Share failed: $reason", ok = false)
            Toast.makeText(
                this,
                getString(R.string.bootloader_test_share_failed, reason),
                Toast.LENGTH_LONG,
            ).show()
        } else {
            log.add("test", "Opened the share sheet for ${files.size} files.")
        }
        renderLog()
    }

    private fun copyPath(partition: String) {
        val path = if (partition == "lk_a") pathA else pathB
        if (path.isBlank()) return
        val manager = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        manager.setPrimaryClip(ClipData.newPlainText("ZeroWipe bootloader path", path))
        Toast.makeText(this, R.string.bootloader_path_copied, Toast.LENGTH_SHORT).show()
        log.add("copy", "Copied the path of ${BootloaderBackup.imageName(partition)}.")
        renderLog()
    }

    private fun backupDir(): File =
        File(getExternalFilesDir(null) ?: filesDir, BootloaderBackup.DIR_NAME)

    private companion object {
        const val PREFS = "root_screen"
        const val KEY_LAST_KERNEL = "last_supported_kernel"
        const val STAGE_DIR = "bootloader_stage"
    }
}


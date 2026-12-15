/*
 * ZeroWipe
 * Copyright (C) 2026 Tripartitus
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
package com.tripartitus.zerowipe

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.view.MenuItem
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContract
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.google.android.material.color.MaterialColors
import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.databinding.ActivityBootloaderBinding
import com.tripartitus.zerowipe.root.BackupCheck
import com.tripartitus.zerowipe.root.BackupFileInfo
import com.tripartitus.zerowipe.root.BootloaderBackup
import com.tripartitus.zerowipe.root.BootloaderPatch
import com.tripartitus.zerowipe.root.BootloaderPatchStore
import com.tripartitus.zerowipe.root.BootloaderPatchedVerifier
import com.tripartitus.zerowipe.root.BootloaderRunOutcome
import com.tripartitus.zerowipe.root.BootloaderSlot
import com.tripartitus.zerowipe.root.BootloaderTest46
import com.tripartitus.zerowipe.root.BootloaderTestResult
import com.tripartitus.zerowipe.root.BootloaderTestWriter
import com.tripartitus.zerowipe.root.BootloaderUnlockGate
import com.tripartitus.zerowipe.root.BootloaderUpload
import com.tripartitus.zerowipe.root.PatchCheckResult
import com.tripartitus.zerowipe.root.RootAnswer
import com.tripartitus.zerowipe.root.RootEngine
import com.tripartitus.zerowipe.root.RootLog
import com.tripartitus.zerowipe.root.RootProfile
import com.tripartitus.zerowipe.root.RootProfiles
import com.tripartitus.zerowipe.root.RootRunGate
import com.tripartitus.zerowipe.root.RootStatus
import com.tripartitus.zerowipe.root.RunGate
import com.tripartitus.zerowipe.root.UploadCopyResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File

/**
 * Bootloader unlock, advanced screen. Step 1: device check and a verified
 * read-only backup of lk_a and lk_b. Step 2: guide for the web tool and a
 * strict check of the picked patched file. Step 3 in ZeroWipe 4.6 is TEST
 * ONLY: it patches the two verified backups on the phone, saves four files
 * and a log in files/bootloader-test/ and never writes lk_a, lk_b or any
 * block device. The write and restore paths are hard-locked and no code in
 * this build asks for root in Step 3. Nothing here flashes or reboots.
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

    private var patchChecking = false
    private var patchOutcome: PatchOutcome? = null
    private var uploadCopy: UploadCopyResult? = null
    private var loggedUploadKey: String? = null

    private var testPatching = false
    private var testResult: BootloaderTestResult? = null

    private val pickPatchedFile = registerForActivityResult(OpenDownloadsDocument()) { uri ->
        if (uri != null) handlePickedFile(uri)
    }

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
        binding.bootloaderOpenWebButton.setOnClickListener { openWebTool() }
        binding.bootloaderPickPatchButton.setOnClickListener { choosePatchedFile() }
        binding.bootloaderWritePatchButton.setOnClickListener { startTestPatch() }
        binding.bootloaderTestCopyButton.setOnClickListener { copyTestSummary() }
        binding.bootloaderTestShareButton.setOnClickListener { shareTestFiles() }
        // Hard lock: no click listener and the buttons stay disabled in this
        // test-only build. There is no write or restore code path in 4.6.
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
        binding.bootloaderPatchStatus.text = ""
        binding.bootloaderPatchDetail.text = ""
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
            val upload = withContext(Dispatchers.IO) { prepareUploadCopy(check, partition) }
            uploadCopy = upload
            logUploadCopy(upload)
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
        renderPatchCard()
        renderStep3()
    }

    private fun renderPatchCard() {
        val verified = backupCheck as? BackupCheck.Verified
        if (verified == null) {
            binding.bootloaderPatchCard.isVisible = false
            return
        }
        binding.bootloaderPatchCard.isVisible = true
        val error = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorError,
        )
        val secondary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorOnSurfaceVariant,
        )
        val partition = activePartition
        val source = partition?.let { active ->
            verified.files.firstOrNull { it.partition == active }
        }
        if (partition != null && source != null) {
            binding.bootloaderPatchSlotText.text = getString(
                R.string.bootloader_patch_source_title,
                BootloaderSlot.suffixForPartition(partition).orEmpty(),
            )
            binding.bootloaderPatchSourceName.text = source.name
            binding.bootloaderPatchSourceSha.text = source.sha256
            binding.bootloaderPatchSourceNote.text =
                getString(R.string.bootloader_patch_source_ready)
            binding.bootloaderPatchSourceNote.setTextColor(secondary)
        } else {
            binding.bootloaderPatchSlotText.text =
                getString(R.string.bootloader_patch_source_title_unknown)
            binding.bootloaderPatchSourceName.text = getString(R.string.bootloader_patch_unknown)
            binding.bootloaderPatchSourceSha.text = getString(R.string.bootloader_patch_unknown)
            binding.bootloaderPatchSourceNote.text =
                getString(R.string.bootloader_patch_source_unknown_slot)
            binding.bootloaderPatchSourceNote.setTextColor(error)
        }
        renderUploadCopy(partition, source != null)
        renderPatchResult()
    }

    private fun renderUploadCopy(partition: String?, sourceKnown: Boolean) {
        val error = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorError,
        )
        val secondary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorOnSurfaceVariant,
        )
        val unknown = getString(R.string.bootloader_patch_unknown)
        if (partition == null || !sourceKnown) {
            binding.bootloaderUploadName.text = unknown
            binding.bootloaderUploadSize.text = unknown
            binding.bootloaderUploadSha.text = unknown
            binding.bootloaderUploadNote.text =
                getString(R.string.bootloader_patch_source_unknown_slot)
            binding.bootloaderUploadNote.setTextColor(error)
            return
        }
        when (val upload = uploadCopy) {
            is UploadCopyResult.Ready -> {
                val info = upload.info
                binding.bootloaderUploadName.text = info.name
                binding.bootloaderUploadSize.text =
                    getString(R.string.bootloader_file_size, formatBytes(info.size), info.size)
                binding.bootloaderUploadSha.text = info.sha256
                binding.bootloaderUploadNote.text = getString(R.string.bootloader_upload_note)
                binding.bootloaderUploadNote.setTextColor(secondary)
            }
            is UploadCopyResult.Refused -> {
                binding.bootloaderUploadName.text = unknown
                binding.bootloaderUploadSize.text = unknown
                binding.bootloaderUploadSha.text = unknown
                binding.bootloaderUploadNote.text = upload.reason
                binding.bootloaderUploadNote.setTextColor(error)
            }
            null -> {
                binding.bootloaderUploadName.text = unknown
                binding.bootloaderUploadSize.text = unknown
                binding.bootloaderUploadSha.text = unknown
                binding.bootloaderUploadNote.text =
                    getString(R.string.bootloader_upload_waiting)
                binding.bootloaderUploadNote.setTextColor(error)
            }
        }
    }

    private fun renderPatchResult() {
        val status = binding.bootloaderPatchStatus
        val detail = binding.bootloaderPatchDetail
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
        if (patchChecking) {
            status.isVisible = true
            status.text = getString(R.string.bootloader_patch_checking)
            status.setTextColor(secondary)
            detail.isVisible = false
            detail.text = ""
            return
        }
        val outcome = patchOutcome
        if (outcome == null) {
            status.isVisible = false
            status.text = ""
            detail.isVisible = false
            detail.text = ""
            return
        }
        if (outcome.readError != null) {
            status.isVisible = true
            status.text = getString(R.string.bootloader_patch_read_failed)
            status.setTextColor(error)
            detail.isVisible = true
            detail.text = outcome.readError
            detail.setTextColor(error)
            return
        }
        val result = outcome.result
        if (result == null) {
            status.isVisible = false
            status.text = ""
            detail.isVisible = false
            detail.text = ""
            return
        }
        status.isVisible = true
        detail.isVisible = true
        if (result.ok) {
            status.text = getString(R.string.bootloader_patch_ok)
            status.setTextColor(primary)
            detail.text = buildString {
                append(
                    getString(
                        R.string.bootloader_patch_ready_size,
                        formatBytes(result.paddedSize),
                        result.paddedSize,
                    ),
                )
                append("\n").append(getString(R.string.bootloader_sha_label))
                append("\n").append(result.paddedSha256)
                append("\n").append(getString(R.string.bootloader_patch_next_later))
                if (outcome.saveError != null) {
                    append("\n").append(outcome.saveError)
                } else if (!outcome.savedPath.isNullOrBlank()) {
                    append("\n").append(getString(R.string.bootloader_patch_saved))
                }
            }
            detail.setTextColor(if (outcome.saveError != null) error else primary)
        } else {
            status.text = getString(R.string.bootloader_patch_fail)
            status.setTextColor(error)
            detail.text = result.reason.orEmpty()
            detail.setTextColor(error)
        }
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
        val patchAllowed = backupCheck is BackupCheck.Verified &&
            activePartition != null &&
            uploadCopy is UploadCopyResult.Ready &&
            lastRunCleanupOk &&
            !busy &&
            !patchChecking
        binding.bootloaderOpenWebButton.isEnabled = patchAllowed
        binding.bootloaderPickPatchButton.isEnabled = patchAllowed
        val step3Base = backupCheck is BackupCheck.Verified &&
            supported &&
            lastRunCleanupOk &&
            !busy &&
            !testPatching
        binding.bootloaderWritePatchButton.isEnabled = step3Base && !patchChecking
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
        patchOutcome = null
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
            val upload = withContext(Dispatchers.IO) {
                prepareUploadCopy(check, activePartition)
            }
            busy = false
            backupCheck = check
            uploadCopy = upload
            logUploadCopy(upload)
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

    private fun prepareUploadCopy(check: BackupCheck, partition: String?): UploadCopyResult? {
        if (check !is BackupCheck.Verified || partition == null) return null
        return BootloaderUpload.prepare(
            dir = File(backupDir(), BootloaderPatch.UPLOAD_DIR_NAME),
            activePartition = partition,
            sourceFile = BootloaderBackup.imageFile(backupDir(), partition),
        )
    }

    private fun logUploadCopy(upload: UploadCopyResult?) {
        when (upload) {
            null -> loggedUploadKey = null
            is UploadCopyResult.Ready -> {
                val info = upload.info
                val key = "ok|${info.name}|${info.size}|${info.sha256}"
                if (loggedUploadKey == key) return
                loggedUploadKey = key
                log.add(
                    "upload",
                    "Upload copy ${info.name}: ${info.size} bytes, " +
                        "saved in files/bootloader/upload/.",
                )
                log.add("upload", "${info.name} SHA-256: ${info.sha256}")
                log.add(
                    "upload",
                    "Real image size ${info.size} bytes. Removed ${info.removedZeros} zero bytes " +
                        "after the LK image. lk_a and lk_b are not changed.",
                )
            }
            is UploadCopyResult.Refused -> {
                val key = "refused|${upload.reason}"
                if (loggedUploadKey == key) return
                loggedUploadKey = key
                log.add("upload", "Cannot make the upload copy: ${upload.reason}", ok = false)
            }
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

    private fun openWebTool() {
        if (busy || patchChecking) return
        if (backupCheck !is BackupCheck.Verified) return
        if (activePartition == null) {
            log.add("patch", "Cannot open the web tool: the active slot is unknown.", ok = false)
            renderLog()
            return
        }
        log.add("patch", "Opened the web tool: ${BootloaderSlot.WEB_TOOL_URL}")
        renderLog()
        runCatching {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(BootloaderSlot.WEB_TOOL_URL)))
        }.onFailure {
            log.add("patch", "No browser app could open the web tool.", ok = false)
            renderLog()
        }
    }

    private fun choosePatchedFile() {
        if (busy || patchChecking) return
        if (backupCheck !is BackupCheck.Verified) return
        if (activePartition == null) {
            log.add("patch", "Cannot open the picker: the active slot is unknown.", ok = false)
            renderLog()
            return
        }
        runCatching { pickPatchedFile.launch(Unit) }.onFailure {
            log.add("patch", "No file picker is available.", ok = false)
            renderLog()
        }
    }

    private fun handlePickedFile(uri: Uri) {
        if (busy || patchChecking) return
        if (backupCheck !is BackupCheck.Verified) return
        val active = activePartition ?: return
        patchChecking = true
        patchOutcome = null
        renderPatchResult()
        updateButtons()
        log.add("patch", "Picked a file. Running the five checks.")
        renderLog()
        lifecycleScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                runPatchCheck(uri, active)
            }
            patchChecking = false
            patchOutcome = outcome
            if (outcome.readError != null) {
                log.add("patch check", "read: FAILED: ${outcome.readError}", ok = false)
            } else {
                val result = outcome.result
                if (result != null) {
                    for (line in result.checks) {
                        log.add("patch check", "${line.kind}: ${line.log}", ok = line.ok)
                    }
                    if (result.ok) {
                        log.add(
                            "patch",
                            "Ready file: ${result.paddedSize} bytes, SHA-256 ${result.paddedSha256}",
                        )
                        if (outcome.saveError == null) {
                            log.add("patch", "Saved copy: ${outcome.savedPath.orEmpty()}")
                            log.add(
                                "patch",
                                "Patch record saved: files/bootloader/${BootloaderPatch.DIR_NAME}/" +
                                    BootloaderPatch.RECORD_NAME,
                            )
                        } else {
                            log.add("patch", "Could not save: ${outcome.saveError}", ok = false)
                        }
                    } else {
                        log.add("patch check", "result: refused; nothing was written", ok = false)
                    }
                }
            }
            renderPatchResult()
            updateButtons()
            renderLog()
        }
    }

    private fun runPatchCheck(uri: Uri, active: String): PatchOutcome {
        return try {
            val pickedName = queryDisplayName(uri)
            val bytes = readPickedBytes(uri)
            val other = BootloaderBackup.PARTITIONS.first { it != active }
            val uploadFile = File(
                File(backupDir(), BootloaderPatch.UPLOAD_DIR_NAME),
                BootloaderUpload.nameFor(active),
            )
            val result = BootloaderPatchedVerifier.verify(
                activePartition = active,
                sourceFile = BootloaderBackup.imageFile(backupDir(), active),
                otherFile = BootloaderBackup.imageFile(backupDir(), other),
                uploadFile = uploadFile,
                pickedName = pickedName,
                picked = bytes,
            )
            if (!result.ok) return PatchOutcome(result = result)
            val padded = BootloaderPatchedVerifier.padToRequiredSize(bytes)
            val patchedDir = File(backupDir(), BootloaderPatch.DIR_NAME)
            val saved = BootloaderPatchStore.saveAccepted(patchedDir, result, padded)
            if (saved.isSuccess) {
                val file = saved.getOrThrow()
                PatchOutcome(
                    result = result,
                    savedPath = "files/bootloader/${BootloaderPatch.DIR_NAME}/${file.name}",
                )
            } else {
                PatchOutcome(
                    result = result,
                    saveError = saved.exceptionOrNull()?.message
                        ?: "Could not save the patched copy.",
                )
            }
        } catch (e: Exception) {
            PatchOutcome(readError = e.message ?: "The picked file could not be read.")
        }
    }

    private fun queryDisplayName(uri: Uri): String {
        val queried = runCatching {
            val projection = arrayOf(OpenableColumns.DISPLAY_NAME)
            contentResolver.query(uri, projection, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (index >= 0) cursor.getString(index)?.trim().orEmpty() else ""
                } else {
                    ""
                }
            } ?: ""
        }.getOrDefault("")
        return queried.ifBlank {
            uri.lastPathSegment?.substringAfterLast('/') ?: "lk-patched.img"
        }
    }

    private fun readPickedBytes(uri: Uri): ByteArray {
        val max = (BootloaderPatch.REQUIRED_SIZE + 1L).toInt()
        val input = contentResolver.openInputStream(uri)
            ?: error("Android did not open the picked file.")
        input.use { stream ->
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            var total = 0
            while (total < max) {
                val want = minOf(buffer.size, max - total)
                val read = stream.read(buffer, 0, want)
                if (read <= 0) break
                out.write(buffer, 0, read)
                total += read
            }
            return out.toByteArray()
        }
    }

    private fun renderStep3() {
        if (backupCheck !is BackupCheck.Verified) {
            binding.bootloaderWriteCard.isVisible = false
            return
        }
        binding.bootloaderWriteCard.isVisible = true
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
        binding.bootloaderWriteButton.isEnabled = false
        binding.bootloaderRestoreButton.isEnabled = false
        binding.bootloaderRestoreStatus.text = ""
        binding.bootloaderRestoreStatus.setTextColor(secondary)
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

    private fun startTestPatch() {
        if (busy || testPatching) return
        if (backupCheck !is BackupCheck.Verified) {
            log.add("test", "No verified backup. Nothing was patched.", ok = false)
            renderLog()
            return
        }
        if (!supported || !lastRunCleanupOk) {
            log.add("test", "Step 3 is locked until the device check and cleanup pass.", ok = false)
            renderLog()
            return
        }
        testPatching = true
        testResult = null
        updateButtons()
        renderStep3()
        log.add(
            "test",
            "Test patch start: read only the verified backups in files/bootloader/. " +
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
            renderStep3()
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

    private data class PatchOutcome(
        val result: PatchCheckResult? = null,
        val savedPath: String? = null,
        val saveError: String? = null,
        val readError: String? = null,
    )

    private companion object {
        const val PREFS = "root_screen"
        const val KEY_LAST_KERNEL = "last_supported_kernel"
        const val STAGE_DIR = "bootloader_stage"
    }
}

/** Opens the system file picker at Downloads and returns the picked file URI. */
private class OpenDownloadsDocument : ActivityResultContract<Unit, Uri?>() {
    override fun createIntent(context: Context, input: Unit): Intent =
        Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(DocumentsContract.EXTRA_INITIAL_URI, DOWNLOADS_URI)
        }

    override fun parseResult(resultCode: Int, intent: Intent?): Uri? =
        if (resultCode == Activity.RESULT_OK) intent?.data else null

    private companion object {
        val DOWNLOADS_URI: Uri =
            Uri.parse("content://com.android.providers.downloads.documents/root/downloads")
    }
}

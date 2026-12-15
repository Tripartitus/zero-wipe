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
import com.tripartitus.zerowipe.root.Bootloader45
import com.tripartitus.zerowipe.root.BootloaderBackup
import com.tripartitus.zerowipe.root.BootloaderPatch
import com.tripartitus.zerowipe.root.BootloaderPatchEngine
import com.tripartitus.zerowipe.root.BootloaderPatchResult
import com.tripartitus.zerowipe.root.BootloaderPatchStore
import com.tripartitus.zerowipe.root.BootloaderPatchedVerifier
import com.tripartitus.zerowipe.root.BootloaderRunOutcome
import com.tripartitus.zerowipe.root.BootloaderSlot
import com.tripartitus.zerowipe.root.BootloaderUnlockGate
import com.tripartitus.zerowipe.root.BootloaderUpload
import com.tripartitus.zerowipe.root.BootloaderWriteImages
import com.tripartitus.zerowipe.root.BootloaderWritePlan
import com.tripartitus.zerowipe.root.BootloaderWriteResult
import com.tripartitus.zerowipe.root.BootloaderWriteStage
import com.tripartitus.zerowipe.root.BootloaderWriteVerifier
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
import com.tripartitus.zerowipe.root.WriteOperation
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File

/**
 * Bootloader unlock, advanced screen. Step 1: device check and a verified
 * read-only backup of lk_a and lk_b. Step 2: guide for the web tool and a
 * strict check of the picked patched file. Step 3: patches the two verified
 * backups on the phone (lk-unlock cert2 override plus an optional
 * lkpatcher-style custom hex list), accepts only the two exact recorded
 * result hashes by SHA-256, writes lk_a and lk_b through the temporary-root
 * native helper, re-reads and compares both hashes, and can restore the two
 * original backups. Nothing here flashes or reboots into fastboot.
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

    private var patching45 = false
    private var patched45A: PickedSlot = PickedSlot.None
    private var patched45B: PickedSlot = PickedSlot.None
    private var activeWrite: WriteOperation? = null
    private var writeOutput: WriteOutput? = null
    private var restoreOutput: WriteOutput? = null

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
        binding.bootloaderExportButton.isEnabled = false
        binding.bootloaderExportButton.setOnClickListener { exportCopies() }
        binding.bootloaderOpenWebButton.setOnClickListener { openWebTool() }
        binding.bootloaderPickPatchButton.setOnClickListener { choosePatchedFile() }
        binding.bootloaderWritePatchButton.setOnClickListener { startPatch45() }
        binding.bootloaderWriteButton.setOnClickListener { confirmWrite() }
        binding.bootloaderRestoreButton.setOnClickListener { confirmRestore() }
        binding.bootloaderWriteCard.isVisible = false
        binding.bootloaderWriteExpectedA.text =
            getString(R.string.bootloader_write_expected_sha, Bootloader45.SHA_A)
        binding.bootloaderWriteExpectedB.text =
            getString(R.string.bootloader_write_expected_sha, Bootloader45.SHA_B)
        binding.bootloaderWriteKeyNote.text =
            getString(R.string.bootloader_write_key_note, Bootloader45.KEY_FINGERPRINT)
        binding.bootloaderWriteStatus.text = ""
        binding.bootloaderWriteDetail.text = ""
        binding.bootloaderWritePatchStatus.text = ""
        binding.bootloaderWritePatchStatus.isVisible = false
        binding.bootloaderRestoreStatus.text = ""
        binding.bootloaderRunText.text = ""
        binding.bootloaderExportResult.text = ""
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
            val loaded45 = withContext(Dispatchers.IO) { loadAccepted45() }
            if (loaded45.first != null) {
                patched45A = loaded45.first!!
            } else if (patched45A !is PickedSlot.Refused) {
                patched45A = PickedSlot.None
            }
            if (loaded45.second != null) {
                patched45B = loaded45.second!!
            } else if (patched45B !is PickedSlot.Refused) {
                patched45B = PickedSlot.None
            }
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
        binding.bootloaderExportButton.isEnabled = check is BackupCheck.Verified && !busy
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
        binding.bootloaderExportButton.isEnabled = backupCheck is BackupCheck.Verified && !busy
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
            !patching45
        binding.bootloaderWritePatchButton.isEnabled = step3Base && !patchChecking
        binding.bootloaderWriteButton.isEnabled = step3Base &&
            !patchChecking &&
            patched45A is PickedSlot.Accepted &&
            patched45B is PickedSlot.Accepted
        binding.bootloaderRestoreButton.isEnabled = step3Base && !patchChecking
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

    private fun exportCopies() {
        if (busy) return
        if (backupCheck !is BackupCheck.Verified) return
        busy = true
        updateButtons()
        binding.bootloaderExportResult.text = getString(R.string.bootloader_export_running)
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                BootloaderExport.export(this@BootloaderActivity, backupDir())
            }
            busy = false
            val text = when (result) {
                is ExportResult.Ok -> {
                    log.add("export", "Copied lk_a.img and lk_b.img to ${result.folder}/.")
                    getString(R.string.bootloader_export_ok, result.folder)
                }
                is ExportResult.Unavailable -> {
                    log.add("export", result.reason, ok = false)
                    result.reason
                }
                is ExportResult.Failed -> {
                    log.add("export", result.reason, ok = false)
                    result.reason
                }
            }
            binding.bootloaderExportResult.text = text
            updateButtons()
            renderLog()
        }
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
        binding.bootloaderWriteExpectedA.text =
            getString(R.string.bootloader_write_expected_sha, Bootloader45.SHA_A)
        binding.bootloaderWriteExpectedB.text =
            getString(R.string.bootloader_write_expected_sha, Bootloader45.SHA_B)
        binding.bootloaderWriteKeyNote.text =
            getString(R.string.bootloader_write_key_note, Bootloader45.KEY_FINGERPRINT)

        renderPatched45Status(patched45A, "lk_a", binding.bootloaderWriteStatusA, primary, error, secondary)
        renderPatched45Status(patched45B, "lk_b", binding.bootloaderWriteStatusB, primary, error, secondary)
        val patchStatus = binding.bootloaderWritePatchStatus
        if (patching45) {
            patchStatus.isVisible = true
            patchStatus.text = getString(R.string.bootloader_write_patching)
            patchStatus.setTextColor(secondary)
        } else {
            patchStatus.isVisible = false
            patchStatus.text = ""
        }

        val writeStatus = binding.bootloaderWriteStatus
        val writeDetail = binding.bootloaderWriteDetail
        when {
            busy && activeWrite == WriteOperation.WRITE -> {
                writeStatus.isVisible = true
                writeStatus.text = getString(R.string.bootloader_write_running)
                writeStatus.setTextColor(secondary)
                writeDetail.isVisible = false
                writeDetail.text = ""
            }
            writeOutput != null -> {
                val out = writeOutput!!
                writeStatus.isVisible = true
                writeStatus.text = out.message
                writeStatus.setTextColor(if (out.ok) primary else error)
                writeDetail.isVisible = out.detail.isNotBlank()
                writeDetail.text = out.detail
                writeDetail.setTextColor(secondary)
            }
            else -> {
                writeStatus.isVisible = false
                writeStatus.text = ""
                writeDetail.isVisible = false
                writeDetail.text = ""
            }
        }

        val restoreStatus = binding.bootloaderRestoreStatus
        when {
            busy && activeWrite == WriteOperation.RESTORE -> {
                restoreStatus.text = getString(R.string.bootloader_restore_running)
                restoreStatus.setTextColor(secondary)
            }
            restoreOutput != null -> {
                val out = restoreOutput!!
                restoreStatus.text = if (out.detail.isBlank()) {
                    out.message
                } else {
                    out.message + "\n" + out.detail
                }
                restoreStatus.setTextColor(if (out.ok) primary else error)
            }
            else -> {
                restoreStatus.text = ""
                restoreStatus.setTextColor(secondary)
            }
        }
    }

    private fun renderPatched45Status(
        slot: PickedSlot,
        partition: String,
        view: android.widget.TextView,
        primary: Int,
        error: Int,
        secondary: Int,
    ) {
        when (slot) {
            is PickedSlot.None -> {
                view.text = getString(R.string.bootloader_write_patch_waiting)
                view.setTextColor(secondary)
            }
            is PickedSlot.Accepted -> {
                view.text = getString(
                    R.string.bootloader_write_patch_result,
                    slot.fileName,
                    slot.size,
                ) + "\n" + getString(R.string.bootloader_write_patch_result_sha, slot.sha256)
                view.setTextColor(primary)
            }
            is PickedSlot.Refused -> {
                view.text = getString(R.string.bootloader_write_patch_bad, slot.reason)
                view.setTextColor(error)
            }
        }
    }

    private fun loadAccepted45(): Pair<PickedSlot?, PickedSlot?> {
        fun load(partition: String): PickedSlot? {
            val file = File(patched45Dir(), Bootloader45.stagedName(partition))
            if (!file.isFile) return null
            val size = file.length()
            val hash = runCatching { BootloaderBackup.sha256(file) }.getOrNull()
            val check = BootloaderWriteImages.check(
                partition = partition,
                pickedName = Bootloader45.fileName(partition),
                size = size,
                sha256 = hash.orEmpty(),
            )
            if (check.ok) {
                return PickedSlot.Accepted(Bootloader45.fileName(partition), size, check.sha256)
            }
            runCatching { file.delete() }
            return null
        }
        return load("lk_a") to load("lk_b")
    }

    private fun startPatch45() {
        if (busy || patching45) return
        if (backupCheck !is BackupCheck.Verified) {
            log.add("patch", "No verified backup. Nothing was patched.", ok = false)
            renderLog()
            return
        }
        patching45 = true
        writeOutput = null
        patched45A = PickedSlot.None
        patched45B = PickedSlot.None
        updateButtons()
        renderStep3()
        log.add(
            "patch",
            "Patch start: only the verified backups in files/bootloader/ are read. " +
                "No ready-made patched file is used.",
        )
        renderLog()
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { patchVerifiedBackups() }
            patching45 = false
            patched45A = result.slots["lk_a"] ?: PickedSlot.None
            patched45B = result.slots["lk_b"] ?: PickedSlot.None
            for (line in result.lines) {
                log.add("patch", line.text, ok = line.ok)
            }
            renderStep3()
            updateButtons()
            renderLog()
        }
    }

    /** Runs off the main thread. Patches only the app's verified backups and
     * saves the two 16,777,216-byte results in files/patched45/ after their
     * recorded SHA-256 values match. */
    private fun patchVerifiedBackups(): Patch45Run {
        val lines = ArrayList<PatchLogLine>()
        val slots = linkedMapOf<String, PickedSlot>()
        val dir = patched45Dir()
        val checkNow = BootloaderBackup.verifyExisting(backupDir())
        if (checkNow !is BackupCheck.Verified) {
            val reason = "The verified backup is not valid now. Run the backup again. " +
                "Nothing was patched."
            lines += PatchLogLine(reason, false)
            return Patch45Run(
                slots = linkedMapOf(
                    "lk_a" to PickedSlot.Refused(reason),
                    "lk_b" to PickedSlot.Refused(reason),
                ),
                lines = lines,
            )
        }
        val prepareError = runCatching {
            if (dir.exists() && !dir.deleteRecursively()) {
                error("Could not clear the old patched files.")
            }
            if (!dir.exists() && !dir.mkdirs()) {
                error("Could not make files/patched45/.")
            }
            if (!dir.isDirectory) error("files/patched45/ is not a folder.")
        }.exceptionOrNull()
        if (prepareError != null) {
            val reason = prepareError.message ?: "Could not prepare the patched folder."
            lines += PatchLogLine(reason, false)
            return Patch45Run(
                slots = linkedMapOf(
                    "lk_a" to PickedSlot.Refused(reason),
                    "lk_b" to PickedSlot.Refused(reason),
                ),
                lines = lines,
            )
        }

        var failed = false
        for (partition in BootloaderBackup.PARTITIONS) {
            val source = BootloaderBackup.imageFile(backupDir(), partition)
            val sourceBytes = runCatching { source.readBytes() }.getOrElse {
                failed = true
                val reason = "Could not read the verified backup for $partition. " +
                    "Nothing was patched."
                slots[partition] = PickedSlot.Refused(reason)
                lines += PatchLogLine("$partition refused: $reason", false)
                continue
            }
            when (val result = BootloaderPatchEngine.patchVerifiedBackup(partition, sourceBytes)) {
                is BootloaderPatchResult.Refused -> {
                    failed = true
                    slots[partition] = PickedSlot.Refused(result.reason)
                    lines += PatchLogLine("$partition refused: ${result.reason}", false)
                }
                is BootloaderPatchResult.Ready -> {
                    val check = BootloaderWriteImages.checkBytes(
                        partition = partition,
                        pickedName = Bootloader45.fileName(partition),
                        bytes = result.bytes,
                    )
                    if (!check.ok) {
                        failed = true
                        val reason = check.reason ?: "The patched result hash did not match."
                        slots[partition] = PickedSlot.Refused(reason)
                        lines += PatchLogLine("$partition refused: $reason", false)
                        continue
                    }
                    val target = File(dir, Bootloader45.stagedName(partition))
                    val temp = File(dir, ".${partition}.part")
                    val saved = runCatching {
                        temp.writeBytes(result.bytes)
                        if (target.exists() && !target.delete()) {
                            error("Could not replace the old patched file for $partition.")
                        }
                        if (!temp.renameTo(target)) {
                            error("Could not save the patched file for $partition.")
                        }
                        val savedHash = BootloaderBackup.sha256(target)
                        if (target.length() != Bootloader45.SIZE ||
                            savedHash != Bootloader45.EXPECTED.getValue(partition)
                        ) {
                            error("The saved patched file for $partition did not match its recorded SHA-256.")
                        }
                        savedHash
                    }
                    if (saved.isFailure) {
                        failed = true
                        runCatching { temp.delete() }
                        runCatching { target.delete() }
                        val reason = saved.exceptionOrNull()?.message
                            ?: "Could not save the patched result for $partition."
                        slots[partition] = PickedSlot.Refused(reason)
                        lines += PatchLogLine("$partition refused: $reason", false)
                    } else {
                        val savedHash = saved.getOrThrow()
                        slots[partition] = PickedSlot.Accepted(
                            Bootloader45.fileName(partition),
                            target.length(),
                            savedHash,
                        )
                        lines += PatchLogLine(
                            "$partition patched on phone: raw ${result.info.rawSize} bytes; " +
                                "ready ${target.length()} bytes; SHA-256 $savedHash; " +
                                "key offset 0x${result.info.keyOffset.toString(16)}; " +
                                "cert2 override ${result.info.overriddenPartitions.joinToString(",")}; " +
                                "custom patches ${result.info.customPatchOffsets.size}",
                            true,
                        )
                    }
                }
            }
        }
        if (failed) {
            runCatching { dir.deleteRecursively() }
            for (partition in BootloaderBackup.PARTITIONS) {
                if (slots[partition] is PickedSlot.Accepted) {
                    slots[partition] = PickedSlot.None
                }
            }
            lines += PatchLogLine(
                "Patch stopped. No patched result is ready for writing. The backups are unchanged.",
                false,
            )
        }
        return Patch45Run(slots, lines)
    }

    private fun matchedProfileOrLog(): RootProfile? {
        val status = engine.status
        val gate = RootRunGate.check(status)
        if (gate is RunGate.Closed) {
            log.add("run", gate.reason, ok = false)
            renderLog()
            return null
        }
        val profile = (status as RootStatus.Matched).profile
        val facts = RootDevice.readFacts()
        if (facts.kernel.trim() != profile.kernel) {
            log.add("run", "Kernel changed since the match. Run refused.", ok = false)
            renderLog()
            return null
        }
        return profile
    }

    private fun confirmWrite() {
        if (busy || patching45) return
        if (backupCheck !is BackupCheck.Verified) {
            log.add("write", "No verified backup. Nothing was written.", ok = false)
            renderLog()
            return
        }
        if (patched45A !is PickedSlot.Accepted || patched45B !is PickedSlot.Accepted) {
            log.add(
                "write",
                "Patch both verified backups on the phone first. Nothing was written.",
                ok = false,
            )
            renderLog()
            return
        }
        val profile = matchedProfileOrLog() ?: return
        BootloaderWriteConfirmDialog(this, WriteOperation.WRITE) {
            RootConfirmDialog(this) { startWriteRun(profile, WriteOperation.WRITE) }.show()
        }.show()
    }

    private fun confirmRestore() {
        if (busy || patching45) return
        if (backupCheck !is BackupCheck.Verified) {
            log.add("write", "No verified backup. Restore is not possible.", ok = false)
            renderLog()
            return
        }
        val profile = matchedProfileOrLog() ?: return
        BootloaderWriteConfirmDialog(this, WriteOperation.RESTORE) {
            RootConfirmDialog(this) { startWriteRun(profile, WriteOperation.RESTORE) }.show()
        }.show()
    }

    private fun startWriteRun(profile: RootProfile, operation: WriteOperation) {
        if (busy) return
        val verified = backupCheck as? BackupCheck.Verified
        if (verified == null) {
            log.add("write", "No verified backup. Nothing was written.", ok = false)
            renderLog()
            return
        }
        val expected = if (operation == WriteOperation.WRITE) {
            BootloaderWritePlan.patchedExpected()
        } else {
            BootloaderWritePlan.restoreExpected(verified)
        }
        if (expected == null) {
            log.add("write", "The backup record has no valid SHA-256 values. Nothing was written.", ok = false)
            renderLog()
            return
        }
        val sources = if (operation == WriteOperation.WRITE) {
            linkedMapOf(
                "lk_a" to File(patched45Dir(), Bootloader45.stagedName("lk_a")),
                "lk_b" to File(patched45Dir(), Bootloader45.stagedName("lk_b")),
            )
        } else {
            linkedMapOf(
                "lk_a" to BootloaderBackup.imageFile(backupDir(), "lk_a"),
                "lk_b" to BootloaderBackup.imageFile(backupDir(), "lk_b"),
            )
        }
        busy = true
        activeWrite = operation
        if (operation == WriteOperation.WRITE) {
            writeOutput = null
        } else {
            restoreOutput = null
        }
        updateButtons()
        renderStep3()
        log.add(
            "write",
            if (operation == WriteOperation.WRITE) {
                "Write confirmed for ${profile.name} (${profile.kernel})."
            } else {
                "Restore confirmed for ${profile.name} (${profile.kernel})."
            },
        )
        renderLog()
        val stageDir = File(filesDir, STAGE_WRITE_DIR)
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                executeWriteRun(profile, operation, expected, sources, stageDir)
            }
            busy = false
            activeWrite = null
            if (operation == WriteOperation.WRITE) {
                writeOutput = result
            } else {
                restoreOutput = result
            }
            val backupAfter = withContext(Dispatchers.IO) {
                BootloaderBackup.verifyExisting(backupDir())
            }
            backupCheck = backupAfter
            val loaded = withContext(Dispatchers.IO) { loadAccepted45() }
            if (loaded.first != null) {
                patched45A = loaded.first!!
            } else if (patched45A !is PickedSlot.Refused) {
                patched45A = PickedSlot.None
            }
            if (loaded.second != null) {
                patched45B = loaded.second!!
            } else if (patched45B !is PickedSlot.Refused) {
                patched45B = PickedSlot.None
            }
            renderDevice(engine.status)
            renderBackup(backupCheck)
            updateButtons()
            renderLog()
        }
    }

    /** Runs off the main thread. Every step is logged with hashes. */
    @Suppress("UNUSED_PARAMETER")
    private fun executeWriteRun(
        profile: RootProfile,
        operation: WriteOperation,
        expected: Map<String, String>,
        sources: Map<String, File>,
        stageDir: File,
    ): WriteOutput {
        val verb = if (operation == WriteOperation.WRITE) "Write" else "Restore"
        log.add("write", "$verb start: root run with staged files only.")
        for (partition in BootloaderBackup.PARTITIONS) {
            log.add("write", "$verb source $partition: ${sources[partition]?.absolutePath}")
            log.add("write", "$verb expected $partition SHA-256: ${expected[partition]}")
        }
        val prepared = BootloaderWriteStage.prepare(stageDir, sources, expected)
        if (prepared.isFailure) {
            val reason = prepared.exceptionOrNull()?.message ?: "The files could not be staged."
            log.add("write", "$verb not started: $reason", ok = false)
            BootloaderWriteStage.cleanup(stageDir)
            return WriteOutput(operation, false, "$verb not started: $reason", "")
        }
        val staged = prepared.getOrThrow()
        for (info in staged) {
            log.add(
                "write",
                "Staged ${info.name}: ${info.size} bytes, SHA-256 ${info.sha256}",
            )
        }
        val resultFile = File(stageDir, WRITE_RESULT_NAME)
        val env = mapOf(
            "ZW_BOOTLOADER_WRITE_DIR" to stageDir.absolutePath,
            "ZW_BOOTLOADER_WRITE_SHA_A" to expected.getValue("lk_a"),
            "ZW_BOOTLOADER_WRITE_SHA_B" to expected.getValue("lk_b"),
            "ZW_BOOTLOADER_WRITE_RESULT" to resultFile.absolutePath,
        )
        val outcome = RootRunRunner(this@BootloaderActivity, log).run(profile, env)
        val cleanupOk = BootloaderRunOutcome.cleanupConfirmed(outcome)
        log.add("run", "Root run result: $outcome", ok = cleanupOk)

        val resultText = runCatching {
            if (resultFile.isFile) resultFile.readText() else null
        }.getOrNull()
        val native = resultText?.let { BootloaderWriteResult.parse(it) }
        if (resultText == null) {
            log.add("write", "Native write result file is missing.", ok = false)
        } else if (native == null) {
            log.add("write", "Native write result file is not valid.", ok = false)
        } else {
            log.add("write", "Native write reply: ${native.reply}", ok = native.reply == "ok")
            for (partition in BootloaderBackup.PARTITIONS) {
                val slot = native.slots[partition]
                if (slot == null) {
                    log.add("write", "Native result has no entry for $partition.", ok = false)
                } else {
                    val ok = slot.status == "ok" && slot.verified
                    log.add(
                        "write",
                        "$partition: status=${slot.status}, errno=${slot.errno}, " +
                            "bytes=${slot.bytes}, wrote=${slot.wrote}, verified=${slot.verified}",
                        ok = ok,
                    )
                }
            }
        }

        val readback = LinkedHashMap<String, String?>()
        for (partition in BootloaderBackup.PARTITIONS) {
            val file = File(stageDir, "readback_${partition}.img")
            val hash = if (file.isFile) {
                runCatching { BootloaderBackup.sha256(file) }.getOrNull()
            } else {
                null
            }
            readback[partition] = hash
            if (hash != null) {
                val match = hash == expected[partition]
                log.add(
                    "verify",
                    "$partition read-back re-read: ${file.length()} bytes, SHA-256 $hash; " +
                        "match=${if (match) "yes" else "NO"}",
                    ok = match,
                )
            } else {
                log.add("verify", "$partition read-back file is missing or unreadable.", ok = false)
            }
        }

        val evaluation = BootloaderWriteVerifier.evaluate(operation, expected, native, readback)
        log.add("write", evaluation.message, ok = evaluation.ok)

        val backupAfter = BootloaderBackup.verifyExisting(backupDir())
        var backupDetail = ""
        if (backupAfter is BackupCheck.Verified) {
            val hashes = backupAfter.files.joinToString("; ") { "${it.name}=${it.sha256}" }
            log.add("verify", "Original backups unchanged: $hashes")
            backupDetail = buildString {
                for (file in backupAfter.files) {
                    append("Backup ${file.name} SHA-256: ${file.sha256}\n")
                }
            }
        } else {
            val reason = (backupAfter as BackupCheck.Refused).reason
            log.add("verify", "Original backup check FAILED after run: $reason", ok = false)
            backupDetail = "Original backup check FAILED: $reason\n"
        }

        val detail = buildString {
            for (partition in BootloaderBackup.PARTITIONS) {
                append("$partition read-back SHA-256: ${readback[partition] ?: "missing (not saved)"}\n")
                append("$partition expected SHA-256: ${expected[partition]}\n")
            }
            append(backupDetail.trimEnd())
        }
        var message = evaluation.message
        if (!cleanupOk) {
            log.add("run", "Cleanup was not confirmed. Reboot the phone now.", ok = false)
            message += " Cleanup was not confirmed: reboot the phone now."
        }
        BootloaderWriteStage.cleanup(stageDir)
        return WriteOutput(operation, evaluation.ok, message, detail)
    }

    private fun patched45Dir(): File = File(filesDir, PATCHED_DIR)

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

    private sealed class PickedSlot {
        object None : PickedSlot()
        data class Accepted(val fileName: String, val size: Long, val sha256: String) : PickedSlot()
        data class Refused(val reason: String) : PickedSlot()
    }

    private data class PatchLogLine(
        val text: String,
        val ok: Boolean,
    )

    private data class Patch45Run(
        val slots: Map<String, PickedSlot>,
        val lines: List<PatchLogLine>,
    )

    private data class WriteOutput(
        val operation: WriteOperation,
        val ok: Boolean,
        val message: String,
        val detail: String,
    )

    private companion object {
        const val PREFS = "root_screen"
        const val KEY_LAST_KERNEL = "last_supported_kernel"
        const val STAGE_DIR = "bootloader_stage"
        const val STAGE_WRITE_DIR = "bootloader_write_stage"
        const val PATCHED_DIR = "patched45"
        const val WRITE_RESULT_NAME = "zw_write_result.txt"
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

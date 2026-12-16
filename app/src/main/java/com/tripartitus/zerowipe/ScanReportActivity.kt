package com.tripartitus.zerowipe

import android.content.Intent
import android.os.Bundle
import android.view.MenuItem
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.apps.AppInventory
import com.tripartitus.zerowipe.apps.RemovalProgressDialog
import com.tripartitus.zerowipe.apps.RemovalRules
import com.tripartitus.zerowipe.controls.Backend
import com.tripartitus.zerowipe.controls.BackendSession
import com.tripartitus.zerowipe.controls.ControlEngine
import com.tripartitus.zerowipe.controls.ControlRules
import com.tripartitus.zerowipe.controls.FixAction
import com.tripartitus.zerowipe.controls.OpMode
import com.tripartitus.zerowipe.databinding.ActivityScanReportBinding
import com.tripartitus.zerowipe.protection.ActionResult
import com.tripartitus.zerowipe.protection.Finding
import com.tripartitus.zerowipe.protection.ProtectionActions
import com.tripartitus.zerowipe.protection.ProtectionDatabase
import com.tripartitus.zerowipe.protection.ScanReport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class ScanReportActivity : AppCompatActivity() {

    private lateinit var binding: ActivityScanReportBinding
    private lateinit var db: ProtectionDatabase
    private lateinit var backend: Backend
    private val selectedPackages = LinkedHashSet<String>()
    private val adapter = FindingAdapter(
        allowSelection = true,
        onAction = { finding, action -> onFindingAction(finding, action) },
        onSelected = { finding, checked -> onSelectionChanged(finding, checked) },
    )
    private var report: ScanReport? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityScanReportBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)
        db = ProtectionDatabase.get(this)
        backend = Backend(this)

        binding.reportList.layoutManager = LinearLayoutManager(this)
        binding.reportList.adapter = adapter
        binding.bulkRemove.setOnClickListener { onBulkRemove() }
        loadReport()
    }

    private fun loadReport() {
        val id = intent.getLongExtra(EXTRA_REPORT_ID, -1L)
        val loaded = if (id > 0) db.report(id) else db.lastReport()
        report = loaded
        selectedPackages.clear()
        adapter.setSelected(emptySet())
        updateBulkBar()
        if (loaded == null) {
            binding.summaryText.text = getString(R.string.protection_report_empty)
            binding.emptyText.isVisible = true
            adapter.submitList(emptyList())
            return
        }
        binding.summaryText.text = getString(
            R.string.protection_report_summary,
            loaded.findings.size,
            loaded.scannedApps,
            getString(
                if (loaded.deep) R.string.protection_report_deep else R.string.protection_report_normal
            ),
        )
        binding.emptyText.isVisible = loaded.findings.isEmpty()
        adapter.submitList(loaded.findings)
    }

    private fun onSelectionChanged(finding: Finding, checked: Boolean) {
        val packageName = finding.packageName ?: return
        if (checked) selectedPackages.add(packageName) else selectedPackages.remove(packageName)
        adapter.setSelected(selectedPackages)
        updateBulkBar()
    }

    private fun updateBulkBar() {
        binding.bulkBar.isVisible = selectedPackages.isNotEmpty()
        binding.bulkCount.text = getString(
            R.string.apps_bulk_selected,
            selectedPackages.size,
        )
        binding.bulkRemove.isEnabled = selectedPackages.isNotEmpty()
    }

    private fun onBulkRemove() {
        if (selectedPackages.isEmpty()) return
        if (!ProtectionActions.isAdbReady(this)) {
            showAdbNeeded()
            return
        }
        lifecycleScope.launch {
            binding.bulkRemove.isEnabled = false
            toast(getString(R.string.apps_bulk_loading))
            val apps = try {
                AppInventory.loadForPackages(this@ScanReportActivity, selectedPackages)
            } catch (e: Exception) {
                emptyList()
            }
            binding.bulkRemove.isEnabled = true
            if (apps.isEmpty()) {
                toast(getString(R.string.apps_bulk_unavailable))
                return@launch
            }
            MaterialAlertDialogBuilder(this@ScanReportActivity)
                .setTitle(R.string.apps_remove_title)
                .setMessage(RemovalRules.confirmMessage(apps, packageName))
                .setPositiveButton(R.string.apps_remove_action) { _, _ ->
                    startBulkRemoval(apps)
                }
                .setNegativeButton(R.string.cancel, null)
                .show()
        }
    }

    private fun startBulkRemoval(apps: List<com.tripartitus.zerowipe.apps.AppEntry>) {
        RemovalProgressDialog.show(this, apps) { results ->
            val removed = results.filter { it.ok }
                .map { it.app.packageName }
                .toSet()
            selectedPackages.clear()
            adapter.setSelected(emptySet())
            val current = report
            if (current != null) {
                val remaining = current.findings.filterNot { it.packageName in removed }
                adapter.submitList(remaining)
                binding.emptyText.isVisible = remaining.isEmpty()
            }
            updateBulkBar()
        }
    }

    private fun onFindingAction(finding: Finding, action: FindingAction) {
        when (action) {
            FindingAction.DISABLE -> {
                if (!ProtectionActions.isAdbReady(this)) {
                    showAdbNeeded()
                } else if (finding.packageName != null) {
                    confirmDisable(finding)
                }
            }
            FindingAction.REMOVE -> {
                if (!ProtectionActions.isAdbReady(this)) {
                    showAdbNeeded()
                } else if (finding.packageName != null) {
                    confirmRemove(finding)
                }
            }
            FindingAction.REVOKE -> {
                if (finding.packageName == null || finding.permission == null) {
                    toast(getString(R.string.protection_action_unavailable))
                } else if (!ProtectionActions.isAdbReady(this)) {
                    showAdbNeeded()
                } else {
                    confirmRevoke(finding)
                }
            }
            FindingAction.FIX -> {
                if (finding.packageName == null ||
                    ControlRules.fixForPermission(finding.permission) == null
                ) {
                    toast(getString(R.string.protection_action_unavailable))
                } else {
                    confirmFix(finding)
                }
            }
            FindingAction.INFO -> {
                val packageName = finding.packageName
                if (packageName == null) {
                    toast(getString(R.string.protection_action_unavailable))
                } else {
                    ProtectionActions.openAppInfo(this, packageName)
                }
            }
            FindingAction.IGNORE -> {
                ProtectionActions.ignore(this, finding)
                adapter.remove(finding)
                finding.packageName?.let { packageName ->
                    if (selectedPackages.remove(packageName)) {
                        adapter.setSelected(selectedPackages)
                        updateBulkBar()
                    }
                }
                toast(
                    getString(
                        if (finding.apkPath != null) {
                            R.string.protection_ignored_file
                        } else {
                            R.string.protection_ignored
                        }
                    )
                )
            }
        }
    }

    private fun confirmDisable(finding: Finding) {
        val packageName = finding.packageName ?: return
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.protection_disable_title)
            .setMessage(R.string.protection_disable_message)
            .setPositiveButton(R.string.protection_action_disable) { _, _ ->
                runAction(finding) { ProtectionActions.disable(this, packageName) }
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmRemove(finding: Finding) {
        val packageName = finding.packageName ?: return
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.protection_remove_title)
            .setMessage(R.string.protection_remove_message)
            .setPositiveButton(R.string.protection_action_remove) { _, _ ->
                runAction(finding) { ProtectionActions.remove(this, packageName) }
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmRevoke(finding: Finding) {
        val packageName = finding.packageName ?: return
        val permission = finding.permission ?: return
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.protection_revoke_title)
            .setMessage(getString(R.string.protection_revoke_message, permission))
            .setPositiveButton(R.string.protection_action_revoke) { _, _ ->
                runAction(finding) {
                    ProtectionActions.revoke(this, packageName, permission)
                }
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmFix(finding: Finding) {
        val packageName = finding.packageName ?: return
        val permission = finding.permission ?: return
        val fix = ControlRules.fixForPermission(permission) ?: return
        val detail = when (fix.kind) {
            FixAction.Kind.REVOKE_PERMISSION ->
                getString(R.string.protection_fix_revoke, permission)
            FixAction.Kind.BLOCK_OP ->
                getString(R.string.protection_fix_block, fix.value)
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.protection_fix_title)
            .setMessage(
                getString(
                    R.string.protection_fix_message,
                    finding.appLabel + ": " + finding.title + "\n" + detail,
                )
            )
            .setPositiveButton(R.string.protection_action_fix) { _, _ ->
                runFix(finding, packageName)
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun runFix(finding: Finding, packageName: String) {
        lifecycleScope.launch {
            val session = withContext(Dispatchers.IO) { backend.detectSession() }
            if (session.path == null) {
                showFixBackendMissing()
                return@launch
            }
            val result = withContext(Dispatchers.IO) {
                ControlEngine.fixPermission(session, packageName, finding.permission)
            }
            if (!result.ok) {
                MaterialAlertDialogBuilder(this@ScanReportActivity)
                    .setTitle(R.string.debloat_action_failed)
                    .setMessage(result.message)
                    .setPositiveButton(android.R.string.ok, null)
                    .show()
                return@launch
            }
            adapter.remove(finding)
            finding.packageName?.let { pkg ->
                if (selectedPackages.remove(pkg)) {
                    adapter.setSelected(selectedPackages)
                    updateBulkBar()
                }
            }
            MaterialAlertDialogBuilder(this@ScanReportActivity)
                .setTitle(R.string.protection_fix_done_title)
                .setMessage(
                    getString(R.string.protection_fix_done_msg, finding.title + " " + result.message)
                )
                .setPositiveButton(R.string.protection_fix_undo) { _, _ ->
                    undoFix(finding, session)
                }
                .setNegativeButton(R.string.apps_detail_close, null)
                .show()
        }
    }

    private fun undoFix(finding: Finding, session: BackendSession) {
        val packageName = finding.packageName ?: return
        val fix = ControlRules.fixForPermission(finding.permission) ?: return
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                when (fix.kind) {
                    FixAction.Kind.REVOKE_PERMISSION ->
                        ControlEngine.setPermission(session, packageName, fix.value, grant = true)
                    FixAction.Kind.BLOCK_OP ->
                        ControlEngine.setOp(
                            session, packageName, finding.appLabel, fix.value,
                            OpMode.ALLOW, null,
                        )
                }
            }
            toast(
                if (result.ok) getString(R.string.protection_fix_undo_done)
                else result.message
            )
        }
    }

    private fun showFixBackendMissing() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.control_backend_missing_title)
            .setMessage(R.string.control_backend_missing_msg)
            .setPositiveButton(R.string.debloat_tools) { _, _ ->
                startActivity(Intent(this, ToolboxActivity::class.java))
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun runAction(finding: Finding, action: suspend () -> ActionResult) {
        lifecycleScope.launch {
            val result = action()
            Toast.makeText(this@ScanReportActivity, result.message, Toast.LENGTH_LONG).show()
            if (result.ok) {
                adapter.remove(finding)
                finding.packageName?.let { packageName ->
                    if (selectedPackages.remove(packageName)) {
                        adapter.setSelected(selectedPackages)
                        updateBulkBar()
                    }
                }
            }
        }
    }

    private fun showAdbNeeded() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.protection_adb_needed_title)
            .setMessage(R.string.protection_adb_needed_message)
            .setPositiveButton(R.string.protection_open_adb) { _, _ ->
                startActivity(Intent(this, DeepCleanActivity::class.java))
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }

    override fun onSupportNavigateUp(): Boolean {
        finish()
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    companion object {
        const val EXTRA_REPORT_ID = "report_id"
    }
}

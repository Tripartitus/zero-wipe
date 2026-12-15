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
import com.tripartitus.zerowipe.databinding.ActivityScanReportBinding
import com.tripartitus.zerowipe.protection.ActionResult
import com.tripartitus.zerowipe.protection.Finding
import com.tripartitus.zerowipe.protection.ProtectionActions
import com.tripartitus.zerowipe.protection.ProtectionDatabase
import com.tripartitus.zerowipe.protection.ScanReport
import kotlinx.coroutines.launch

class ScanReportActivity : AppCompatActivity() {

    private lateinit var binding: ActivityScanReportBinding
    private lateinit var db: ProtectionDatabase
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

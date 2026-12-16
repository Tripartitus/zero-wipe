package com.tripartitus.zerowipe

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.MenuItem
import android.view.View
import android.view.inputmethod.InputMethodManager
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.controls.ActionOutcome
import com.tripartitus.zerowipe.controls.AppOpDef
import com.tripartitus.zerowipe.controls.Backend
import com.tripartitus.zerowipe.controls.BackendSession
import com.tripartitus.zerowipe.controls.BackupEngine
import com.tripartitus.zerowipe.controls.ControlEngine
import com.tripartitus.zerowipe.controls.ControlRules
import com.tripartitus.zerowipe.controls.ControlStore
import com.tripartitus.zerowipe.controls.FirewallRead
import com.tripartitus.zerowipe.controls.FreezeState
import com.tripartitus.zerowipe.controls.OpMode
import com.tripartitus.zerowipe.controls.OpValue
import com.tripartitus.zerowipe.controls.PermissionDef
import com.tripartitus.zerowipe.controls.UsageRepository
import com.tripartitus.zerowipe.core.CacheTools
import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.databinding.ActivityAppControlBinding
import com.tripartitus.zerowipe.databinding.ItemControlRowBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class AppControlActivity : AppCompatActivity() {

    private lateinit var binding: ActivityAppControlBinding
    private lateinit var backend: Backend
    private lateinit var store: ControlStore
    private lateinit var packageName: String
    private lateinit var label: String
    private var focus = ""
    private var session: BackendSession? = null
    private var protectedApp = false
    private var busy = false
    private var opsBuilt = false
    private var permsBuilt = false
    private var backgroundBlocked = false
    private var currentFreeze = FreezeState(false, false, false, false)
    private val opRows = LinkedHashMap<String, ItemControlRowBinding>()
    private val permRows = LinkedHashMap<String, ItemControlRowBinding>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityAppControlBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)
        packageName = intent.getStringExtra(EXTRA_PACKAGE).orEmpty()
        label = intent.getStringExtra(EXTRA_LABEL)?.takeIf { it.isNotBlank() } ?: packageName
        focus = intent.getStringExtra(EXTRA_FOCUS).orEmpty()
        backend = Backend(this)
        store = ControlStore(this)
        if (packageName.isBlank()) {
            finish()
            return
        }
        binding.appTitle.text = label
        binding.appPackage.text = packageName

        binding.readStatsButton.setOnClickListener { readStats() }
        binding.suspendButton.setOnClickListener { confirmSuspend() }
        binding.unsuspendButton.setOnClickListener { confirmUnsuspend() }
        binding.disableButton.setOnClickListener { confirmDisable() }
        binding.enableButton.setOnClickListener { confirmEnable() }
        binding.blockBackgroundButton.setOnClickListener { confirmBackground(true) }
        binding.restoreBackgroundButton.setOnClickListener { confirmBackground(false) }
        binding.firewallBlockButton.setOnClickListener { confirmFirewall(true) }
        binding.firewallAllowButton.setOnClickListener { confirmFirewall(false) }
        binding.resetOpsButton.setOnClickListener { confirmResetOps() }
        binding.backupButton.setOnClickListener { confirmBackup() }
        binding.restorePackageButton.setOnClickListener { confirmRestorePackage() }
        refreshAll()
    }

    override fun onResume() {
        super.onResume()
        if (::store.isInitialized) refreshChanges()
    }

    private fun defaultHome(): String? = runCatching {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
        packageManager.resolveActivity(intent, 0)?.activityInfo?.packageName
    }.getOrNull()

    private fun keyboards(): Set<String> = runCatching {
        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
        imm.enabledInputMethodList.map { it.packageName }.toSet()
    }.getOrDefault(emptySet())

    private fun refreshAll() {
        val own = applicationContext.packageName
        protectedApp = ControlRules.protectedReason(
            packageName, own, defaultHome(), keyboards(),
        ) != null
        binding.protectedBanner.isVisible = protectedApp
        val hideEditable = protectedApp || packageName == own
        binding.freezeCard.isVisible = !hideEditable
        binding.firewallCard.isVisible = !hideEditable
        binding.opsCard.isVisible = !hideEditable
        binding.permsCard.isVisible = !hideEditable
        binding.changesCard.isVisible = !hideEditable
        if (!hideEditable) {
            buildOpsRowsIfNeeded()
            buildPermsIfNeeded()
        }
        binding.backendText.text = getString(R.string.control_backend_none)
        binding.readStatsButton.isEnabled = true
        refreshChanges()
        refreshStatsLabel()
        lifecycleScope.launch {
            val s = withContext(Dispatchers.IO) { backend.detectSession() }
            session = s
            binding.backendText.text = getString(
                R.string.control_backend,
                s.path?.label ?: getString(R.string.control_backend_none),
            )
            if (!hideEditable) {
                refreshPermissions()
                loadOps()
                refreshFreeze()
                refreshFirewall()
            }
            refreshChanges()
            scrollToFocus()
        }
    }

    private fun scrollToFocus() {
        val target: View = when (focus) {
            AppPickerActivity.MODE_FREEZE -> binding.freezeCard.takeIf { it.isVisible }
            AppPickerActivity.MODE_FIREWALL -> binding.firewallCard.takeIf { it.isVisible }
            AppPickerActivity.MODE_BACKUP -> binding.backupButton
            else -> null
        } ?: return
        binding.scrollView.post {
            runCatching { binding.scrollView.smoothScrollTo(0, target.top) }
        }
    }

    // ---------- storage and data ----------

    private fun refreshStatsLabel() {
        if (!UsageRepository.hasUsageAccess(this)) {
            binding.storageText.text = getString(R.string.control_storage_no_access)
            return
        }
        binding.storageText.text = getString(R.string.control_storage_note)
    }

    private fun readStats() {
        if (!UsageRepository.hasUsageAccess(this)) {
            binding.storageText.text = getString(R.string.control_storage_no_access)
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.control_storage_title)
                .setMessage(R.string.control_storage_no_access)
                .setPositiveButton(R.string.usage_open_powers) { _, _ ->
                    startActivity(Intent(this, SelfGrantActivity::class.java))
                }
                .setNeutralButton(R.string.usage_open_android) { _, _ ->
                    startActivity(CacheTools.usageAccessIntent())
                }
                .setNegativeButton(R.string.cancel, null)
                .show()
            return
        }
        lifecycleScope.launch {
            binding.readStatsButton.isEnabled = false
            binding.storageText.text = getString(R.string.control_ops_reading)
            val usage = withContext(Dispatchers.IO) {
                UsageRepository.loadForPackage(this@AppControlActivity, packageName)
            }
            binding.readStatsButton.isEnabled = true
            if (usage == null) {
                binding.storageText.text = getString(R.string.control_storage_fail)
                return@launch
            }
            binding.storageText.text = getString(
                R.string.control_storage_result,
                formatBytes(usage.apkBytes),
                formatBytes(usage.dataBytes),
                formatBytes(usage.cacheBytes),
                formatBytes(usage.wifiBytes),
                formatBytes(usage.mobileBytes),
            )
        }
    }

    // ---------- freeze and background ----------

    private fun refreshFreeze() {
        currentFreeze = ControlEngine.readFreezeState(this, packageName)
        lifecycleScope.launch {
            val s = session
            backgroundBlocked = if (s != null) {
                withContext(Dispatchers.IO) { ControlEngine.readBackgroundBlocked(s, packageName) }
            } else false
            renderFreeze()
        }
    }

    private fun renderFreeze() {
        val st = currentFreeze
        binding.freezeStatus.text = getString(
            R.string.control_freeze_state,
            yesNo(st.suspended),
            yesNo(!st.enabled),
            yesNo(backgroundBlocked),
        )
        val hasSession = session?.path != null && !busy
        binding.suspendButton.isVisible = !st.suspended
        binding.unsuspendButton.isVisible = st.suspended
        binding.disableButton.isVisible = st.enabled
        binding.enableButton.isVisible = !st.enabled
        binding.blockBackgroundButton.isVisible = !backgroundBlocked
        binding.restoreBackgroundButton.isVisible = backgroundBlocked
        binding.suspendButton.isEnabled = hasSession
        binding.unsuspendButton.isEnabled = hasSession
        binding.disableButton.isEnabled = hasSession
        binding.enableButton.isEnabled = hasSession
        binding.blockBackgroundButton.isEnabled = hasSession
        binding.restoreBackgroundButton.isEnabled = hasSession
    }

    private fun confirmSuspend() = confirm(
        getString(R.string.control_confirm_suspend_title, label),
        getString(R.string.control_confirm_suspend_msg),
    ) {
        perform { ControlEngine.suspendApp(this, it, packageName, label, store) }
    }

    private fun confirmUnsuspend() = confirm(
        getString(R.string.control_unsuspend),
        getString(R.string.control_freeze_note),
    ) {
        perform { ControlEngine.unsuspendApp(this, it, packageName, store) }
    }

    private fun confirmDisable() = confirm(
        getString(R.string.control_confirm_disable_title, label),
        getString(R.string.control_confirm_disable_msg),
    ) {
        perform { ControlEngine.disableApp(this, it, packageName, label, store) }
    }

    private fun confirmEnable() = confirm(
        getString(R.string.control_enable),
        getString(R.string.control_freeze_note),
    ) {
        perform { ControlEngine.enableApp(this, it, packageName, store) }
    }

    private fun confirmBackground(block: Boolean) {
        val title = getString(
            if (block) R.string.control_confirm_bg_title else R.string.control_confirm_restore_bg_title,
            label,
        )
        val msg = getString(
            if (block) R.string.control_confirm_bg_msg else R.string.control_confirm_restore_bg_msg,
        )
        confirm(title, msg) {
            perform { ControlEngine.setBackground(it, packageName, label, block, store) }
        }
    }

    // ---------- firewall ----------

    private fun refreshFirewall() {
        val s = session ?: return
        lifecycleScope.launch {
            val read = withContext(Dispatchers.IO) { ControlEngine.readFirewall(s, packageName) }
            renderFirewall(read)
        }
    }

    private fun renderFirewall(read: FirewallRead) {
        if (!read.supported) {
            binding.firewallStatus.text = read.message
            binding.firewallBlockButton.isVisible = false
            binding.firewallAllowButton.isVisible = false
            return
        }
        binding.firewallStatus.text = getString(
            R.string.control_firewall_state,
            getString(if (read.chainEnabled) R.string.control_firewall_on else R.string.control_firewall_off),
            when (read.blocked) {
                true -> getString(R.string.control_firewall_blocked)
                false -> getString(R.string.control_firewall_allowed)
                null -> "?"
            },
        )
        val hasSession = session?.path != null && !busy
        binding.firewallBlockButton.isVisible = read.blocked != true
        binding.firewallAllowButton.isVisible = read.blocked == true
        binding.firewallBlockButton.isEnabled = hasSession
        binding.firewallAllowButton.isEnabled = hasSession
    }

    private fun confirmFirewall(block: Boolean) = confirm(
        getString(
            if (block) R.string.control_confirm_fw_block_title else R.string.control_confirm_fw_allow_title,
            label,
        ),
        getString(
            if (block) R.string.control_confirm_fw_block_msg else R.string.control_confirm_fw_allow_msg,
        ),
    ) {
        perform { ControlEngine.setFirewall(it, packageName, label, block, store) }
    }

    // ---------- app ops ----------

    private fun buildOpsRowsIfNeeded() {
        if (opsBuilt) return
        opsBuilt = true
        binding.opsContainer.removeAllViews()
        for (def in ControlRules.APP_OPS) {
            val row = ItemControlRowBinding.inflate(
                LayoutInflater.from(this), binding.opsContainer, false,
            )
            row.rowTitle.text = def.label
            row.rowDetail.text = def.detail
            row.rowValue.text = getString(R.string.control_ops_value_checking)
            row.root.setOnClickListener { openOpDialog(def) }
            binding.opsContainer.addView(row.root)
            opRows[def.id] = row
        }
    }

    private fun loadOps() {
        val s = session ?: return
        binding.opsStatus.isVisible = true
        binding.opsStatus.text = getString(R.string.control_ops_reading)
        lifecycleScope.launch {
            val values = withContext(Dispatchers.IO) {
                ControlRules.APP_OPS.associate { def ->
                    def.id to ControlEngine.readOp(s, packageName, def.id)
                }
            }
            for ((id, value) in values) {
                renderOpValue(id, value)
            }
            binding.opsStatus.isVisible = false
        }
    }

    private fun renderOpValue(op: String, value: OpValue) {
        val row = opRows[op] ?: return
        row.rowValue.text = when (value) {
            is OpValue.Set -> value.mode.label
            OpValue.Default -> getString(R.string.control_ops_value_default)
            is OpValue.Unavailable -> getString(R.string.control_ops_value_unavailable)
        }
    }

    private fun openOpDialog(def: AppOpDef) {
        val s = session
        if (s == null || s.path == null) {
            showBackendMissing()
            return
        }
        val current = readOpValueFromRow(def.id)
        val modes = listOf(OpMode.ALLOW, OpMode.FOREGROUND, OpMode.IGNORE, OpMode.DEFAULT)
        val labels = modes.map { it.label }.toTypedArray()
        var choice = modes.indexOf(
            (current as? OpValue.Set)?.mode ?: OpMode.DEFAULT,
        ).coerceAtLeast(0)
        MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.control_ops_dialog_title, def.label))
            .setMessage(getString(R.string.control_ops_dialog_message, label))
            .setSingleChoiceItems(labels, choice) { _, which -> choice = which }
            .setPositiveButton(R.string.control_ops_apply) { _, _ ->
                val mode = modes[choice]
                perform {
                    ControlEngine.setOp(it, packageName, label, def.id, mode, store)
                }
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun readOpValueFromRow(op: String): OpValue {
        val text = opRows[op]?.rowValue?.text?.toString() ?: return OpValue.Default
        return when (text) {
            OpMode.ALLOW.label -> OpValue.Set(OpMode.ALLOW)
            OpMode.FOREGROUND.label -> OpValue.Set(OpMode.FOREGROUND)
            OpMode.IGNORE.label -> OpValue.Set(OpMode.IGNORE)
            else -> OpValue.Default
        }
    }

    private fun confirmResetOps() {
        if (session?.path == null) {
            showBackendMissing()
            return
        }
        if (busy) return
        confirm(
            getString(R.string.control_confirm_reset_ops_title),
            getString(R.string.control_confirm_reset_ops_msg, label),
        ) {
            resetOps()
        }
    }

    private fun resetOps() {
        val s = session ?: return
        if (busy) return
        busy = true
        setActionButtons(false)
        binding.opsStatus.isVisible = true
        binding.opsStatus.text = getString(R.string.control_ops_reading)
        lifecycleScope.launch {
            val results = withContext(Dispatchers.IO) {
                ControlRules.APP_OPS.map { def ->
                    def.id to ControlEngine.setOp(
                        s, packageName, label, def.id, OpMode.DEFAULT, store,
                    )
                }
            }
            val okCount = results.count { it.second.ok }
            busy = false
            binding.opsStatus.isVisible = false
            loadOps()
            refreshFreeze()
            refreshChanges()
            setActionButtons(true)
            toast("Reset $okCount of ${results.size} app ops to default.")
        }
    }

    // ---------- permissions ----------

    private fun buildPermsIfNeeded() {
        if (permsBuilt) return
        permsBuilt = true
        binding.permsContainer.removeAllViews()
        val requested = runCatching {
            packageManager.getPackageInfo(packageName, android.content.pm.PackageManager.GET_PERMISSIONS)
                .requestedPermissions?.toSet() ?: emptySet()
        }.getOrDefault(emptySet())
        val allow = ControlRules.PERMISSIONS.filter { it.name in requested }
        if (allow.isEmpty()) {
            val note = android.widget.TextView(this).apply {
                text = getString(R.string.control_perms_none)
                setTextColor(getColor(R.color.zw_on_surface_variant))
                textSize = 13f
            }
            binding.permsContainer.addView(note)
            return
        }
        for (def in allow) {
            val row = ItemControlRowBinding.inflate(
                LayoutInflater.from(this), binding.permsContainer, false,
            )
            row.rowTitle.text = def.label
            row.rowDetail.text = def.name
            row.root.setOnClickListener { confirmPermission(def) }
            binding.permsContainer.addView(row.root)
            permRows[def.name] = row
        }
    }

    private fun refreshPermissions() {
        for ((name, row) in permRows) {
            val granted = runCatching {
                packageManager.checkPermission(name, packageName) ==
                    android.content.pm.PackageManager.PERMISSION_GRANTED
            }.getOrDefault(false)
            row.rowValue.text = getString(
                if (granted) R.string.control_perm_granted else R.string.control_perm_denied,
            )
        }
    }

    private fun confirmPermission(def: PermissionDef) {
        if (session?.path == null) {
            showBackendMissing()
            return
        }
        val granted = runCatching {
            packageManager.checkPermission(def.name, packageName) ==
                android.content.pm.PackageManager.PERMISSION_GRANTED
        }.getOrDefault(false)
        val grant = !granted
        val title = getString(
            if (grant) R.string.control_perms_grant_title else R.string.control_perms_revoke_title,
            label,
        )
        val msg = getString(
            if (grant) R.string.control_perms_grant_msg else R.string.control_perms_revoke_msg,
            label, def.label,
        )
        confirm(title, msg) {
            perform { ControlEngine.setPermission(it, packageName, def.name, grant) }
        }
    }

    // ---------- backup ----------

    private fun confirmBackup() {
        confirm(
            getString(R.string.control_backup_confirm_title),
            getString(R.string.control_backup_confirm_message, label, packageName),
        ) {
            backup()
        }
    }

    private fun backup() {
        val s = session
        if (s == null || s.path == null) {
            showBackendMissing()
            return
        }
        if (busy) return
        busy = true
        setActionButtons(false)
        binding.backupText.text = getString(R.string.control_ops_reading)
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                BackupEngine.backup(this@AppControlActivity, s, packageName, label)
            }
            busy = false
            setActionButtons(true)
            binding.backupText.text = result.message
            showResult(ActionOutcome(result.ok, result.message))
        }
    }

    // ---------- undo / changes ----------

    private fun refreshChanges() {
        val records = store.forPackage(packageName)
        binding.restorePackageButton.isEnabled = records.isNotEmpty() && !busy
        binding.changesText.text = if (records.isEmpty()) {
            getString(R.string.control_changes_none)
        } else {
            getString(
                R.string.control_changes_list,
                records.joinToString(", ") { it.type.label },
            )
        }
    }

    private fun confirmRestorePackage() {
        if (store.forPackage(packageName).isEmpty()) return
        confirm(
            getString(R.string.control_restore_confirm_title),
            getString(R.string.control_restore_confirm_msg),
        ) {
            val s = session
            if (s == null || s.path == null) {
                showBackendMissing()
                return@confirm
            }
            if (busy) return@confirm
            busy = true
            setActionButtons(false)
            lifecycleScope.launch {
                val result = withContext(Dispatchers.IO) {
                    ControlEngine.restoreForPackage(s, store, packageName)
                }
                busy = false
                setActionButtons(true)
                if (result.ok) {
                    showResult(ActionOutcome(true, getString(R.string.restore_done, result.restored)))
                } else {
                    showResult(
                        ActionOutcome(
                            false,
                            getString(R.string.restore_failed, result.failed.joinToString("; ")),
                        )
                    )
                }
                refreshAll()
            }
        }
    }

    // ---------- shared helpers ----------

    private fun perform(action: suspend (BackendSession) -> ActionOutcome) {
        val s = session
        if (s == null || s.path == null) {
            showBackendMissing()
            return
        }
        if (busy) return
        busy = true
        setActionButtons(false)
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { action(s) }
            busy = false
            setActionButtons(true)
            if (!result.ok) {
                MaterialAlertDialogBuilder(this@AppControlActivity)
                    .setTitle(R.string.debloat_action_failed)
                    .setMessage(result.message)
                    .setPositiveButton(android.R.string.ok, null)
                    .show()
            } else {
                toast(result.message)
            }
            if (protectedApp) {
                refreshChanges()
            } else {
                refreshPermissions()
                loadOps()
                refreshFreeze()
                refreshFirewall()
                refreshChanges()
            }
        }
    }

    private fun setActionButtons(enabled: Boolean) {
        binding.readStatsButton.isEnabled = enabled
        if (enabled) {
            if (!protectedApp) {
                binding.suspendButton.isEnabled = true
                binding.disableButton.isEnabled = true
                binding.blockBackgroundButton.isEnabled = true
                binding.firewallBlockButton.isEnabled = true
                binding.firewallAllowButton.isEnabled = true
                binding.resetOpsButton.isEnabled = true
            }
            binding.backupButton.isEnabled = true
        } else {
            binding.suspendButton.isEnabled = false
            binding.unsuspendButton.isEnabled = false
            binding.disableButton.isEnabled = false
            binding.enableButton.isEnabled = false
            binding.blockBackgroundButton.isEnabled = false
            binding.restoreBackgroundButton.isEnabled = false
            binding.firewallBlockButton.isEnabled = false
            binding.firewallAllowButton.isEnabled = false
            binding.resetOpsButton.isEnabled = false
            binding.backupButton.isEnabled = false
            binding.restorePackageButton.isEnabled = false
        }
    }

    private fun confirm(title: String, message: String, onYes: () -> Unit) {
        MaterialAlertDialogBuilder(this)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton(android.R.string.ok) { _, _ -> onYes() }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun showResult(result: ActionOutcome) {
        if (result.ok) {
            toast(result.message)
        } else {
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.debloat_action_failed)
                .setMessage(result.message)
                .setPositiveButton(android.R.string.ok, null)
                .show()
        }
    }

    private fun showBackendMissing() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.control_backend_missing_title)
            .setMessage(R.string.control_backend_missing_msg)
            .setPositiveButton(R.string.debloat_tools) { _, _ ->
                startActivity(Intent(this, ToolboxActivity::class.java))
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun yesNo(value: Boolean): String =
        getString(if (value) R.string.tools_yes else R.string.tools_no)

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
        const val EXTRA_PACKAGE = "app_package"
        const val EXTRA_LABEL = "app_label"
        const val EXTRA_FOCUS = "app_focus"

        fun intent(context: Context, packageName: String, label: String, focus: String = ""): Intent =
            Intent(context, AppControlActivity::class.java)
                .putExtra(EXTRA_PACKAGE, packageName)
                .putExtra(EXTRA_LABEL, label)
                .putExtra(EXTRA_FOCUS, focus)
    }
}

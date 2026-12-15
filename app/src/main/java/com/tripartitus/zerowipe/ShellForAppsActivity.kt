package com.tripartitus.zerowipe

import android.os.Bundle
import android.view.MenuItem
import android.view.View
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.databinding.ActivityShellForAppsBinding
import com.tripartitus.zerowipe.databinding.ItemShellAppBinding
import com.tripartitus.zerowipe.deep.DeepCleanConnection
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.shell.ShellApprovalStore
import com.tripartitus.zerowipe.shell.ShellLauncher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The shell server is off by default. The warning is the first element on the
 * screen, and the switch cannot start it without a second confirmation.
 */
class ShellForAppsActivity : AppCompatActivity() {

    private lateinit var binding: ActivityShellForAppsBinding
    private lateinit var connection: DeepCleanConnection
    private lateinit var approvals: ShellApprovalStore
    private var ignoreSwitch = false
    private var running = false
    private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityShellForAppsBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)
        connection = DeepCleanConnectionHolder.get(this)
        approvals = ShellApprovalStore(this)

        setSwitch(false)
        binding.shellTransactSwitch.isChecked = approvals.transactEnabled
        binding.shellTransactSwitch.setOnCheckedChangeListener { _, checked ->
            approvals.transactEnabled = checked
        }
        render("The shell server is off. ADB must be connected first.")
        binding.shellSwitch.setOnCheckedChangeListener { _, checked ->
            if (ignoreSwitch) return@setOnCheckedChangeListener
            if (checked) confirmStart() else confirmStop()
        }
        binding.shellStartButton.setOnClickListener { confirmStart() }
        binding.shellStopButton.setOnClickListener { confirmStop() }
        binding.shellRefreshButton.setOnClickListener { refresh() }
        binding.shellClearLogButton.setOnClickListener { clearLog() }
        refresh(silent = true)
    }

    private fun confirmStart() {
        if (busy) {
            setSwitch(running)
            return
        }
        setSwitch(false)
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.shell_confirm_title)
            .setMessage(R.string.shell_confirm_message)
            .setPositiveButton(R.string.shell_start) { _, _ -> startServer() }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmStop() {
        if (busy) {
            setSwitch(running)
            return
        }
        if (!running) {
            setSwitch(false)
            render("The shell server is off.")
            return
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.shell_stop_title)
            .setMessage(R.string.shell_stop_message)
            .setPositiveButton(R.string.shell_stop) { _, _ -> stopServer() }
            .setNegativeButton(R.string.cancel) { _, _ -> setSwitch(true) }
            .setOnCancelListener { setSwitch(true) }
            .show()
    }

    private fun startServer() {
        setBusy(true)
        render("Starting the shell server…")
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                ShellLauncher.start(this@ShellForAppsActivity, connection)
            }
            running = result.ok
            setBusy(false)
            setSwitch(result.ok)
            render(result.message)
            binding.shellLogText.text = result.log.ifBlank { getString(R.string.shell_log_empty) }
            if (!result.ok) {
                Toast.makeText(
                    this@ShellForAppsActivity,
                    R.string.shell_start_failed,
                    Toast.LENGTH_LONG,
                ).show()
            }
        }
    }

    private fun stopServer() {
        setBusy(true)
        render("Stopping the shell server…")
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { ShellLauncher.stop(connection) }
            running = !result.ok
            setBusy(false)
            setSwitch(running)
            render(result.message)
            binding.shellLogText.text = result.log.ifBlank { getString(R.string.shell_log_empty) }
        }
    }

    private fun clearLog() {
        if (busy) return
        lifecycleScope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching { ShellLauncher.clearLog(connection) }.getOrDefault(false)
            }
            binding.shellLogText.text = getString(R.string.shell_log_empty)
            Toast.makeText(
                this@ShellForAppsActivity,
                if (ok) R.string.shell_log_cleared else R.string.shell_not_connected,
                Toast.LENGTH_SHORT,
            ).show()
        }
    }

    private fun refresh(silent: Boolean = false) {
        if (busy) return
        if (!silent) render("Reading the server state…")
        lifecycleScope.launch {
            try {
                val status = withContext(Dispatchers.IO) { ShellLauncher.status(connection) }
                running = status.contains("running pid=")
                setSwitch(running)
                render(
                    if (running) {
                        getString(R.string.shell_status_on) + " " + status.trim()
                    } else {
                        getString(R.string.shell_status_off)
                    }
                )
                val log = withContext(Dispatchers.IO) { ShellLauncher.readLog(connection) }
                binding.shellLogText.text = log.ifBlank { getString(R.string.shell_log_empty) }
            } catch (e: Exception) {
                running = false
                setSwitch(false)
                render(getString(R.string.shell_not_connected))
                if (!silent) {
                    Toast.makeText(
                        this@ShellForAppsActivity,
                        R.string.shell_not_connected,
                        Toast.LENGTH_LONG,
                    ).show()
                }
            }
        }
    }

    private fun render(text: String) {
        binding.shellStatusText.text = text
        binding.shellSwitch.isEnabled = !busy
        binding.shellStartButton.isEnabled = !busy
        binding.shellStopButton.isEnabled = !busy && running
        binding.shellRefreshButton.isEnabled = !busy
        binding.shellTransactSwitch.isEnabled = !busy
        renderApps()
    }

    private fun renderApps() {
        binding.shellAppsList.removeAllViews()
        val visible = running
        binding.shellAppsTitle.visibility = if (visible) View.VISIBLE else View.GONE
        binding.shellAppsList.visibility = if (visible) View.VISIBLE else View.GONE
        if (!visible) {
            binding.shellAppsEmpty.visibility = View.GONE
            return
        }
        val entries = approvals.entries()
        binding.shellAppsEmpty.visibility = if (entries.isEmpty()) View.VISIBLE else View.GONE
        for (entry in entries.sortedBy { it.packageName }) {
            val row = ItemShellAppBinding.inflate(layoutInflater, binding.shellAppsList, false)
            row.appName.text = appLabel(entry.packageName)
            row.appMeta.text = getString(R.string.shell_apps_row, entry.packageName, entry.uid)
            row.appRevoke.setOnClickListener {
                approvals.revoke(entry.packageName)
                Toast.makeText(
                    this,
                    getString(R.string.shell_apps_revoked, appLabel(entry.packageName)),
                    Toast.LENGTH_LONG,
                ).show()
                renderApps()
            }
            binding.shellAppsList.addView(row.root)
        }
    }

    private fun appLabel(packageName: String): String = try {
        packageManager.getApplicationInfo(packageName, 0)
            .loadLabel(packageManager).toString()
    } catch (e: Exception) {
        packageName
    }

    private fun setBusy(value: Boolean) {
        busy = value
        binding.shellSwitch.isEnabled = !value
        binding.shellStartButton.isEnabled = !value
        binding.shellStopButton.isEnabled = !value && running
        binding.shellRefreshButton.isEnabled = !value
        binding.shellTransactSwitch.isEnabled = !value
    }

    private fun setSwitch(checked: Boolean) {
        ignoreSwitch = true
        binding.shellSwitch.isChecked = checked
        ignoreSwitch = false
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
}

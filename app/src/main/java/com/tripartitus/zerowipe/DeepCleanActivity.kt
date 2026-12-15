package com.tripartitus.zerowipe

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.MenuItem
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.databinding.ActivityDeepCleanBinding
import com.tripartitus.zerowipe.deep.DeepCleanAddress
import com.tripartitus.zerowipe.deep.DeepCleanConnection
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.deep.DeepCleanEngine
import com.tripartitus.zerowipe.deep.DeepCleanState
import com.tripartitus.zerowipe.deep.DeepCleanUi
import com.tripartitus.zerowipe.service.DeepCleanService
import kotlinx.coroutines.launch

class DeepCleanActivity : AppCompatActivity() {

    private lateinit var binding: ActivityDeepCleanBinding
    private lateinit var packageAdapter: ArrayAdapter<String>
    private lateinit var connection: DeepCleanConnection
    private var shownPackages: List<String> = emptyList()

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (!granted) toast(getString(R.string.deep_notification_off))
            startPairingService()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityDeepCleanBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)

        DeepCleanEngine.ensureConfigured(this)
        connection = DeepCleanConnectionHolder.get(this)
        DeepCleanState.setPaired(DeepCleanEngine.hasKey(this))

        packageAdapter = ArrayAdapter(this, R.layout.item_spinner, mutableListOf())
        packageAdapter.setDropDownViewResource(R.layout.item_spinner_dropdown)
        binding.packageSpinner.adapter = packageAdapter

        binding.openDeveloperOptionsButton.setOnClickListener {
            openDeveloperOptions()
        }
        binding.startPairingButton.setOnClickListener {
            requestNotificationThenPair()
        }
        binding.pairButton.setOnClickListener {
            pairManually()
        }
        binding.startChecksButton.setOnClickListener {
            startChecks()
        }
        binding.deleteCacheButton.setOnClickListener {
            confirmDelete()
        }
        binding.forgetButton.setOnClickListener {
            confirmForget()
        }
        binding.licencesButton.setOnClickListener {
            showLicences()
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                DeepCleanState.state.collect { render(it) }
            }
        }

        if (savedInstanceState == null && intent.getBooleanExtra(EXTRA_AUTO_CHECKS, false)) {
            intent.removeExtra(EXTRA_AUTO_CHECKS)
            startChecks()
        }
    }

    override fun onResume() {
        super.onResume()
        DeepCleanState.setPaired(DeepCleanEngine.hasKey(this))
    }

    private fun render(state: DeepCleanUi) {
        binding.deepStatus.text = state.message.ifBlank { getString(R.string.deep_status_idle) }
        binding.deepHelp.text = getString(
            if (state.paired) R.string.deep_key_saved else R.string.deep_no_key
        )
        binding.deepBusy.isVisible = state.busy

        binding.startPairingButton.isEnabled = !state.busy
        binding.pairButton.isEnabled = !state.busy
        binding.startChecksButton.isEnabled = !state.busy && state.paired
        binding.forgetButton.isEnabled = !state.busy

        binding.checksOutput.text = state.output.ifBlank { getString(R.string.deep_output_empty) }
        binding.deleteResult.text = state.deleteResult
        binding.deleteResult.isVisible = state.deleteResult.isNotBlank()

        updatePackages(state.packages)
        binding.packageSpinner.isEnabled = !state.busy && state.packages.isNotEmpty()
        binding.deleteCacheButton.isEnabled = !state.busy && state.packages.isNotEmpty()

        if (!state.pairingAddress.isNullOrBlank() && binding.pairingAddressInput.text.isNullOrBlank()) {
            binding.pairingAddressInput.setText(state.pairingAddress)
        }
    }

    private fun updatePackages(packages: List<String>) {
        if (packages == shownPackages) return
        val previous = binding.packageSpinner.selectedItem as? String
        shownPackages = packages
        packageAdapter.clear()
        packageAdapter.addAll(packages)
        packageAdapter.notifyDataSetChanged()
        val index = packages.indexOf(previous)
        if (index >= 0) binding.packageSpinner.setSelection(index)
    }

    private fun openDeveloperOptions() {
        try {
            startActivity(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))
        } catch (e: Exception) {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }

    private fun requestNotificationThenPair() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            startPairingService()
        }
    }

    private fun startPairingService() {
        startDeepService(DeepCleanService.ACTION_START_PAIRING)
    }

    private fun pairManually() {
        val addressText = binding.pairingAddressInput.text?.toString()?.trim().orEmpty()
        val code = binding.pairingCodeInput.text?.toString()?.trim().orEmpty()
        val target = DeepCleanAddress.parse(addressText)
        if (target == null) {
            toast(getString(R.string.deep_pair_bad_address))
            return
        }
        if (!code.matches(Regex("\\d{6}"))) {
            toast(getString(R.string.deep_pair_bad_code))
            return
        }
        startDeepService(DeepCleanService.ACTION_PAIR_MANUAL) {
            putExtra(DeepCleanService.EXTRA_HOST, target.first)
            putExtra(DeepCleanService.EXTRA_PORT, target.second)
            putExtra(DeepCleanService.EXTRA_PAIR_CODE, code)
        }
    }

    private fun startChecks() {
        if (!DeepCleanEngine.hasKey(this)) {
            toast(getString(R.string.deep_set_up_first))
            return
        }
        startDeepService(DeepCleanService.ACTION_CHECKS)
    }

    private fun confirmDelete() {
        val pkg = binding.packageSpinner.selectedItem as? String ?: return
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.deep_delete_title)
            .setMessage(getString(R.string.deep_delete_confirm, pkg))
            .setPositiveButton(R.string.deep_delete_action) { _, _ ->
                startDeepService(DeepCleanService.ACTION_DELETE_CACHE) {
                    putExtra(DeepCleanService.EXTRA_PACKAGE, pkg)
                }
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmForget() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.deep_forget_title)
            .setMessage(R.string.deep_forget_message)
            .setPositiveButton(R.string.deep_forget) { _, _ ->
                connection.disconnect()
                DeepCleanConnectionHolder.setStayConnected(this, false)
                stopService(Intent(this, DeepCleanService::class.java))
                val ok = DeepCleanEngine.forget(this)
                DeepCleanState.resetAfterForget()
                toast(getString(if (ok) R.string.deep_forget_done else R.string.deep_forget_failed))
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun showLicences() {
        val text = runCatching {
            assets.open("third_party_notices.txt").bufferedReader().use { it.readText() }
        }.getOrElse {
            getString(R.string.deep_licences_missing)
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.deep_licences)
            .setMessage(text)
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }

    private fun startDeepService(action: String, fill: Intent.() -> Unit = {}) {
        val intent = Intent(this, DeepCleanService::class.java)
            .setAction(action)
            .apply(fill)
        ContextCompat.startForegroundService(this, intent)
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
        const val EXTRA_AUTO_CHECKS = "auto_checks"
    }
}

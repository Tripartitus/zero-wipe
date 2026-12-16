package com.tripartitus.zerowipe

import android.content.Intent
import android.os.Bundle
import android.view.MenuItem
import android.widget.SeekBar
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.core.AllFilesAccess
import com.tripartitus.zerowipe.core.SettingsStore
import com.tripartitus.zerowipe.core.ThemeMode
import com.tripartitus.zerowipe.databinding.ActivitySettingsBinding
import com.tripartitus.zerowipe.deep.DeepCleanConnection
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.deep.DeepCleanConnectionStatus
import com.tripartitus.zerowipe.deep.DeepCleanConnectionUi
import com.tripartitus.zerowipe.deep.DeepCleanEngine
import com.tripartitus.zerowipe.deep.DeepCleanState
import com.tripartitus.zerowipe.service.DeepCleanService
import kotlinx.coroutines.launch

class SettingsActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySettingsBinding
    private lateinit var settings: SettingsStore
    private lateinit var connection: DeepCleanConnection

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySettingsBinding.inflate(layoutInflater)
        setContentView(binding.root)
        settings = SettingsStore(this)
        connection = DeepCleanConnectionHolder.get(this)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)

        binding.versionText.text = getString(R.string.version_line, appVersionName())

        setupThemeSetting()
        updateAllFilesStatus()
        binding.allFilesButton.setOnClickListener {
            AllFilesAccess.openSettings(this)
        }
        binding.shellButton.setOnClickListener {
            startActivity(Intent(this, ShellForAppsActivity::class.java))
        }
        binding.powersButton.setOnClickListener {
            startActivity(Intent(this, SelfGrantActivity::class.java))
        }
        binding.rootButton.setOnClickListener {
            startActivity(Intent(this, RootActivity::class.java))
        }
        binding.bootloaderButton.setOnClickListener {
            startActivity(Intent(this, BootloaderWarningActivity::class.java))
        }
        binding.protectionButton.setOnClickListener {
            startActivity(Intent(this, SystemProtectionActivity::class.java))
        }
        binding.licencesButton.setOnClickListener {
            LicencesDialog.show(this)
        }
        binding.toolboxButton.setOnClickListener {
            startActivity(Intent(this, ToolboxActivity::class.java))
        }

        val seek = binding.passesSeek
        seek.max = SettingsStore.MAX_PASSES - SettingsStore.MIN_PASSES
        seek.progress = settings.passes - SettingsStore.MIN_PASSES
        binding.passesValue.text = passesLabel(settings.passes)

        seek.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(seekBar: SeekBar?, progress: Int, fromUser: Boolean) {
                val value = progress + SettingsStore.MIN_PASSES
                binding.passesValue.text = passesLabel(value)
                if (fromUser) settings.passes = value
            }

            override fun onStartTrackingTouch(seekBar: SeekBar?) {
            }

            override fun onStopTrackingTouch(seekBar: SeekBar?) {
            }
        })

        binding.clearFirstSwitch.isChecked = settings.clearCachesFirst
        binding.clearFirstSwitch.setOnCheckedChangeListener { _, checked ->
            settings.clearCachesFirst = checked
        }

        DeepCleanEngine.ensureConfigured(this)
        binding.deepSetupButton.setOnClickListener {
            startActivity(Intent(this, DeepCleanActivity::class.java))
        }
        binding.deepStartButton.setOnClickListener {
            if (!DeepCleanEngine.hasKey(this)) {
                Toast.makeText(this, R.string.deep_set_up_first, Toast.LENGTH_LONG).show()
                startActivity(Intent(this, DeepCleanActivity::class.java))
            } else {
                startActivity(
                    Intent(this, DeepCleanActivity::class.java)
                        .putExtra(DeepCleanActivity.EXTRA_AUTO_CHECKS, true)
                )
            }
        }
        binding.deepForgetButton.setOnClickListener {
            confirmForgetKey()
        }
        binding.deepDisconnectButton.setOnClickListener {
            confirmDisconnect()
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                connection.state.collect { state -> renderDeepStatus(state) }
            }
        }
        updateDeepStatus()
    }

    override fun onResume() {
        super.onResume()
        updateDeepStatus()
        updateAllFilesStatus()
    }

    private fun confirmForgetKey() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.deep_forget_title)
            .setMessage(R.string.deep_forget_message)
            .setPositiveButton(R.string.deep_forget) { _, _ ->
                connection.disconnect()
                DeepCleanConnectionHolder.setStayConnected(this, false)
                stopService(Intent(this, DeepCleanService::class.java))
                val ok = DeepCleanEngine.forget(this)
                DeepCleanState.resetAfterForget()
                updateDeepStatus()
                Toast.makeText(
                    this,
                    if (ok) R.string.deep_forget_done else R.string.deep_forget_failed,
                    Toast.LENGTH_LONG,
                ).show()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmDisconnect() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.deep_disconnect_title)
            .setMessage(R.string.deep_disconnect_message)
            .setPositiveButton(R.string.deep_disconnect) { _, _ ->
                connection.disconnect()
                DeepCleanConnectionHolder.setStayConnected(this, false)
                stopService(Intent(this, DeepCleanService::class.java))
                DeepCleanState.finish(getString(R.string.deep_disconnect_done))
                updateDeepStatus()
                Toast.makeText(this, R.string.deep_disconnect_done, Toast.LENGTH_LONG).show()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun updateDeepStatus() {
        renderDeepStatus(connection.state.value)
    }

    private fun renderDeepStatus(state: DeepCleanConnectionUi) {
        val hasKey = DeepCleanEngine.hasKey(this)
        binding.deepStatusText.text = when {
            !hasKey -> getString(R.string.deep_settings_status_none)
            state.status == DeepCleanConnectionStatus.READY ->
                getString(R.string.deep_settings_status_ready)
            state.status == DeepCleanConnectionStatus.RECONNECTING ->
                getString(R.string.deep_settings_status_reconnecting)
            else -> getString(R.string.deep_settings_status_off)
        }
        binding.deepDisconnectButton.isEnabled =
            hasKey && state.status != DeepCleanConnectionStatus.OFF
    }

    private fun setupThemeSetting() {
        val checked = when (settings.themeMode) {
            ThemeMode.LIGHT -> R.id.themeLight
            ThemeMode.DARK -> R.id.themeDark
            else -> R.id.themeFollow
        }
        binding.themeGroup.check(checked)
        binding.themeGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            val mode = when (checkedId) {
                R.id.themeLight -> ThemeMode.LIGHT
                R.id.themeDark -> ThemeMode.DARK
                else -> ThemeMode.FOLLOW_SYSTEM
            }
            if (settings.themeMode != mode) {
                settings.themeMode = mode
                AppCompatDelegate.setDefaultNightMode(ThemeMode.nightMode(mode))
            }
        }
    }

    private fun updateAllFilesStatus() {
        val granted = AllFilesAccess.isGranted(this)
        binding.allFilesStatus.text = getString(
            if (granted) R.string.all_files_granted else R.string.all_files_not_granted
        )
        binding.allFilesButton.text = getString(
            if (granted) R.string.all_files_open_settings else R.string.all_files_grant
        )
    }

    private fun passesLabel(count: Int): String = getString(
        if (count == 1) R.string.passes_value_one else R.string.passes_value_other,
        count,
    )

    private fun appVersionName(): String = try {
        packageManager.getPackageInfo(packageName, 0).versionName ?: "1.4"
    } catch (e: Exception) {
        "1.4"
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

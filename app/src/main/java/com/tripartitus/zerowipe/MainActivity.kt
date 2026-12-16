package com.tripartitus.zerowipe

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.StatFs
import android.system.OsConstants
import android.view.Menu
import android.view.MenuItem
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.core.AllFilesAccessPrompt
import com.tripartitus.zerowipe.core.CacheTools
import com.tripartitus.zerowipe.core.SettingsStore
import com.tripartitus.zerowipe.core.SpaceSweeper
import com.tripartitus.zerowipe.core.SweepState
import com.tripartitus.zerowipe.core.SweepUi
import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.core.formatDuration
import com.tripartitus.zerowipe.core.formatSpeed
import com.tripartitus.zerowipe.databinding.ActivityMainBinding
import com.tripartitus.zerowipe.protection.ProtectionScheduler
import com.tripartitus.zerowipe.service.SweepService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var settings: SettingsStore
    private var clearing = false
    private var cacheJob: Job? = null

    private val cacheClearLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            onCacheDialogResult(result.resultCode)
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {
            // The service runs even when the notification is hidden.
            startSweepService()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ProtectionScheduler.sync(this)
        if (AllFilesAccessPrompt.shouldShow(this)) {
            AllFilesAccessPrompt.markShown()
            startActivity(Intent(this, AllFilesAccessActivity::class.java))
            finish()
            return
        }
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        settings = SettingsStore(this)
        setSupportActionBar(binding.toolbar)
        applySystemBarPadding(binding.root)

        binding.clearCachesButton.setOnClickListener { onClearCachesClicked() }
        binding.reviewAppsButton.setOnClickListener {
            startActivity(Intent(this, AppCacheActivity::class.java))
        }
        binding.deepCleanButton.setOnClickListener { onDeepCleanClicked() }
        binding.protectionButton.setOnClickListener {
            startActivity(Intent(this, SystemProtectionActivity::class.java))
        }
        binding.allAppsButton.setOnClickListener {
            startActivity(Intent(this, AllAppsActivity::class.java))
        }
        binding.passesChangeButton.setOnClickListener {
            startActivity(Intent(this, SettingsActivity::class.java))
        }
        binding.clearFirstCheck.setOnCheckedChangeListener { _, checked ->
            settings.clearCachesFirst = checked
        }
        binding.sweepButton.setOnClickListener { onSweepClicked() }
        binding.stopButton.setOnClickListener { stopSweep() }
        binding.cacheInfo.setOnClickListener {
            startActivity(CacheTools.usageAccessIntent())
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                SweepState.state.collect { state -> render(state) }
            }
        }

        handleLaunchIntent(intent)

        if (!SweepState.isRunning) {
            lifecycleScope.launch(Dispatchers.IO) {
                SpaceSweeper(applicationContext).removeOrphanFiles()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        binding.clearFirstCheck.isChecked = settings.clearCachesFirst
        binding.passesValue.text = passesLabel(settings.passes)
        binding.deepCleanButton.isVisible = CacheTools.clearAllCachesIntent() != null
        refreshStorage()
        if (!clearing) refreshCaches()
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menuInflater.inflate(R.menu.menu_main, menu)
        return true
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleLaunchIntent(intent)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == R.id.action_toolbox) {
            startActivity(Intent(this, ToolboxActivity::class.java))
            return true
        }
        if (item.itemId == R.id.action_settings) {
            startActivity(Intent(this, SettingsActivity::class.java))
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    private fun handleLaunchIntent(intent: Intent?) {
        if (intent?.action != ACTION_CONFIRM_CLEAN_CACHE) return
        intent.action = null
        if (clearing) return
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.tile_clean_confirm_title)
            .setMessage(R.string.tile_clean_confirm_msg)
            .setPositiveButton(R.string.tile_clean) { _, _ -> onClearCachesClicked() }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun refreshStorage() {
        try {
            val stat = StatFs(Environment.getExternalStorageDirectory().absolutePath)
            val total = stat.totalBytes
            val free = stat.availableBytes
            binding.storageSummary.text =
                getString(R.string.storage_summary, formatBytes(free), formatBytes(total))
            val used = if (total > 0) ((total - free) * 100 / total).toInt() else 0
            binding.storageBar.progress = used.coerceIn(0, 100)
        } catch (e: Exception) {
            binding.storageSummary.text = getString(R.string.cache_scan_failed)
        }
    }

    private fun refreshCaches() {
        if (clearing) return
        if (!CacheTools.hasUsageAccess(this)) {
            binding.cacheInfo.text = getString(R.string.cache_no_access)
            return
        }
        binding.cacheInfo.text = getString(R.string.cache_scanning)
        cacheJob?.cancel()
        cacheJob = lifecycleScope.launch {
            val apps = withContext(Dispatchers.IO) {
                CacheTools.listAppsWithCache(applicationContext)
            }
            val total = apps.sumOf { it.cacheBytes }
            val withCache = apps.count { it.cacheBytes > 0 }
            binding.cacheInfo.text =
                getString(R.string.cache_summary, formatBytes(total), withCache)
        }
    }

    /**
     * Asks Android to delete the cache of all apps. No dialog and no
     * permission are needed for this path.
     */
    private fun onClearCachesClicked() {
        if (clearing) return
        clearing = true
        binding.clearCachesButton.isEnabled = false
        binding.reviewAppsButton.isEnabled = false
        binding.cacheInfo.text = getString(R.string.cache_clearing)
        lifecycleScope.launch {
            val release = withContext(Dispatchers.IO) {
                val own = CacheTools.cleanOwnCaches(applicationContext)
                val result = CacheTools.releaseCaches(applicationContext)
                result.copy(freedBytes = result.freedBytes + own)
            }
            clearing = false
            binding.clearCachesButton.isEnabled = true
            binding.reviewAppsButton.isEnabled = true
            refreshStorage()
            refreshCaches()
            if (release.requested) {
                toast(
                    if (release.freedBytes > 0L) {
                        getString(R.string.caches_freed, formatBytes(release.freedBytes))
                    } else {
                        getString(R.string.caches_freed_no_change)
                    }
                )
            } else {
                showCacheFallbackDialog()
            }
        }
    }

    private fun onDeepCleanClicked() {
        val intent = CacheTools.clearAllCachesIntent()
        if (intent == null) {
            showPerAppDialog()
            return
        }
        if (!CacheTools.hasAllFilesAccess()) {
            showAllFilesDialog()
            return
        }
        cacheClearLauncher.launch(intent)
    }

    private fun onCacheDialogResult(resultCode: Int) {
        val message = when {
            resultCode == Activity.RESULT_OK -> getString(R.string.system_cleaner_done)
            resultCode == OsConstants.EIO -> getString(R.string.system_cleaner_error)
            else -> getString(R.string.cache_clear_cancelled)
        }
        lifecycleScope.launch {
            if (resultCode == Activity.RESULT_OK) {
                withContext(Dispatchers.IO) { CacheTools.cleanOwnCaches(this@MainActivity) }
            }
            refreshStorage()
            refreshCaches()
            toast(message)
        }
    }

    private fun onSweepClicked() {
        if (SweepState.isRunning) {
            toast(getString(R.string.sweep_running))
            return
        }
        if (!binding.clearFirstCheck.isChecked) {
            startSweep()
            return
        }
        if (clearing) return
        clearing = true
        binding.sweepButton.isEnabled = false
        binding.statusText.text = getString(R.string.cache_clearing)
        lifecycleScope.launch {
            withContext(Dispatchers.IO) {
                CacheTools.cleanOwnCaches(applicationContext)
                CacheTools.releaseCaches(applicationContext)
            }
            clearing = false
            binding.sweepButton.isEnabled = true
            refreshStorage()
            startSweep()
        }
    }

    private fun startSweep() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        startSweepService()
    }

    private fun startSweepService() {
        val intent = Intent(this, SweepService::class.java)
            .setAction(SweepService.ACTION_START)
            .putExtra(SweepService.EXTRA_PASSES, settings.passes)
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopSweep() {
        startService(Intent(this, SweepService::class.java).setAction(SweepService.ACTION_STOP))
    }

    private fun render(state: SweepUi) {
        binding.stopButton.isVisible = state.running
        binding.sweepButton.isEnabled = !state.running
        binding.progress.isVisible = state.running
        binding.progress.progress = state.percent

        binding.statusText.text = when {
            state.running -> getString(
                R.string.sweep_progress,
                state.pass,
                state.passes,
                state.percent,
                formatBytes(state.bytesWritten),
                formatBytes(state.freeBytes),
                formatSpeed(state.bytesPerSecond),
                formatDuration(state.etaSeconds),
            )
            state.error != null -> getString(R.string.sweep_result_error, state.error)
            state.result != null -> describe(state.result)
            else -> getString(R.string.sweep_idle)
        }
    }

    private fun describe(result: SpaceSweeper.Result): String =
        if (result.completed) {
            getString(
                R.string.sweep_result_done,
                result.passesDone,
                formatBytes(result.bytesWritten),
                result.filesCreated,
            )
        } else {
            getString(
                R.string.sweep_result_stopped,
                result.passesDone,
                result.totalPasses,
                formatBytes(result.bytesWritten),
            )
        }

    private fun showCacheFallbackDialog() {
        val builder = MaterialAlertDialogBuilder(this)
            .setTitle(R.string.cache_free_none_title)
            .setMessage(R.string.cache_free_none_message)
            .setNegativeButton(R.string.cancel, null)
        if (CacheTools.clearAllCachesIntent() != null) {
            builder.setPositiveButton(R.string.system_cleaner) { _, _ -> onDeepCleanClicked() }
        } else {
            builder.setPositiveButton(R.string.review_apps) { _, _ ->
                startActivity(Intent(this, AppCacheActivity::class.java))
            }
        }
        builder.show()
    }

    private fun showAllFilesDialog() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.all_files_title)
            .setMessage(R.string.all_files_message)
            .setPositiveButton(R.string.open_settings) { _, _ ->
                startActivity(CacheTools.allFilesAccessIntent(this))
            }
            .setNegativeButton(R.string.review_apps) { _, _ ->
                startActivity(Intent(this, AppCacheActivity::class.java))
            }
            .setNeutralButton(R.string.cancel, null)
            .show()
    }

    private fun showPerAppDialog() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.per_app_title)
            .setMessage(R.string.per_app_message)
            .setPositiveButton(R.string.review_apps) { _, _ ->
                startActivity(Intent(this, AppCacheActivity::class.java))
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun passesLabel(count: Int): String = getString(
        if (count == 1) R.string.passes_value_one else R.string.passes_value_other,
        count,
    )

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }

    companion object {
        const val ACTION_CONFIRM_CLEAN_CACHE =
            "com.tripartitus.zerowipe.action.CONFIRM_CLEAN_CACHE"
    }
}

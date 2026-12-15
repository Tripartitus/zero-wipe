package com.tripartitus.zerowipe

import android.content.Intent
import android.os.Bundle
import android.view.MenuItem
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.core.CacheTools
import com.tripartitus.zerowipe.databinding.ActivityAppCacheBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class AppCacheActivity : AppCompatActivity() {

    private lateinit var binding: ActivityAppCacheBinding

    private val adapter = AppCacheAdapter { info ->
        startActivity(CacheTools.appStorageSettingsIntent(info.packageName))
    }

    private val clearLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            loadApps()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityAppCacheBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.title = getString(R.string.app_list_title)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)

        binding.recycler.layoutManager = LinearLayoutManager(this)
        binding.recycler.adapter = adapter
        binding.clearAllButton.setOnClickListener { onClearAll() }
    }

    override fun onResume() {
        super.onResume()
        loadApps()
    }

    private fun loadApps() {
        if (!CacheTools.hasUsageAccess(this)) {
            adapter.submit(emptyList())
            binding.emptyText.isVisible = true
            binding.emptyText.text = getString(R.string.cache_no_access)
            binding.clearAllButton.isEnabled = false
            return
        }

        binding.emptyText.isVisible = true
        binding.emptyText.text = getString(R.string.cache_scanning)
        binding.clearAllButton.isEnabled = false

        lifecycleScope.launch {
            val apps = withContext(Dispatchers.IO) {
                CacheTools.listAppsWithCache(applicationContext)
            }
            adapter.submit(apps)
            binding.clearAllButton.isEnabled = true
            if (apps.isEmpty()) {
                binding.emptyText.isVisible = true
                binding.emptyText.text = getString(R.string.app_list_empty)
            } else {
                binding.emptyText.isVisible = false
            }
        }
    }

    private fun onClearAll() {
        val intent = CacheTools.clearAllCachesIntent()
        if (intent == null) {
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.per_app_title)
                .setMessage(R.string.per_app_message)
                .setNegativeButton(R.string.cancel, null)
                .show()
            return
        }
        if (!CacheTools.hasAllFilesAccess()) {
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.all_files_title)
                .setMessage(R.string.all_files_message)
                .setPositiveButton(R.string.open_settings) { _, _ ->
                    startActivity(CacheTools.allFilesAccessIntent(this))
                }
                .setNegativeButton(R.string.cancel, null)
                .show()
            return
        }
        clearLauncher.launch(intent)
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

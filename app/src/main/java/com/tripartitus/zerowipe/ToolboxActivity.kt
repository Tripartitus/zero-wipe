package com.tripartitus.zerowipe

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.view.MenuItem
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.tripartitus.zerowipe.controls.Backend
import com.tripartitus.zerowipe.controls.BackendAccess
import com.tripartitus.zerowipe.controls.BackendPath
import com.tripartitus.zerowipe.controls.ControlStore
import com.tripartitus.zerowipe.databinding.ActivityToolboxBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku

class ToolboxActivity : AppCompatActivity() {

    private lateinit var binding: ActivityToolboxBinding
    private lateinit var backend: Backend
    private lateinit var store: ControlStore
    private var shizukuAccess: BackendAccess? = null

    private val permissionListener =
        Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
            if (requestCode == SHIZUKU_REQUEST) {
                if (grantResult == PackageManager.PERMISSION_GRANTED) {
                    toast("Shizuku permission granted.")
                } else {
                    toast("Shizuku permission was not granted.")
                }
                refresh()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityToolboxBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)
        backend = Backend(this)
        store = ControlStore(this)

        runCatching { Shizuku.addRequestPermissionResultListener(permissionListener) }

        binding.appControlsButton.setOnClickListener {
            startActivity(AppPickerActivity.intent(this, AppPickerActivity.MODE_CONTROLS))
        }
        binding.debloatButton.setOnClickListener {
            startActivity(Intent(this, DebloatActivity::class.java))
        }
        binding.usageButton.setOnClickListener {
            startActivity(Intent(this, UsageActivity::class.java))
        }
        binding.freezerButton.setOnClickListener {
            startActivity(AppPickerActivity.intent(this, AppPickerActivity.MODE_FREEZE))
        }
        binding.firewallButton.setOnClickListener {
            startActivity(AppPickerActivity.intent(this, AppPickerActivity.MODE_FIREWALL))
        }
        binding.dnsButton.setOnClickListener {
            startActivity(Intent(this, PrivateDnsActivity::class.java))
        }
        binding.backupButton.setOnClickListener {
            startActivity(AppPickerActivity.intent(this, AppPickerActivity.MODE_BACKUP))
        }
        binding.restoreButton.setOnClickListener {
            startActivity(Intent(this, RestoreActivity::class.java))
        }
        binding.shizukuButton.setOnClickListener { onShizukuClicked() }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun onDestroy() {
        runCatching { Shizuku.removeRequestPermissionResultListener(permissionListener) }
        super.onDestroy()
    }

    private fun refresh() {
        binding.backendStatus.text = getString(R.string.tools_backend_checking)
        binding.backendDetail.text = ""
        val count = store.records().size
        binding.restoreSummary.text = getString(R.string.tools_restore_count, count)
        lifecycleScope.launch {
            val access = withContext(Dispatchers.IO) { backend.detect() }
            shizukuAccess = access
            renderAccess(access)
            binding.restoreSummary.text = getString(R.string.tools_restore_count, store.records().size)
        }
    }

    private fun renderAccess(access: BackendAccess) {
        binding.backendStatus.text = getString(
            if (access.path == null) R.string.tools_backend_absent
            else R.string.tools_backend_summary,
            access.path?.label ?: "",
        )
        binding.backendDetail.text = access.message + "\n" + getString(
            R.string.tools_backend_flags,
            yesNo(access.rootActive),
            yesNo(access.adbReady),
            yesNo(access.shizuku.granted),
        )
        val s = access.shizuku
        binding.shizukuText.text = when {
            s.granted -> getString(R.string.tools_shizuku_granted)
            s.ready -> getString(R.string.tools_shizuku_not_granted)
            s.installed -> getString(R.string.tools_shizuku_not_running)
            else -> getString(R.string.tools_shizuku_absent)
        }
        binding.shizukuButton.isVisible = true
        binding.shizukuButton.text = getString(
            when {
                s.ready && !s.granted -> R.string.tools_shizuku_allow
                s.installed -> R.string.tools_shizuku_open
                else -> R.string.tools_shizuku_get
            }
        )
    }

    private fun onShizukuClicked() {
        val state = shizukuAccess?.shizuku ?: return
        if (state.ready && !state.granted) {
            val requested = runCatching {
                if (Shizuku.isPreV11()) false
                else {
                    Shizuku.requestPermission(SHIZUKU_REQUEST)
                    true
                }
            }.getOrDefault(false)
            if (!requested) toast("Shizuku is not ready to ask for permission.")
            return
        }
        val launch = runCatching {
            packageManager.getLaunchIntentForPackage(SHIZUKU_PACKAGE)
        }.getOrNull()
        if (launch != null) {
            runCatching { startActivity(launch) }
        } else {
            runCatching {
                startActivity(
                    Intent(Intent.ACTION_VIEW, Uri.parse("https://shizuku.rikka.app/download/"))
                )
            }
        }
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

    private companion object {
        const val SHIZUKU_REQUEST = 4201
        const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"
    }
}

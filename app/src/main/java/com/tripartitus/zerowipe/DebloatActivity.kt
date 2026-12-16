package com.tripartitus.zerowipe

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.controls.ActionOutcome
import com.tripartitus.zerowipe.controls.Backend
import com.tripartitus.zerowipe.controls.BackendSession
import com.tripartitus.zerowipe.controls.ChangeType
import com.tripartitus.zerowipe.controls.ControlEngine
import com.tripartitus.zerowipe.controls.ControlRules
import com.tripartitus.zerowipe.controls.ControlStore
import com.tripartitus.zerowipe.controls.DebloatInfo
import com.tripartitus.zerowipe.controls.DebloatSafeList
import com.tripartitus.zerowipe.controls.DebloatSafety
import com.tripartitus.zerowipe.databinding.ActivityDebloatBinding
import com.tripartitus.zerowipe.databinding.ItemDebloatBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class DebloatRow(
    val packageName: String,
    val label: String,
    val info: DebloatInfo,
)

class DebloatActivity : AppCompatActivity() {

    private lateinit var binding: ActivityDebloatBinding
    private lateinit var backend: Backend
    private lateinit var store: ControlStore
    private var session: BackendSession? = null
    private var rows: List<DebloatRow> = emptyList()
    private var busy = false
    private val adapter = DebloatAdapter { row -> onRowAction(row) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityDebloatBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)
        backend = Backend(this)
        store = ControlStore(this)
        binding.debloatList.layoutManager = LinearLayoutManager(this)
        binding.debloatList.adapter = adapter
        binding.restoreButton.setOnClickListener {
            startActivity(Intent(this, RestoreActivity::class.java))
        }
        refresh()
    }

    override fun onResume() {
        super.onResume()
        if (::store.isInitialized) {
            refreshRestoreCard()
            if (!busy) refresh()
        }
    }

    private fun refresh() {
        if (busy) return
        binding.loadingBar.isVisible = true
        binding.emptyText.isVisible = false
        binding.emptyText.text = getString(R.string.debloat_loading)
        lifecycleScope.launch {
            val s = withContext(Dispatchers.IO) { backend.detectSession() }
            session = s
            loadRows()
        }
    }

    private suspend fun loadRows() {
        binding.loadingBar.isVisible = true
        val own = applicationContext.packageName
        val defaultHome = runCatching {
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
            packageManager.resolveActivity(intent, 0)?.activityInfo?.packageName
        }.getOrNull()
        val keyboards = runCatching {
            val imm = getSystemService(Context.INPUT_METHOD_SERVICE)
                as android.view.inputmethod.InputMethodManager
            imm.enabledInputMethodList.map { it.packageName }.toSet()
        }.getOrDefault(emptySet())
        val changed = withContext(Dispatchers.IO) {
            store.records().filter {
                it.type == ChangeType.DISABLED || it.type == ChangeType.REMOVED_SYSTEM
            }.map { it.packageName to it.type }.toMap()
        }
        val loaded = withContext(Dispatchers.IO) {
            val pm = packageManager
            val packages = runCatching { pm.getInstalledPackages(0) }.getOrDefault(emptyList())
            packages.mapNotNull { info ->
                val app = info.applicationInfo ?: return@mapNotNull null
                val isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                    (app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
                if (!isSystem) return@mapNotNull null
                if (info.packageName in changed) return@mapNotNull null
                val label = runCatching { pm.getApplicationLabel(app).toString() }
                    .getOrDefault(info.packageName)
                val debloat = DebloatSafeList.infoFor(info.packageName, own, defaultHome, keyboards)
                DebloatRow(info.packageName, label, debloat)
            }.sortedWith(
                compareBy<DebloatRow>(
                    { safetyOrder(it.info.safety) },
                    { it.label.lowercase() },
                    { it.packageName },
                )
            )
        }
        rows = loaded
        adapter.submit(rows)
        binding.loadingBar.isVisible = false
        binding.listTitle.text = getString(R.string.debloat_system_apps, rows.size)
        binding.emptyText.text = getString(R.string.debloat_empty)
        binding.emptyText.isVisible = rows.isEmpty()
        refreshRestoreCard()
    }

    private fun safetyOrder(safety: DebloatSafety): Int = when (safety) {
        DebloatSafety.SAFE -> 0
        DebloatSafety.CAREFUL -> 1
        DebloatSafety.UNKNOWN -> 2
        DebloatSafety.CRITICAL -> 3
    }

    private fun refreshRestoreCard() {
        val count = store.records().count {
            it.type == ChangeType.DISABLED || it.type == ChangeType.REMOVED_SYSTEM
        }
        binding.restoreSummary.text = getString(R.string.debloat_restore_card_summary, count)
    }

    private fun onRowAction(row: DebloatRow) {
        if (busy) return
        if (row.info.safety == DebloatSafety.CRITICAL) {
            MaterialAlertDialogBuilder(this)
                .setTitle(getString(R.string.debloat_critical_title, row.label))
                .setMessage(getString(R.string.debloat_critical_msg, row.info.description))
                .setPositiveButton(android.R.string.ok, null)
                .show()
            return
        }
        val s = session
        if (s == null || s.path == null) {
            showBackendMissing()
            return
        }
        val options = ArrayList<String>()
        if (row.info.canRemove) options.add(getString(R.string.debloat_remove_option))
        options.add(getString(R.string.debloat_disable_option))
        MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.debloat_choose_title, row.label))
            .setMessage(
                getString(
                    R.string.debloat_choose_msg,
                    "Safety: ${row.info.safety.label}",
                    row.info.description,
                )
            )
            .setItems(options.toTypedArray()) { _, which ->
                val choice = options[which]
                if (choice == getString(R.string.debloat_remove_option)) {
                    confirmRemove(row)
                } else {
                    confirmDisable(row)
                }
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmRemove(row: DebloatRow) {
        MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.debloat_remove_confirm_title, row.label))
            .setMessage(getString(R.string.debloat_remove_confirm_msg, row.info.description))
            .setPositiveButton(R.string.debloat_remove_action) { _, _ ->
                runDebloat(row, remove = true)
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmDisable(row: DebloatRow) {
        MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.debloat_disable_confirm_title, row.label))
            .setMessage(getString(R.string.debloat_disable_confirm_msg, row.info.description))
            .setPositiveButton(R.string.debloat_disable_action) { _, _ ->
                runDebloat(row, remove = false)
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun runDebloat(row: DebloatRow, remove: Boolean) {
        val s = session
        if (s == null || s.path == null) {
            showBackendMissing()
            return
        }
        if (busy) return
        busy = true
        binding.loadingBar.isVisible = true
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                if (remove) {
                    ControlEngine.uninstallForUser(
                        s, row.packageName, row.label, store, Build.VERSION.SDK_INT,
                    )
                } else {
                    ControlEngine.disableSystem(
                        this@DebloatActivity, s, row.packageName, row.label, store,
                    )
                }
            }
            busy = false
            binding.loadingBar.isVisible = false
            if (!result.ok) showFailure(row, remove, result) else toast(result.message)
            loadRows()
        }
    }

    private fun showFailure(row: DebloatRow, remove: Boolean, result: ActionOutcome) {
        val builder = MaterialAlertDialogBuilder(this)
            .setTitle(R.string.debloat_action_failed)
            .setMessage(result.message)
            .setNegativeButton(R.string.cancel, null)
        if (remove) {
            builder.setPositiveButton(R.string.debloat_disable_action) { _, _ ->
                confirmDisable(row)
            }
        } else {
            builder.setPositiveButton(android.R.string.ok, null)
        }
        builder.show()
    }

    private fun showBackendMissing() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.control_backend_missing_title)
            .setMessage(R.string.debloat_no_backend)
            .setPositiveButton(R.string.debloat_tools) { _, _ ->
                startActivity(Intent(this, ToolboxActivity::class.java))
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

    private class DebloatAdapter(
        private val onAction: (DebloatRow) -> Unit,
    ) : RecyclerView.Adapter<DebloatAdapter.Holder>() {

        private var items: List<DebloatRow> = emptyList()

        fun submit(list: List<DebloatRow>) {
            items = list
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder =
            Holder(ItemDebloatBinding.inflate(LayoutInflater.from(parent.context), parent, false))

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: Holder, position: Int) {
            val row = items[position]
            val b = holder.binding
            val context = b.root.context
            b.debloatLabel.text = row.label
            b.debloatPackage.text = row.packageName
            b.debloatSafety.text = row.info.safety.label
            b.debloatSafety.setTextColor(
                when (row.info.safety) {
                    DebloatSafety.SAFE -> MaterialColors.getColor(
                        b.debloatSafety, com.google.android.material.R.attr.colorPrimary,
                    )
                    DebloatSafety.CAREFUL -> context.getColor(R.color.zw_telemetry)
                    DebloatSafety.CRITICAL -> MaterialColors.getColor(
                        b.debloatSafety, com.google.android.material.R.attr.colorError,
                    )
                    DebloatSafety.UNKNOWN -> MaterialColors.getColor(
                        b.debloatSafety,
                        com.google.android.material.R.attr.colorOnSurfaceVariant,
                    )
                }
            )
            b.debloatDescription.text = row.info.description
            b.debloatMeta.text = context.getString(R.string.debloat_row_meta, row.info.safety.label)
            b.debloatAction.setOnClickListener { onAction(row) }
        }

        class Holder(val binding: ItemDebloatBinding) : RecyclerView.ViewHolder(binding.root)
    }
}

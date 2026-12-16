package com.tripartitus.zerowipe

import android.content.Intent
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
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.controls.Backend
import com.tripartitus.zerowipe.controls.BackendSession
import com.tripartitus.zerowipe.controls.ChangeRecord
import com.tripartitus.zerowipe.controls.ControlEngine
import com.tripartitus.zerowipe.controls.ControlStore
import com.tripartitus.zerowipe.controls.RestoreResult
import com.tripartitus.zerowipe.databinding.ActivityRestoreBinding
import com.tripartitus.zerowipe.databinding.ItemRestoreBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class RestoreActivity : AppCompatActivity() {

    private lateinit var binding: ActivityRestoreBinding
    private lateinit var backend: Backend
    private lateinit var store: ControlStore
    private var session: BackendSession? = null
    private var busy = false
    private val adapter = RestoreAdapter { record -> confirmRestoreOne(record) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityRestoreBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)
        backend = Backend(this)
        store = ControlStore(this)
        binding.restoreList.layoutManager = LinearLayoutManager(this)
        binding.restoreList.adapter = adapter
        binding.restoreAllButton.setOnClickListener { confirmRestoreAll() }
        refresh()
    }

    override fun onResume() {
        super.onResume()
        if (::store.isInitialized && !busy) refresh()
    }

    private fun refresh() {
        binding.restoreLoading.isVisible = true
        lifecycleScope.launch {
            session = withContext(Dispatchers.IO) { backend.detectSession() }
            render()
            binding.restoreLoading.isVisible = false
        }
    }

    private fun render() {
        val records = store.records()
        adapter.submit(records)
        binding.restoreEmpty.isVisible = records.isEmpty()
        binding.restoreList.isVisible = records.isNotEmpty()
        binding.restoreAllButton.isEnabled = records.isNotEmpty() && !busy
    }

    private fun confirmRestoreOne(record: ChangeRecord) {
        val forApp = store.forPackage(record.packageName)
        if (forApp.isEmpty()) return
        MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.restore_one_confirm_title, record.label))
            .setMessage(getString(R.string.restore_one_confirm_msg, forApp.joinToString(", ") { it.type.label }))
            .setPositiveButton(R.string.restore_action) { _, _ -> restoreOne(record) }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun restoreOne(record: ChangeRecord) {
        val s = session
        if (s == null || s.path == null) {
            showBackendMissing()
            return
        }
        if (busy) return
        busy = true
        binding.restoreLoading.isVisible = true
        render()
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                ControlEngine.restoreForPackage(s, store, record.packageName)
            }
            busy = false
            binding.restoreLoading.isVisible = false
            showResult(result)
            render()
        }
    }

    private fun confirmRestoreAll() {
        val records = store.records()
        if (records.isEmpty()) return
        val apps = records.map { it.label }.distinct().size
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.restore_all_confirm_title)
            .setMessage(getString(R.string.restore_all_confirm_msg, records.size, apps))
            .setPositiveButton(R.string.restore_action) { _, _ -> restoreAll() }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun restoreAll() {
        val s = session
        if (s == null || s.path == null) {
            showBackendMissing()
            return
        }
        if (busy) return
        busy = true
        binding.restoreLoading.isVisible = true
        render()
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { ControlEngine.restoreAll(s, store) }
            busy = false
            binding.restoreLoading.isVisible = false
            showResult(result)
            render()
        }
    }

    private fun showResult(result: RestoreResult) {
        if (result.ok) {
            toast(getString(R.string.restore_done, result.restored))
            return
        }
        val message = if (result.restored > 0) {
            getString(
                R.string.restore_partial,
                result.restored,
                result.failed.joinToString("\n"),
            )
        } else {
            getString(R.string.restore_failed, result.failed.joinToString("\n"))
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.restore_title)
            .setMessage(message)
            .setPositiveButton(android.R.string.ok, null)
            .show()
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

    private class RestoreAdapter(
        private val onRestore: (ChangeRecord) -> Unit,
    ) : RecyclerView.Adapter<RestoreAdapter.Holder>() {

        private var items: List<ChangeRecord> = emptyList()

        fun submit(list: List<ChangeRecord>) {
            items = list.sortedByDescending { it.time }
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder =
            Holder(ItemRestoreBinding.inflate(LayoutInflater.from(parent.context), parent, false))

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: Holder, position: Int) {
            val record = items[position]
            val b = holder.binding
            b.restoreLabel.text = record.label
            b.restorePackage.text = record.packageName
            b.restoreType.text = record.type.label
            b.restoreOneButton.setOnClickListener { onRestore(record) }
        }

        class Holder(val binding: ItemRestoreBinding) : RecyclerView.ViewHolder(binding.root)
    }
}

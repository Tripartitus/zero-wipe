package com.tripartitus.zerowipe

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.MenuItem
import android.view.ViewGroup
import androidx.appcompat.app.AppCompatActivity
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.tripartitus.zerowipe.controls.ControlEngine
import com.tripartitus.zerowipe.databinding.ActivityAppPickerBinding
import com.tripartitus.zerowipe.databinding.ItemPickerBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class AppPickerActivity : AppCompatActivity() {

    private lateinit var binding: ActivityAppPickerBinding
    private lateinit var mode: String
    private var all: List<Pair<String, String>> = emptyList()
    private val adapter = PickerAdapter { packageName, label ->
        startActivity(AppControlActivity.intent(this, packageName, label, mode))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityAppPickerBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)
        mode = intent.getStringExtra(EXTRA_MODE) ?: MODE_CONTROLS
        supportActionBar?.title = getString(
            when (mode) {
                MODE_FREEZE -> R.string.picker_title_freeze
                MODE_FIREWALL -> R.string.picker_title_firewall
                MODE_BACKUP -> R.string.picker_title_backup
                else -> R.string.picker_title_controls
            }
        )
        binding.pickerNote.text = getString(
            when (mode) {
                MODE_FREEZE -> R.string.picker_note_freeze
                MODE_FIREWALL -> R.string.picker_note_firewall
                MODE_BACKUP -> R.string.picker_note_backup
                else -> R.string.picker_note_controls
            }
        )
        binding.pickerList.layoutManager = LinearLayoutManager(this)
        binding.pickerList.adapter = adapter
        binding.pickerSearch.doAfterTextChanged { render() }
        load()
    }

    private fun load() {
        binding.pickerEmpty.text = getString(R.string.picker_loading)
        lifecycleScope.launch {
            all = withContext(Dispatchers.IO) { ControlEngine.readInstalledApps(this@AppPickerActivity) }
            render()
        }
    }

    private fun render() {
        val query = binding.pickerSearch.text?.toString()?.trim()?.lowercase().orEmpty()
        val visible = if (query.isEmpty()) all else all.filter { (pkg, label) ->
            label.lowercase().contains(query) || pkg.lowercase().contains(query)
        }
        adapter.submit(visible)
        binding.pickerEmpty.text = getString(R.string.picker_empty)
        binding.pickerEmpty.visibility =
            if (visible.isEmpty()) android.view.View.VISIBLE else android.view.View.GONE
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

    private class PickerAdapter(
        private val onClick: (String, String) -> Unit,
    ) : RecyclerView.Adapter<PickerAdapter.Holder>() {

        private var items: List<Pair<String, String>> = emptyList()

        fun submit(list: List<Pair<String, String>>) {
            items = list
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder =
            Holder(ItemPickerBinding.inflate(LayoutInflater.from(parent.context), parent, false))

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: Holder, position: Int) {
            val (pkg, label) = items[position]
            holder.binding.pickLabel.text = label
            holder.binding.pickPackage.text = pkg
            holder.binding.root.setOnClickListener { onClick(pkg, label) }
        }

        class Holder(val binding: ItemPickerBinding) : RecyclerView.ViewHolder(binding.root)
    }

    companion object {
        const val EXTRA_MODE = "picker_mode"
        const val MODE_CONTROLS = "controls"
        const val MODE_FREEZE = "freeze"
        const val MODE_FIREWALL = "firewall"
        const val MODE_BACKUP = "backup"

        fun intent(context: Context, mode: String): Intent =
            Intent(context, AppPickerActivity::class.java).putExtra(EXTRA_MODE, mode)
    }
}

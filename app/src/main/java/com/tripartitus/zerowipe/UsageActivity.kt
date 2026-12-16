package com.tripartitus.zerowipe

import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.tripartitus.zerowipe.controls.AppUsage
import com.tripartitus.zerowipe.controls.UsageRepository
import com.tripartitus.zerowipe.controls.UsageRules
import com.tripartitus.zerowipe.controls.UsageSort
import com.tripartitus.zerowipe.core.CacheTools
import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.databinding.ActivityUsageBinding
import com.tripartitus.zerowipe.databinding.ItemUsageBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class UsageActivity : AppCompatActivity() {

    private lateinit var binding: ActivityUsageBinding
    private var all: List<AppUsage> = emptyList()
    private var sort = UsageSort.SIZE
    private var loading = false
    private var lastAccess: Boolean? = null
    private val adapter = UsageAdapter { item ->
        startActivity(AppControlActivity.intent(this, item.packageName, item.label))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityUsageBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)
        binding.usageList.layoutManager = LinearLayoutManager(this)
        binding.usageList.adapter = adapter
        binding.openPowersButton.setOnClickListener {
            startActivity(Intent(this, SelfGrantActivity::class.java))
        }
        binding.openAndroidButton.setOnClickListener {
            startActivity(CacheTools.usageAccessIntent())
        }
        val sorts = UsageSort.values().toList()
        val sortAdapter = ArrayAdapter(
            this, android.R.layout.simple_spinner_item, sorts.map { it.label },
        )
        sortAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        binding.usageSort.adapter = sortAdapter
        binding.usageSort.setSelection(sorts.indexOf(UsageSort.SIZE), false)
        binding.usageSort.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(
                parent: AdapterView<*>?, view: View?, position: Int, id: Long,
            ) {
                val next = sorts.getOrNull(position) ?: return
                if (next == sort) return
                sort = next
                render()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
    }

    override fun onResume() {
        super.onResume()
        val access = UsageRepository.hasUsageAccess(this)
        if (lastAccess != access) load()
    }

    private fun load() {
        val access = UsageRepository.hasUsageAccess(this)
        lastAccess = access
        binding.noAccessGroup.isVisible = !access
        binding.usageControls.isVisible = access
        if (!access) {
            all = emptyList()
            adapter.submit(emptyList())
            binding.usageEmpty.isVisible = false
            binding.usageLoading.isVisible = false
            return
        }
        if (loading) return
        loading = true
        binding.usageLoading.isVisible = true
        binding.usageEmpty.isVisible = true
        binding.usageEmpty.text = getString(R.string.usage_loading)
        binding.usageSummary.text = ""
        binding.usageList.isVisible = false
        lifecycleScope.launch {
            val loaded = withContext(Dispatchers.IO) {
                UsageRepository.loadAll(this@UsageActivity, 30)
            }
            loading = false
            all = loaded
            binding.usageLoading.isVisible = false
            binding.usageEmpty.text = getString(R.string.usage_empty)
            binding.usageList.isVisible = true
            render()
        }
    }

    private fun render() {
        if (!UsageRepository.hasUsageAccess(this)) return
        val list = UsageRules.sort(all, sort)
        adapter.submit(list)
        binding.usageEmpty.isVisible = list.isEmpty() && !loading
        binding.usageSummary.text = getString(
            R.string.usage_summary,
            list.size,
            formatBytes(list.sumOf { it.totalBytes }),
            formatBytes(list.sumOf { it.totalNetworkBytes }),
        )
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

    private class UsageAdapter(
        private val onClick: (AppUsage) -> Unit,
    ) : RecyclerView.Adapter<UsageAdapter.Holder>() {

        private var items: List<AppUsage> = emptyList()

        fun submit(list: List<AppUsage>) {
            items = list
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder =
            Holder(ItemUsageBinding.inflate(LayoutInflater.from(parent.context), parent, false))

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: Holder, position: Int) {
            val item = items[position]
            val b = holder.binding
            val context = b.root.context
            b.usageLabel.text = item.label
            b.usagePackage.text = item.packageName
            b.usageTotal.text = formatBytes(item.totalBytes)
            b.usageSizeLine.text = context.getString(
                R.string.usage_item_size,
                formatBytes(item.apkBytes),
                formatBytes(item.dataBytes),
                formatBytes(item.cacheBytes),
            )
            b.usageNetLine.text = context.getString(
                R.string.usage_item_net,
                formatBytes(item.wifiBytes),
                formatBytes(item.mobileBytes),
            )
            b.root.setOnClickListener { onClick(item) }
        }

        class Holder(val binding: ItemUsageBinding) : RecyclerView.ViewHolder(binding.root)
    }
}

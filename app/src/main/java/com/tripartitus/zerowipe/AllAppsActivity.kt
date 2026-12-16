package com.tripartitus.zerowipe

import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.MenuItem
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.chip.Chip
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.apps.AllAppsAdapter
import com.tripartitus.zerowipe.apps.AppEntry
import com.tripartitus.zerowipe.apps.AppFilter
import com.tripartitus.zerowipe.apps.AppInventory
import com.tripartitus.zerowipe.apps.AppQuery
import com.tripartitus.zerowipe.apps.AppRules
import com.tripartitus.zerowipe.apps.AppSort
import com.tripartitus.zerowipe.apps.DebloatBrand
import com.tripartitus.zerowipe.apps.DebloatCatalog
import com.tripartitus.zerowipe.apps.DebloatColors
import com.tripartitus.zerowipe.apps.DebloatTag
import com.tripartitus.zerowipe.apps.PhoneBrand
import com.tripartitus.zerowipe.apps.RemovalLog
import com.tripartitus.zerowipe.apps.RemovalProgressDialog
import com.tripartitus.zerowipe.apps.RemovalRules
import com.tripartitus.zerowipe.apps.SmartClean
import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.databinding.ActivityAllAppsBinding
import com.tripartitus.zerowipe.databinding.SheetAppDetailBinding
import com.tripartitus.zerowipe.deep.DeepCleanConnection
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.deep.DeepCleanConnectionStatus
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

class AllAppsActivity : AppCompatActivity() {

    private lateinit var binding: ActivityAllAppsBinding
    private lateinit var connection: DeepCleanConnection
    private val adapter = AllAppsAdapter(
        onChecked = { app, checked -> onChecked(app, checked) },
        onOpen = { app -> showDetail(app) },
    )

    private var apps: List<AppEntry> = emptyList()
    private var visibleApps: List<AppEntry> = emptyList()
    private val selected = LinkedHashSet<String>()
    private var filter = AppFilter.ALL
    private var sort = AppSort.SIZE
    private var freeBytes = 0L
    private var loading = false
    private var removalRunning = false
    private var lastReady: Boolean? = null
    private var suppressSelectAll = false
    private lateinit var catalog: DebloatCatalog
    private var phoneBrand: DebloatBrand = DebloatBrand.UNKNOWN
    private val smart = LinkedHashSet<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityAllAppsBinding.inflate(layoutInflater)
        setContentView(binding.root)
        connection = DeepCleanConnectionHolder.get(this)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.title = getString(R.string.apps_title)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)
        catalog = DebloatCatalog.load(this)
        phoneBrand = PhoneBrand.current()

        binding.appsList.layoutManager = LinearLayoutManager(this)
        binding.appsList.adapter = adapter

        setupSearch()
        setupFilters()
        setupSort()
        binding.selectAllCheck.setOnCheckedChangeListener { _, checked ->
            if (suppressSelectAll) return@setOnCheckedChangeListener
            selectAllVisible(checked)
        }
        binding.readDataButton.setOnClickListener { readDataSizes() }
        binding.removeSelectedButton.setOnClickListener { confirmRemoval() }
        binding.clearLogButton.setOnClickListener {
            RemovalLog.clear(this)
            refreshLog()
        }
        binding.smartClearButton.setOnClickListener {
            smart.clear()
            render()
        }
        binding.selectLowRiskButton.setOnClickListener { confirmSelectLowRisk() }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                connection.state.collect { state ->
                    onConnection(state.status)
                }
            }
        }
        loadApps()
        refreshLog()
    }

    private fun setupSearch() {
        binding.searchInput.doAfterTextChanged { render() }
    }

    private fun setupFilters() {
        binding.filterAll.setOnCheckedChangeListener { _, checked ->
            if (checked) setFilter(AppFilter.ALL)
        }
        binding.filterUser.setOnCheckedChangeListener { _, checked ->
            if (checked) setFilter(AppFilter.USER)
        }
        binding.filterSystem.setOnCheckedChangeListener { _, checked ->
            if (checked) setFilter(AppFilter.SYSTEM)
        }
        binding.filterSideloaded.setOnCheckedChangeListener { _, checked ->
            if (checked) setFilter(AppFilter.SIDELOADED)
        }
        binding.filterRecent.setOnCheckedChangeListener { _, checked ->
            if (checked) setFilter(AppFilter.RECENT)
        }
    }

    private fun setFilter(value: AppFilter) {
        if (filter == value) return
        filter = value
        render()
    }

    private fun setupSort() {
        val sorts = AppSort.values().toList()
        val adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_item,
            sorts.map { it.label },
        )
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        binding.sortSpinner.adapter = adapter
        binding.sortSpinner.setSelection(sorts.indexOf(AppSort.SIZE), false)
        binding.sortSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(
                parent: AdapterView<*>?,
                view: android.view.View?,
                position: Int,
                id: Long,
            ) {
                val next = sorts.getOrNull(position) ?: return
                if (sort == next) return
                sort = next
                render()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {
            }
        }
    }

    private fun onConnection(status: DeepCleanConnectionStatus) {
        val ready = status == DeepCleanConnectionStatus.READY
        binding.adbNotice.text = getString(
            if (ready) R.string.apps_adb_ready else R.string.apps_adb_notice
        )
        binding.readDataButton.isEnabled = ready && !loading && !removalRunning
        if (lastReady != null && lastReady != ready && !removalRunning) {
            loadApps()
        }
        lastReady = ready
    }

    private fun loadApps() {
        if (loading || removalRunning) return
        loading = true
        binding.loadingBar.isVisible = true
        binding.emptyText.isVisible = false
        binding.readDataButton.isEnabled = false
        binding.selectAllCheck.isEnabled = false
        lifecycleScope.launch {
            try {
                val inventory = AppInventory.load(this@AllAppsActivity)
                apps = inventory.apps
                freeBytes = inventory.freeBytes
                selected.clear()
                binding.adbNotice.text = when {
                    !isAdbReady() -> getString(R.string.apps_adb_notice)
                    inventory.usedAdb -> getString(R.string.apps_adb_ready)
                    inventory.error != null -> getString(R.string.apps_adb_failed)
                    else -> getString(R.string.apps_adb_notice)
                }
            } catch (e: Exception) {
                apps = emptyList()
                binding.adbNotice.text = getString(R.string.apps_adb_notice)
                toast(getString(R.string.apps_load_failed, e.message ?: "unknown error"))
            } finally {
                loading = false
                binding.loadingBar.isVisible = false
                render()
            }
        }
    }

    private fun isAdbReady(): Boolean =
        connection.state.value.status == DeepCleanConnectionStatus.READY

    private fun render() {
        val now = System.currentTimeMillis()
        val reasons = LinkedHashMap<String, String>()
        for (app in apps) {
            AppRules.protectedReason(app.packageName, packageName)?.let {
                reasons[app.packageName] = it
            }
        }
        visibleApps = AppQuery.apply(
            apps = apps,
            filter = filter,
            sort = sort,
            search = binding.searchInput.text?.toString().orEmpty(),
            now = now,
            extra = { SmartClean.passes(it, smart, catalog, phoneBrand) },
        )
        val tags = apps.mapNotNull { catalog.find(it.packageName) }
            .associateBy { it.packageName }
        adapter.submit(visibleApps, selected, reasons, now, tags)
        binding.emptyText.isVisible = visibleApps.isEmpty() && !loading
        binding.summaryText.text = getString(
            R.string.apps_summary,
            formatBytes(apps.sumOf { it.totalBytes }),
            formatBytes(freeBytes),
        )

        val eligible = visibleApps.filter { reasons[it.packageName] == null }
        suppressSelectAll = true
        binding.selectAllCheck.isChecked =
            eligible.isNotEmpty() && eligible.all { it.packageName in selected }
        binding.selectAllCheck.isEnabled = eligible.isNotEmpty() && !loading
        suppressSelectAll = false

        renderSmart()
        updateBottomBar()
    }

    private fun renderSmart() {
        binding.smartGroup.removeAllViews()
        val chips = SmartClean.chips(apps, catalog, phoneBrand)
        binding.smartTitle.isVisible = chips.isNotEmpty()
        binding.smartGroup.isVisible = chips.isNotEmpty()
        for (chip in chips) {
            val view = LayoutInflater.from(this)
                .inflate(R.layout.item_smart_chip, binding.smartGroup, false) as Chip
            view.text = "${chip.label} (${chip.count})"
            view.isChecked = chip.id in smart
            view.setOnClickListener {
                if (chip.id in smart) smart.remove(chip.id) else smart.add(chip.id)
                render()
            }
            binding.smartGroup.addView(view)
        }
        binding.smartClearButton.isEnabled = smart.isNotEmpty()
        binding.selectLowRiskButton.isVisible = smart.isNotEmpty()
    }

    private fun confirmSelectLowRisk() {
        val candidates = SmartClean.lowRiskSelection(visibleApps, catalog, packageName)
        if (candidates.isEmpty()) {
            toast(getString(R.string.apps_low_risk_empty))
            return
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.apps_low_risk_title)
            .setMessage(SmartClean.lowRiskMessage(candidates))
            .setPositiveButton(R.string.apps_low_risk_action) { _, _ ->
                candidates.forEach { selected.add(it.packageName) }
                render()
                toast(getString(R.string.apps_low_risk_done, candidates.size))
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun showDetail(app: AppEntry) {
        val tag: DebloatTag? = catalog.find(app.packageName)
        val sheet = BottomSheetDialog(this)
        val view = SheetAppDetailBinding.inflate(LayoutInflater.from(this))
        sheet.setContentView(view.root)

        view.detailName.text = app.label
        view.detailPackage.text = app.packageName
        view.detailIcon.setImageDrawable(
            runCatching { packageManager.getApplicationIcon(app.packageName) }.getOrNull(),
        )
        if (tag != null) {
            view.detailDebloatTag.isVisible = true
            view.detailDebloatTag.text = tag.rowLabel
            view.detailDebloatTag.setTextColor(DebloatColors.of(view.detailDebloatTag, tag))
            view.detailBrand.text = getString(R.string.apps_detail_brand, SmartClean.brandLabel(tag))
            view.detailCategory.text =
                getString(R.string.apps_detail_category, SmartClean.categoryLabel(tag))
            view.detailRisk.text = getString(R.string.apps_detail_risk, SmartClean.riskLabel(tag))
            view.detailText.text = SmartClean.describe(tag)
        } else {
            view.detailDebloatTag.isVisible = false
            val unknown = getString(R.string.apps_detail_unknown)
            view.detailBrand.text = getString(R.string.apps_detail_brand, unknown)
            view.detailCategory.text = getString(R.string.apps_detail_category, unknown)
            view.detailRisk.text = getString(R.string.apps_detail_risk, unknown)
            view.detailText.text = getString(R.string.apps_detail_no_note)
        }

        val reason = AppRules.protectedReason(app.packageName, packageName)
        view.detailProtected.isVisible = reason != null
        view.detailProtected.text = reason
        view.detailSelect.isEnabled = reason == null
        view.detailSelect.setOnClickListener {
            if (reason != null) return@setOnClickListener
            selected.add(app.packageName)
            sheet.dismiss()
            render()
        }
        view.detailControls.setOnClickListener {
            sheet.dismiss()
            startActivity(AppControlActivity.intent(this, app.packageName, app.label))
        }
        view.detailClose.setOnClickListener { sheet.dismiss() }
        sheet.show()
    }

    private fun updateBottomBar() {
        val selectedApps = apps.filter { it.packageName in selected }
        binding.bottomBar.isVisible = selectedApps.isNotEmpty()
        binding.selectionCount.text = getString(
            R.string.apps_selected_count,
            selectedApps.size,
            formatBytes(selectedApps.sumOf { it.totalBytes }),
        )
        binding.removeSelectedButton.isEnabled =
            selectedApps.isNotEmpty() && !loading && !removalRunning
    }

    private fun onChecked(app: AppEntry, checked: Boolean) {
        if (AppRules.isProtected(app.packageName, packageName)) return
        if (checked) selected.add(app.packageName) else selected.remove(app.packageName)
        render()
    }

    private fun selectAllVisible(checked: Boolean) {
        val reasons = apps.associate { it.packageName to AppRules.protectedReason(it.packageName, packageName) }
        if (checked) {
            visibleApps
                .filter { reasons[it.packageName] == null }
                .forEach { selected.add(it.packageName) }
        } else {
            visibleApps.forEach { selected.remove(it.packageName) }
        }
        render()
    }

    private fun readDataSizes() {
        if (!isAdbReady()) {
            showAdbNeeded()
            return
        }
        if (loading || removalRunning) return
        lifecycleScope.launch {
            binding.readDataButton.isEnabled = false
            binding.readDataButton.text = getString(R.string.apps_reading_data)
            val sizes = try {
                AppInventory.readDataSizes(this@AllAppsActivity, apps)
            } catch (e: Exception) {
                emptyMap<String, Long>()
            }
            if (sizes.isNotEmpty()) {
                apps = apps.map { it.copy(dataBytes = sizes[it.packageName]) }
                toast(getString(R.string.apps_data_done))
            } else {
                toast(getString(R.string.apps_data_failed))
            }
            binding.readDataButton.text = getString(R.string.apps_read_data)
            binding.readDataButton.isEnabled = isAdbReady()
            render()
        }
    }

    private fun confirmRemoval() {
        val chosen = apps.filter { it.packageName in selected }
        if (chosen.isEmpty()) return
        if (!isAdbReady()) {
            showAdbNeeded()
            return
        }
        val eligible = chosen.filter {
            !AppRules.isProtected(it.packageName, packageName)
        }
        if (eligible.isEmpty()) return
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.apps_remove_title)
            .setMessage(RemovalRules.confirmMessage(eligible, packageName))
            .setPositiveButton(R.string.apps_remove_action) { _, _ ->
                startRemoval(eligible)
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun startRemoval(chosen: List<AppEntry>) {
        removalRunning = true
        updateBottomBar()
        RemovalProgressDialog.show(this, chosen) { results ->
            removalRunning = false
            val removed = results.filter { it.ok }
                .map { it.app.packageName }
                .toSet()
            apps = apps.filterNot { it.packageName in removed }
            selected.clear()
            render()
            refreshLog()
        }
    }

    private fun showAdbNeeded() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.apps_adb_needed_title)
            .setMessage(R.string.apps_adb_needed_message)
            .setPositiveButton(R.string.protection_open_adb) { _, _ ->
                startActivity(Intent(this, DeepCleanActivity::class.java))
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun refreshLog() {
        binding.logEntries.removeAllViews()
        val entries = RemovalLog.recent(this, 3)
        binding.clearLogButton.isEnabled = entries.isNotEmpty()
        if (entries.isEmpty()) {
            binding.logEntries.addView(logText(getString(R.string.apps_log_empty)))
            return
        }
        for (entry in entries) {
            val result = if (entry.ok) {
                "Removed · " + getString(R.string.apps_log_freed, formatBytes(entry.freedBytes))
            } else {
                "Failed: ${entry.message}"
            }
            val who = "${entry.label} (${entry.packageName})"
            binding.logEntries.addView(
                logText(
                    getString(
                        R.string.apps_log_line,
                        DateFormat.getDateTimeInstance(
                            DateFormat.SHORT,
                            DateFormat.SHORT,
                        ).format(Date(entry.time)),
                        who,
                        result,
                    )
                )
            )
        }
    }

    private fun logText(text: String): TextView = TextView(this).apply {
        this.text = text
        textSize = 11f
        setTextColor(ContextCompat.getColor(this@AllAppsActivity, R.color.zw_on_surface))
        setPadding(0, dp(2), 0, dp(2))
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()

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
}

package com.tripartitus.zerowipe

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.view.isVisible
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.work.WorkInfo
import androidx.work.WorkManager
import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.databinding.FragmentProtectionUpdatesBinding
import com.tripartitus.zerowipe.protection.ProtectionDatabase
import com.tripartitus.zerowipe.protection.ProtectionLists
import com.tripartitus.zerowipe.protection.ProtectionScheduler
import com.tripartitus.zerowipe.protection.ProtectionSettings
import com.tripartitus.zerowipe.protection.SourceStatus
import java.text.DateFormat
import java.util.Date

class UpdatesFragment : Fragment() {

    private var _binding: FragmentProtectionUpdatesBinding? = null
    private val binding get() = _binding!!

    private lateinit var settings: ProtectionSettings
    private lateinit var db: ProtectionDatabase
    private val adapter = SourceStatusAdapter()

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View {
        _binding = FragmentProtectionUpdatesBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        settings = ProtectionSettings(requireContext())
        db = ProtectionDatabase.get(requireContext())

        binding.sourceList.layoutManager = LinearLayoutManager(requireContext())
        binding.sourceList.adapter = adapter

        binding.autoUpdateSwitch.isChecked = settings.autoUpdate
        binding.autoUpdateSwitch.setOnCheckedChangeListener { _, checked ->
            settings.autoUpdate = checked
            ProtectionScheduler.sync(requireContext())
            refresh()
        }
        binding.updateButton.setOnClickListener {
            ProtectionScheduler.updateNow(requireContext())
        }

        WorkManager.getInstance(requireContext())
            .getWorkInfosForUniqueWorkLiveData(ProtectionScheduler.UPDATE_NOW)
            .observe(viewLifecycleOwner) { infos ->
                render(infos.firstOrNull())
            }

        refresh()
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun render(info: WorkInfo?) {
        if (info == null) {
            binding.updateButton.isEnabled = true
            binding.progress.isVisible = false
            return
        }
        when (info.state) {
            WorkInfo.State.RUNNING, WorkInfo.State.ENQUEUED -> {
                binding.updateButton.isEnabled = false
                binding.progress.isVisible = true
                val source = info.progress.getString("source")
                val done = info.progress.getInt("done", 0)
                val total = info.progress.getInt("total", 0)
                binding.statusText.text = if (source != null && total > 0) {
                    getString(R.string.protection_update_running, source, done, total)
                } else {
                    getString(R.string.protection_scanning)
                }
            }
            WorkInfo.State.SUCCEEDED -> {
                binding.updateButton.isEnabled = true
                binding.progress.isVisible = false
                binding.statusText.text = getString(
                    R.string.protection_update_done,
                    info.outputData.getInt("ok", 0),
                    info.outputData.getInt("failed", 0),
                )
                refresh()
            }
            WorkInfo.State.FAILED -> {
                binding.updateButton.isEnabled = true
                binding.progress.isVisible = false
                binding.statusText.text = getString(
                    R.string.protection_update_failed,
                    info.outputData.getString("error") ?: "?",
                )
                refresh()
            }
            else -> {
                binding.updateButton.isEnabled = true
                binding.progress.isVisible = false
            }
        }
    }

    private fun refresh() {
        val last = db.lastUpdate()
        binding.lastUpdateText.text = if (last == null) {
            getString(R.string.protection_never_updated)
        } else {
            getString(
                R.string.protection_last_update,
                DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                    .format(Date(last)),
            )
        }
        binding.entriesText.text = getString(R.string.protection_total_entries, db.domainCount())
        val byId = db.sources().associateBy { it.id }
        val rows = ProtectionLists.SOURCES.map { source ->
            byId[source.id] ?: SourceStatus(
                id = source.id,
                name = source.name,
                url = source.url,
                licence = source.licence,
                status = "never",
                error = null,
                bytes = 0,
                sha256 = null,
                entries = 0,
                fetchedAt = null,
            )
        }
        adapter.submitList(rows)
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}

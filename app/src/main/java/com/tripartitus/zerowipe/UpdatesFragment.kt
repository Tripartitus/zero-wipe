/*
 * ZeroWipe 4.7 -- Settings > Threat lists screen.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.core.view.isVisible
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.work.WorkInfo
import androidx.work.WorkManager
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.databinding.FragmentProtectionUpdatesBinding
import com.tripartitus.zerowipe.protection.ProtectionScheduler
import com.tripartitus.zerowipe.protection.ProtectionSettings
import com.tripartitus.zerowipe.protection.threat.ThreatListOverview
import com.tripartitus.zerowipe.protection.threat.ThreatRepository
import com.tripartitus.zerowipe.protection.threat.ThreatUpdater
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

class UpdatesFragment : Fragment() {

    private var _binding: FragmentProtectionUpdatesBinding? = null
    private val binding get() = _binding!!

    private lateinit var settings: ProtectionSettings
    private val adapter = ThreatListAdapter(
        onDownloadPhishing = { confirmDownloadPhishing() },
        onUpdatePhishing = { confirmUpdatePhishing() },
        onRemovePhishing = { confirmRemovePhishing() },
    )
    private val activeWork = LinkedHashMap<UUID, Pair<WorkInfo, Boolean>>()
    private val seenStates = HashMap<UUID, WorkInfo.State>()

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

        binding.threatList.layoutManager = LinearLayoutManager(requireContext())
        binding.threatList.adapter = adapter
        binding.bundledDateText.text = getString(R.string.protection_bundled_date, "…")

        binding.autoUpdateSwitch.isChecked = settings.autoUpdate
        binding.autoUpdateSwitch.setOnCheckedChangeListener { _, checked ->
            settings.autoUpdate = checked
            ProtectionScheduler.sync(requireContext())
        }
        binding.updateButton.setOnClickListener {
            binding.statusText.text = getString(R.string.protection_updating_lists)
            ProtectionScheduler.updateNow(requireContext())
        }

        val wm = WorkManager.getInstance(requireContext())
        wm.getWorkInfosForUniqueWorkLiveData(ProtectionScheduler.UPDATE_NOW)
            .observe(viewLifecycleOwner) { infos -> onWorkChanged(infos, phishing = false) }
        wm.getWorkInfosForUniqueWorkLiveData(ProtectionScheduler.PHISHING_NOW)
            .observe(viewLifecycleOwner) { infos -> onWorkChanged(infos, phishing = true) }

        refreshAsync()
    }

    override fun onResume() {
        super.onResume()
        refreshAsync()
    }

    private fun onWorkChanged(
        infos: List<WorkInfo>,
        @Suppress("UNUSED_PARAMETER") phishing: Boolean,
    ) {
        val info = infos.firstOrNull()
        val binding = _binding ?: return
        if (info == null) {
            renderBusy()
            return
        }
        val previous = seenStates[info.id]
        seenStates[info.id] = info.state
        if (info.state == WorkInfo.State.RUNNING || info.state == WorkInfo.State.ENQUEUED) {
            activeWork[info.id] = info to phishing
            renderBusy()
            return
        }
        activeWork.remove(info.id)
        val finishedNow = previous == WorkInfo.State.RUNNING || previous == WorkInfo.State.ENQUEUED
        if (finishedNow && info.state == WorkInfo.State.SUCCEEDED) {
            binding.statusText.text = info.outputData.getString("message")
                ?: getString(
                    R.string.protection_update_done,
                    info.outputData.getInt("ok", 0),
                    info.outputData.getInt("failed", 0),
                )
            refreshAsync()
        } else if (finishedNow && info.state == WorkInfo.State.FAILED) {
            binding.statusText.text = getString(
                R.string.protection_update_failed,
                info.outputData.getString("error")
                    ?: info.outputData.getString("message")
                    ?: "?",
            )
            refreshAsync()
        }
        renderBusy()
    }

    private fun renderBusy() {
        val binding = _binding ?: return
        val running = activeWork.values.firstOrNull { (info, _) ->
            info.state == WorkInfo.State.RUNNING || info.state == WorkInfo.State.ENQUEUED
        }
        if (running == null) {
            binding.progress.isVisible = false
            binding.updateButton.isEnabled = true
            return
        }
        val (info, phishing) = running
        binding.progress.isVisible = true
        binding.updateButton.isEnabled = false
        val source = info.progress.getString("source")
        val done = info.progress.getInt("done", 0)
        val total = info.progress.getInt("total", 0)
        binding.statusText.text = when {
            source != null && total > 0 ->
                getString(R.string.protection_update_running, source, done, total)
            phishing -> getString(R.string.protection_downloading_phishing)
            else -> getString(R.string.protection_updating_lists)
        }
    }

    private fun refreshAsync() {
        val app = requireContext().applicationContext
        viewLifecycleOwner.lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val repo = ThreatRepository.get(app)
                    Triple(repo.overview(), repo.bundledDate(), repo.index().version)
                }
            }
            val binding = _binding ?: return@launch
            result.onSuccess { (rows, bundledDate, _) ->
                adapter.submitList(rows)
                binding.bundledDateText.text = bundledDate?.let {
                    getString(R.string.protection_bundled_date, ThreatFormat.listDate(it))
                } ?: getString(R.string.protection_bundled_date, "?")
                renderLastAttempt(rows)
            }.onFailure { error ->
                binding.lastUpdateText.text = getString(
                    R.string.protection_update_failed,
                    error.message ?: "?",
                )
            }
        }
    }

    private fun renderLastAttempt(rows: List<ThreatListOverview>) {
        val binding = _binding ?: return
        val latest = rows.mapNotNull { it.lastStatus }.maxByOrNull { it.at }
        if (latest == null) {
            binding.lastUpdateText.text = getString(R.string.protection_never_updated)
        } else {
            val label = getString(
                if (latest.ok) R.string.protection_attempt_ok else R.string.protection_attempt_failed,
            )
            binding.lastUpdateText.text = getString(
                R.string.protection_last_update,
                "$label — ${latest.message} (${ThreatFormat.dateTime(latest.at)})",
            )
        }
    }

    private fun isBusy(): Boolean = activeWork.values.any { (info, _) ->
        info.state == WorkInfo.State.RUNNING || info.state == WorkInfo.State.ENQUEUED
    }

    private fun confirmDownloadPhishing() {
        if (isBusy()) return
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.protection_phishing_confirm_title)
            .setMessage(R.string.protection_phishing_confirm_message)
            .setPositiveButton(R.string.protection_download) { _, _ ->
                binding.statusText.text = getString(R.string.protection_downloading_phishing)
                ProtectionScheduler.downloadPhishingNow(requireContext())
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmUpdatePhishing() {
        if (isBusy()) return
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.protection_phishing_update_confirm_title)
            .setMessage(R.string.protection_phishing_update_confirm_message)
            .setPositiveButton(R.string.protection_download) { _, _ ->
                binding.statusText.text = getString(R.string.protection_downloading_phishing)
                ProtectionScheduler.downloadPhishingNow(requireContext())
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmRemovePhishing() {
        if (isBusy()) return
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.protection_phishing_remove_title)
            .setMessage(R.string.protection_phishing_remove_message)
            .setPositiveButton(R.string.protection_remove_download) { _, _ ->
                val app = requireContext().applicationContext
                viewLifecycleOwner.lifecycleScope.launch {
                    withContext(Dispatchers.IO) {
                        ThreatUpdater(app).removePhishing()
                    }
                    if (isAdded) {
                        Toast.makeText(
                            requireContext(),
                            R.string.protection_phishing_removed,
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                    refreshAsync()
                }
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}

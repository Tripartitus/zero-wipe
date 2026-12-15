/*
 * ZeroWipe 4.7 -- threat-list integration and real-time link checks.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.databinding.FragmentProtectionSettingsBinding
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.deep.DeepCleanConnectionStatus
import com.tripartitus.zerowipe.protection.LinkGuard
import com.tripartitus.zerowipe.protection.ProtectionDatabase
import com.tripartitus.zerowipe.protection.ProtectionScheduler
import com.tripartitus.zerowipe.protection.ProtectionSettings
import kotlinx.coroutines.launch

class ProtectionSettingsFragment : Fragment() {

    private var _binding: FragmentProtectionSettingsBinding? = null
    private val binding get() = _binding!!

    private lateinit var settings: ProtectionSettings
    private lateinit var db: ProtectionDatabase
    private var suppress = false

    private val notificationLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) {
                setRealTime(true)
            } else {
                setRealTime(false)
                val ctx = context
                if (ctx != null) {
                    Toast.makeText(ctx, R.string.protection_notifications_needed, Toast.LENGTH_LONG)
                        .show()
                }
            }
        }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View {
        _binding = FragmentProtectionSettingsBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        settings = ProtectionSettings(requireContext())
        db = ProtectionDatabase.get(requireContext())

        binding.realTimeSwitch.isChecked = settings.realTime
        binding.realTimeSwitch.setOnCheckedChangeListener { _, checked ->
            if (suppress) return@setOnCheckedChangeListener
            if (checked && !hasNotificationPermission()) {
                setRealTimeSwitch(false)
                notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                setRealTime(checked)
            }
        }

        setupInterval()
        setupSafetySwitches()
        binding.clearIgnoredButton.setOnClickListener { confirmClearIgnored() }
        binding.linkSettingsButton.setOnClickListener {
            LinkGuard.openAccessibilitySettings(requireContext())
        }
        binding.licencesButton.setOnClickListener { LicencesDialog.show(requireContext()) }
        binding.adbButton.setOnClickListener {
            startActivity(Intent(requireContext(), DeepCleanActivity::class.java))
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                DeepCleanConnectionHolder.get(requireContext()).state.collect { state ->
                    _binding?.adbStatus?.text = getString(
                        R.string.protection_adb_status,
                        getString(
                            if (state.status == DeepCleanConnectionStatus.READY) {
                                R.string.protection_adb_ready
                            } else {
                                R.string.protection_adb_off
                            }
                        ),
                    )
                }
            }
        }
        refreshIgnored()
    }

    override fun onResume() {
        super.onResume()
        setRealTimeSwitch(settings.realTime)
        updateSafetySwitches()
        refreshIgnored()
        refreshLinkStatus()
    }

    private fun setupInterval() {
        val intervals = ProtectionSettings.ALLOWED_INTERVALS.toList()
        val labels = intervals.map { hours ->
            getString(
                when (hours) {
                    6 -> R.string.protection_interval_6
                    12 -> R.string.protection_interval_12
                    24 -> R.string.protection_interval_24
                    else -> R.string.protection_interval_48
                }
            )
        }
        binding.intervalSpinner.adapter = ArrayAdapter(
            requireContext(),
            android.R.layout.simple_spinner_dropdown_item,
            labels,
        )
        binding.intervalSpinner.setSelection(
            intervals.indexOf(settings.scanIntervalHours).coerceAtLeast(0),
            false,
        )
        binding.intervalSpinner.onItemSelectedListener =
            object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(
                    parent: AdapterView<*>?,
                    view: View?,
                    position: Int,
                    id: Long,
                ) {
                    val hours = intervals[position]
                    if (settings.scanIntervalHours == hours) return
                    settings.scanIntervalHours = hours
                    if (settings.realTime) {
                        ProtectionScheduler.scheduleScan(requireContext(), hours)
                    }
                }

                override fun onNothingSelected(parent: AdapterView<*>?) {
                }
            }
    }

    private fun setupSafetySwitches() {
        updateSafetySwitches()
        binding.askSwitch.setOnCheckedChangeListener { _, checked ->
            if (suppress) return@setOnCheckedChangeListener
            settings.askBeforeRemove = checked
            if (checked) settings.autoRemoveHigh = false
            updateSafetySwitches()
        }
        binding.autoRemoveSwitch.setOnCheckedChangeListener { _, checked ->
            if (suppress) return@setOnCheckedChangeListener
            if (checked) {
                setAutoRemoveSwitch(false)
                showAutoRemoveWarning()
            } else {
                settings.autoRemoveHigh = false
            }
        }
    }

    private fun updateSafetySwitches() {
        suppress = true
        binding.askSwitch.isChecked = settings.askBeforeRemove
        binding.autoRemoveSwitch.isEnabled = !settings.askBeforeRemove
        binding.autoRemoveSwitch.isChecked = settings.autoRemoveHigh
        suppress = false
    }

    private fun showAutoRemoveWarning() {
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.protection_auto_remove_warning_title)
            .setMessage(R.string.protection_auto_remove_warning)
            .setPositiveButton(R.string.protection_continue) { _, _ ->
                settings.autoRemoveHigh = true
                updateSafetySwitches()
                toast(getString(R.string.protection_auto_remove_on))
            }
            .setNegativeButton(R.string.cancel) { _, _ ->
                updateSafetySwitches()
            }
            .show()
    }

    private fun setRealTime(enabled: Boolean) {
        val ctx = context ?: return
        settings.realTime = enabled
        ProtectionScheduler.sync(ctx)
        setRealTimeSwitch(enabled)
        refreshLinkStatus()
        if (enabled && !LinkGuard.isEnabled(ctx)) showLinkGuardPrompt()
    }

    private fun refreshLinkStatus() {
        val view = _binding ?: return
        val ctx = context ?: return
        val realTime = settings.realTime
        val enabled = LinkGuard.isEnabled(ctx)
        view.linkCheckStatus.text = getString(
            when {
                !realTime -> R.string.protection_link_check_off_real_time
                enabled -> R.string.protection_link_check_on
                else -> R.string.protection_link_check_need_access
            }
        )
        view.linkSettingsButton.isVisible = realTime && !enabled
    }

    private fun showLinkGuardPrompt() {
        val ctx = context ?: return
        MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.link_guard_prompt_title)
            .setMessage(R.string.link_guard_prompt_message)
            .setPositiveButton(R.string.link_guard_open_settings) { _, _ ->
                LinkGuard.openAccessibilitySettings(requireContext())
            }
            .setNegativeButton(R.string.protection_not_now, null)
            .show()
    }

    private fun setRealTimeSwitch(enabled: Boolean) {
        val view = _binding ?: return
        suppress = true
        view.realTimeSwitch.isChecked = enabled
        suppress = false
    }

    private fun setAutoRemoveSwitch(enabled: Boolean) {
        val view = _binding ?: return
        suppress = true
        view.autoRemoveSwitch.isChecked = enabled
        suppress = false
    }

    private fun hasNotificationPermission(): Boolean =
        Build.VERSION.SDK_INT < 33 ||
            ContextCompat.checkSelfPermission(
                requireContext(),
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED

    private fun refreshIgnored() {
        val count = db.allowedCount()
        binding.ignoredCount.text = if (count == 0) {
            getString(R.string.protection_no_ignored)
        } else {
            getString(R.string.protection_ignored_count, count)
        }
        binding.clearIgnoredButton.isEnabled = count > 0
    }

    private fun confirmClearIgnored() {
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.protection_clear_ignored_title)
            .setMessage(R.string.protection_clear_ignored_message)
            .setPositiveButton(R.string.protection_clear_ignored) { _, _ ->
                db.clearAllowed()
                refreshIgnored()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun toast(message: String) {
        Toast.makeText(requireContext(), message, Toast.LENGTH_LONG).show()
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}

package com.tripartitus.zerowipe

import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.view.isVisible
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.core.AllFilesAccess
import com.tripartitus.zerowipe.databinding.FragmentProtectionScanBinding
import com.tripartitus.zerowipe.protection.ProtectionActions
import com.tripartitus.zerowipe.protection.ProtectionDatabase
import com.tripartitus.zerowipe.protection.ProtectionScanner
import com.tripartitus.zerowipe.protection.ScanProgress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

class ScanFragment : Fragment() {

    private var _binding: FragmentProtectionScanBinding? = null
    private val binding get() = _binding!!

    private var scanning = false

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View {
        _binding = FragmentProtectionScanBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        binding.scanButton.setOnClickListener { startScan(false) }
        binding.deepScanButton.setOnClickListener {
            if (!ProtectionActions.isAdbReady(requireContext())) {
                showAdbNeeded()
            } else {
                startScan(true)
            }
        }
        binding.filesButton.setOnClickListener {
            AllFilesAccess.openSettings(requireActivity())
        }
        refreshFiles()
        refreshLast()
    }

    override fun onResume() {
        super.onResume()
        refreshFiles()
        refreshLast()
    }

    private fun startScan(deep: Boolean) {
        if (scanning) return
        if (deep && !ProtectionActions.isAdbReady(requireContext())) {
            showAdbNeeded()
            return
        }
        scanning = true
        binding.scanButton.isEnabled = false
        binding.deepScanButton.isEnabled = false
        binding.progress.isVisible = true
        binding.progress.isIndeterminate = true
        binding.statusText.text = getString(
            if (deep) R.string.protection_scan_deep_running else R.string.protection_scan_normal_running
        )

        viewLifecycleOwner.lifecycleScope.launch {
            try {
                val report = ProtectionScanner(requireContext()).scan(deep = deep) { progress ->
                    activity?.runOnUiThread {
                        val view = _binding ?: return@runOnUiThread
                        renderProgress(view, progress)
                    }
                }
                val id = withContext(Dispatchers.IO) {
                    ProtectionDatabase.get(requireContext()).saveReport(report)
                }
                val count = report.findings.size
                binding.statusText.text = getString(R.string.protection_scan_done, count)
                refreshLast()
                startActivity(
                    Intent(requireContext(), ScanReportActivity::class.java)
                        .putExtra(ScanReportActivity.EXTRA_REPORT_ID, id)
                )
            } catch (e: Exception) {
                binding.statusText.text = getString(
                    R.string.protection_scan_failed,
                    e.message ?: "?",
                )
            } finally {
                scanning = false
                _binding?.let {
                    it.scanButton.isEnabled = true
                    it.deepScanButton.isEnabled = true
                    it.progress.isVisible = false
                }
            }
        }
    }

    private fun renderProgress(
        view: FragmentProtectionScanBinding,
        progress: ScanProgress,
    ) {
        if (progress.total <= 0) {
            view.progress.isIndeterminate = true
        } else {
            view.progress.isIndeterminate = false
            view.progress.max = progress.total.coerceAtLeast(1)
            view.progress.progress = progress.current.coerceIn(0, progress.total.coerceAtLeast(1))
        }
        view.statusText.text = getString(
            R.string.protection_scan_stage,
            progress.stage,
            progress.current,
            progress.total,
        )
    }

    private fun refreshFiles() {
        val granted = AllFilesAccess.isGranted(requireContext())
        binding.filesStatus.text = getString(
            R.string.protection_scan_all_files,
            getString(if (granted) R.string.protection_granted else R.string.protection_not_granted),
        )
        binding.filesButton.text = getString(
            if (granted) R.string.all_files_open_settings else R.string.all_files_grant
        )
    }

    private fun refreshLast() {
        val report = ProtectionDatabase.get(requireContext()).lastReport()
        if (report == null) {
            binding.lastScanText.text = getString(R.string.protection_last_scan_none)
            binding.lastScanSummary.text = ""
            binding.viewReportButton.isVisible = false
            return
        }
        binding.lastScanText.text = getString(
            R.string.protection_last_scan,
            DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                .format(Date(report.created)),
        )
        binding.lastScanSummary.text = getString(
            R.string.protection_last_scan_summary,
            report.findings.size,
            getString(
                if (report.deep) R.string.protection_report_deep else R.string.protection_report_normal
            ),
        )
        binding.viewReportButton.isVisible = true
        binding.viewReportButton.setOnClickListener {
            startActivity(
                Intent(requireContext(), ScanReportActivity::class.java)
                    .putExtra(ScanReportActivity.EXTRA_REPORT_ID, report.id)
            )
        }
    }

    private fun showAdbNeeded() {
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.protection_adb_needed_title)
            .setMessage(R.string.protection_adb_needed_message)
            .setPositiveButton(R.string.protection_open_adb) { _, _ ->
                startActivity(Intent(requireContext(), DeepCleanActivity::class.java))
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}

package com.tripartitus.zerowipe

import android.os.Bundle
import android.view.MenuItem
import android.widget.EditText
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.controls.Backend
import com.tripartitus.zerowipe.controls.BackendSession
import com.tripartitus.zerowipe.controls.ControlRules
import com.tripartitus.zerowipe.controls.DnsMode
import com.tripartitus.zerowipe.controls.DnsPreset
import com.tripartitus.zerowipe.controls.PrivateDns
import com.tripartitus.zerowipe.databinding.ActivityPrivateDnsBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class PrivateDnsActivity : AppCompatActivity() {

    private lateinit var binding: ActivityPrivateDnsBinding
    private lateinit var backend: Backend
    private var session: BackendSession? = null
    private var current: PrivateDns.Current = PrivateDns.Current(DnsMode.AUTOMATIC, "", false)
    private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityPrivateDnsBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)
        backend = Backend(this)
        val presets = ControlRules.DNS_PRESETS.associateBy { it.id }
        binding.dnsAutomaticButton.setOnClickListener {
            presets["automatic"]?.let { preset -> confirmPreset(preset, null) }
        }
        binding.dnsAdguardButton.setOnClickListener {
            presets["adguard"]?.let { preset -> confirmPreset(preset, null) }
        }
        binding.dnsCloudflareButton.setOnClickListener {
            presets["cloudflare"]?.let { preset -> confirmPreset(preset, null) }
        }
        binding.dnsNextDnsButton.setOnClickListener { askNextDns() }
        binding.customApplyButton.setOnClickListener { applyCustom() }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun refresh() {
        binding.dnsCurrent.text = getString(R.string.control_ops_reading)
        binding.dnsBackend.text = ""
        lifecycleScope.launch {
            val s = withContext(Dispatchers.IO) { backend.detectSession() }
            session = s
            val read = withContext(Dispatchers.IO) { PrivateDns.read(this@PrivateDnsActivity, s) }
            current = read
            binding.dnsCurrent.text = getString(
                if (read.fromShell) R.string.dns_current_shell else R.string.dns_current,
                PrivateDns.describe(read),
                s.path?.label ?: "",
            )
            binding.dnsBackend.text = s.access.message
            binding.customHostInput.setText(read.host)
        }
    }

    private fun askNextDns() {
        val input = EditText(this).apply {
            hint = getString(R.string.dns_nextdns_id_hint)
            setSingleLine(true)
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.dns_nextdns_title)
            .setMessage(R.string.dns_nextdns_msg)
            .setView(input)
            .setPositiveButton(R.string.dns_continue) { _, _ ->
                val host = ControlRules.nextDnsHost(input.text?.toString().orEmpty())
                confirmHost(DnsMode.HOSTNAME, host)
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun applyCustom() {
        val host = binding.customHostInput.text?.toString()?.trim().orEmpty()
        if (!ControlRules.isHostName(host)) {
            toast(getString(R.string.dns_invalid_host))
            return
        }
        confirmHost(DnsMode.HOSTNAME, host)
    }

    private fun confirmPreset(preset: DnsPreset, hostOverride: String?) {
        if (preset.mode == DnsMode.HOSTNAME) {
            confirmHost(preset.mode, hostOverride ?: preset.host.orEmpty())
        } else {
            confirmApply(preset.mode, null, preset.label)
        }
    }

    private fun confirmHost(mode: DnsMode, host: String) {
        if (!ControlRules.isHostName(host)) {
            toast(getString(R.string.dns_invalid_host))
            return
        }
        confirmApply(mode, host, host)
    }

    private fun confirmApply(mode: DnsMode, host: String?, targetLabel: String) {
        if (busy) return
        val currentLabel = PrivateDns.describe(current)
        val newLabel = if (mode == DnsMode.HOSTNAME) targetLabel else mode.label
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.dns_confirm_title)
            .setMessage(
                getString(
                    R.string.dns_confirm_msg,
                    currentLabel,
                    newLabel,
                    getString(R.string.dns_warning),
                )
            )
            .setPositiveButton(R.string.dns_continue) { _, _ -> apply(mode, host) }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun apply(mode: DnsMode, host: String?) {
        if (busy) return
        busy = true
        binding.dnsResult.text = getString(R.string.control_ops_reading)
        lifecycleScope.launch {
            val s = session
            val result = withContext(Dispatchers.IO) {
                PrivateDns.apply(this@PrivateDnsActivity, s, mode, host)
            }
            busy = false
            binding.dnsResult.text = result.message
            if (result.ok) {
                toast(result.message)
            } else {
                MaterialAlertDialogBuilder(this@PrivateDnsActivity)
                    .setTitle(R.string.dns_title)
                    .setMessage(result.message)
                    .setPositiveButton(android.R.string.ok, null)
                    .show()
            }
            refresh()
        }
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
}

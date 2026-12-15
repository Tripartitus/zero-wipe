package com.tripartitus.zerowipe

import android.os.Bundle
import android.view.MenuItem
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.google.android.material.color.MaterialColors
import com.tripartitus.zerowipe.databinding.ActivitySelfGrantBinding
import com.tripartitus.zerowipe.databinding.ItemPowerBinding
import com.tripartitus.zerowipe.deep.DeepCleanConnection
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.powers.Power
import com.tripartitus.zerowipe.powers.PowerResult
import com.tripartitus.zerowipe.powers.PowerState
import com.tripartitus.zerowipe.powers.SelfGrant
import com.tripartitus.zerowipe.powers.SelfGrantSession
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The screen grants a fixed list of powers to this app over the existing ADB
 * connection. Nothing runs until a button is tapped, and the state shown is
 * always read back from Android.
 */
class SelfGrantActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySelfGrantBinding
    private lateinit var connection: DeepCleanConnection
    private var busy = false
    private val results = LinkedHashMap<String, PowerResult>()
    private val commands = LinkedHashMap<String, String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySelfGrantBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)
        connection = DeepCleanConnectionHolder.get(this)

        binding.powersGrantButton.setOnClickListener { run(grants = true) }
        binding.powersCheckButton.setOnClickListener { run(grants = false) }

        renderRows()
        // A read-only check on open. It runs no grant command.
        run(grants = false)
    }

    private fun run(grants: Boolean) {
        if (busy) return
        busy = true
        setButtons(false)
        binding.powersStateText.text = getString(
            if (grants) R.string.powers_granting else R.string.powers_checking,
        )
        lifecycleScope.launch {
            val session = SelfGrantSession { command -> connection.shell(command) }
            val pairs = withContext(Dispatchers.IO) {
                if (grants) session.grantAll() else session.checkAll()
            }
            results.clear()
            pairs.forEach { (power, result) -> results[power.id] = result }
            commands.clear()
            for (power in SelfGrant.POWERS) {
                val entry = session.entries.lastOrNull {
                    it.command == SelfGrant.grantCommand(power) ||
                        it.command == SelfGrant.checkCommand(power)
                }
                commands[power.id] = entry?.command.orEmpty()
            }
            busy = false
            setButtons(true)
            binding.powersStateText.text = getString(R.string.powers_done)
            renderRows()
            renderLog(session)
        }
    }

    private fun renderRows() {
        binding.powersList.removeAllViews()
        for (power in SelfGrant.POWERS) {
            val row = ItemPowerBinding.inflate(layoutInflater, binding.powersList, false)
            row.powerLabel.text = power.label
            row.powerDetail.text = power.detail
            val result = results[power.id]
            row.powerState.text = stateText(result)
            row.powerState.setTextColor(stateColor(result))
            val command = commands[power.id].orEmpty()
            row.powerCommand.isVisible = command.isNotEmpty()
            row.powerCommand.text = command
            binding.powersList.addView(row.root)
        }
    }

    private fun stateText(result: PowerResult?): String = when (result?.state) {
        PowerState.GRANTED -> getString(R.string.powers_state_granted)
        PowerState.NOT_GRANTED ->
            getString(R.string.powers_state_not_granted, result.message)
        PowerState.FAILED ->
            getString(R.string.powers_state_failed, result.message)
        null -> getString(R.string.powers_not_checked)
    }

    private fun stateColor(result: PowerResult?): Int = when (result?.state) {
        PowerState.GRANTED -> MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorPrimary,
        )
        PowerState.FAILED -> MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorError,
        )
        else -> MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorOnSurfaceVariant,
        )
    }

    private fun renderLog(session: SelfGrantSession) {
        val lines = session.entries.takeLast(50).map { entry ->
            "${entry.command}\n  " + (entry.output.ifBlank { "(no output)" })
        }
        binding.powersLogText.text = lines.joinToString("\n").ifBlank {
            getString(R.string.powers_log_empty)
        }
    }

    private fun setButtons(enabled: Boolean) {
        binding.powersGrantButton.isEnabled = enabled
        binding.powersCheckButton.isEnabled = enabled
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

package com.tripartitus.zerowipe

import android.content.SharedPreferences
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
import com.tripartitus.zerowipe.powers.PowerResult
import com.tripartitus.zerowipe.powers.PowerState
import com.tripartitus.zerowipe.powers.PowersAccess
import com.tripartitus.zerowipe.powers.PowersAccessDetector
import com.tripartitus.zerowipe.powers.PowersPath
import com.tripartitus.zerowipe.powers.RootPowersRunner
import com.tripartitus.zerowipe.powers.SelfGrant
import com.tripartitus.zerowipe.powers.SelfGrantSession
import com.tripartitus.zerowipe.root.RootEngine
import com.tripartitus.zerowipe.root.RootLog
import com.tripartitus.zerowipe.root.RootProfiles
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The screen grants a fixed list of powers to this app. With active root it
 * runs every fixed command through the guarded root shell, with no ADB. With
 * no root it uses the existing ADB connection. Nothing runs until the read-only
 * check on open or a button tap, and every row is read back from Android.
 */
class SelfGrantActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySelfGrantBinding
    private lateinit var connection: DeepCleanConnection
    private lateinit var prefs: SharedPreferences
    private lateinit var engine: RootEngine
    private var busy = false
    private var path: PowersPath? = null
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
        prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
        engine = RootEngine(
            bundled = RootProfiles.parse(RootDevice.readBundled(this)),
            log = RootLog(),
            facts = { RootDevice.readFacts() },
            access = { RootDevice.detectAccess(this) },
            lastSupported = { prefs.getString(KEY_LAST_KERNEL, null) },
            rememberSupported = {
                prefs.edit().putString(KEY_LAST_KERNEL, it).apply()
            },
            askRoot = { RootPowersRunner().probe() },
        )

        binding.powersGrantButton.setOnClickListener { run(grants = true) }
        binding.powersCheckButton.setOnClickListener { run(grants = false) }

        renderAccess()
        renderRows()
        // Read-only check on open. It detects root first and runs no grant.
        run(grants = false)
    }

    private fun run(grants: Boolean) {
        if (busy) return
        busy = true
        setButtons(false)
        binding.powersStateText.text = getString(R.string.powers_detecting_root)
        lifecycleScope.launch {
            val access = withContext(Dispatchers.IO) {
                PowersAccessDetector(
                    refresh = { engine.refresh() },
                    askRoot = { RootPowersRunner().probe() },
                ).detect()
            }
            path = access.path
            renderAccess()
            renderRows()
            updateGrantButton()
            binding.powersStateText.text = getString(
                when {
                    grants && access.path == PowersPath.ROOT -> R.string.powers_granting_root
                    grants -> R.string.powers_granting
                    access.path == PowersPath.ROOT -> R.string.powers_checking_root
                    else -> R.string.powers_checking
                },
            )
            val session = if (access.path == PowersPath.ROOT) {
                val runner = RootPowersRunner()
                SelfGrantSession(PowersPath.ROOT) { command -> runner.run(command) }
            } else {
                SelfGrantSession(PowersPath.ADB) { command -> connection.shell(command) }
            }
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
            renderAccess()
            setButtons(true)
            binding.powersStateText.text = getString(
                when {
                    access.path == PowersPath.ROOT -> R.string.powers_done_root
                    else -> R.string.powers_done
                },
            )
            renderRows()
            renderLog(session)
        }
    }

    private fun renderAccess() {
        val primary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorPrimary,
        )
        val secondary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorOnSurfaceVariant,
        )
        when (path) {
            PowersPath.ROOT -> {
                binding.powersRootStatus.text = getString(R.string.powers_root_active)
                binding.powersRootStatus.setTextColor(primary)
                binding.powersIntro.text = getString(R.string.powers_intro_root)
                binding.powersStayNote.text = getString(R.string.powers_stay_root)
                binding.powersRootNote.text = getString(R.string.powers_root_note_active)
                binding.powersRootNote.setTextColor(secondary)
            }
            PowersPath.ADB -> {
                binding.powersRootStatus.text = getString(R.string.powers_root_inactive)
                binding.powersRootStatus.setTextColor(secondary)
                binding.powersIntro.text = getString(R.string.powers_intro)
                binding.powersStayNote.text = getString(R.string.powers_stay)
                binding.powersRootNote.text = getString(R.string.powers_root_note_no_root)
                binding.powersRootNote.setTextColor(secondary)
            }
            null -> {
                binding.powersRootStatus.text = getString(R.string.powers_detecting_root)
                binding.powersRootStatus.setTextColor(secondary)
                binding.powersIntro.text = getString(R.string.powers_intro)
                binding.powersStayNote.text = getString(R.string.powers_stay)
                binding.powersRootNote.text = getString(R.string.powers_root_note_checking)
                binding.powersRootNote.setTextColor(secondary)
            }
        }
    }

    private fun renderRows() {
        binding.powersList.removeAllViews()
        val primary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorPrimary,
        )
        val secondary = MaterialColors.getColor(
            binding.root,
            com.google.android.material.R.attr.colorOnSurfaceVariant,
        )
        for (power in SelfGrant.POWERS) {
            val row = ItemPowerBinding.inflate(layoutInflater, binding.powersList, false)
            row.powerLabel.text = power.label
            row.powerDetail.text = power.detail
            row.powerPath.text = when (path) {
                PowersPath.ROOT -> getString(R.string.powers_path_root)
                PowersPath.ADB -> getString(R.string.powers_path_adb)
                null -> getString(R.string.powers_path_checking)
            }
            row.powerPath.setTextColor(if (path == PowersPath.ROOT) primary else secondary)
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
            val pathLabel = if (entry.path == PowersPath.ROOT) {
                getString(R.string.powers_path_root)
            } else {
                getString(R.string.powers_path_adb)
            }
            "$pathLabel: ${entry.command}\n  " + (entry.output.ifBlank { "(no output)" })
        }
        binding.powersLogText.text = lines.joinToString("\n").ifBlank {
            getString(R.string.powers_log_empty)
        }
    }

    private fun updateGrantButton() {
        binding.powersGrantButton.text = getString(
            if (path == PowersPath.ROOT) R.string.powers_grant_root else R.string.powers_grant,
        )
    }

    private fun setButtons(enabled: Boolean) {
        updateGrantButton()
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

    private companion object {
        const val PREFS = "root_screen"
        const val KEY_LAST_KERNEL = "last_supported_kernel"
    }
}

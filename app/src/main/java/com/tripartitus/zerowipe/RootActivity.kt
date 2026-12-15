package com.tripartitus.zerowipe

import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.os.Bundle
import android.view.MenuItem
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.google.android.material.color.MaterialColors
import com.tripartitus.zerowipe.databinding.ActivityRootBinding
import com.tripartitus.zerowipe.root.RootActions
import com.tripartitus.zerowipe.root.RootAnswer
import com.tripartitus.zerowipe.root.RootEngine
import com.tripartitus.zerowipe.root.RootLog
import com.tripartitus.zerowipe.root.RootProfile
import com.tripartitus.zerowipe.root.RootProfiles
import com.tripartitus.zerowipe.root.RootRequest
import com.tripartitus.zerowipe.root.RootRunGate
import com.tripartitus.zerowipe.root.RootState
import com.tripartitus.zerowipe.root.RootStatus
import com.tripartitus.zerowipe.root.RunGate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

/**
 * Reads the kernel of this phone and selects one of three states:
 * a profile match, an already rooted phone, or no support.
 * On an exact match, both confirmations open the staged GhostLock native run.
 */
class RootActivity : AppCompatActivity() {

    private lateinit var binding: ActivityRootBinding
    private lateinit var prefs: SharedPreferences
    private lateinit var engine: RootEngine
    private var answer: RootAnswer? = null
    private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityRootBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)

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
            askRoot = { askRootNow() },
        )

        binding.rootRunButton.isEnabled = false
        binding.rootRunButton.setOnClickListener { confirmRun() }
        binding.rootRunLine.text = RootActions.RUN_LINE
        binding.rootAskButton.setOnClickListener { askRoot() }
        binding.rootGhostlockButton.setOnClickListener { open(URL_GHOSTLOCK) }
        binding.rootDfrootButton.setOnClickListener { open(URL_DFROOT) }
        binding.rootRootMyDeviceButton.setOnClickListener { open(URL_ROOT_MY_DEVICE) }
        binding.rootPortsButton.setOnClickListener { open(URL_PORTS) }
    }

    override fun onResume() {
        super.onResume()
        // Every open reads the phone again, so a kernel change shows at once.
        refresh()
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    private fun refresh() {
        lifecycleScope.launch {
            val status = withContext(Dispatchers.IO) { engine.refresh() }
            render(status)
        }
    }

    private fun askRoot() {
        if (busy) return
        busy = true
        binding.rootAskButton.isEnabled = false
        binding.rootAnswerText.text = getString(R.string.root_asking)
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { engine.askForRoot() }
            answer = result
            busy = false
            binding.rootAskButton.isEnabled = true
            render(engine.status)
        }
    }

    private fun render(status: RootStatus) {
        binding.rootKernelText.text =
            engine.device.kernel.ifBlank { getString(R.string.root_not_read) }
        val model = engine.device.model.ifBlank { getString(R.string.root_not_read) }
        val codename = engine.device.codename
        binding.rootModelText.text =
            if (codename.isBlank()) model else "$model · $codename"
        binding.rootPatchText.text =
            engine.device.patch.ifBlank { getString(R.string.root_patch_unknown) }

        binding.rootMatchGroup.isVisible = status.state == RootState.PROFILE_MATCH
        binding.rootRootGroup.isVisible = status.state == RootState.ROOT_AVAILABLE
        binding.rootUnsupportedGroup.isVisible = status.state == RootState.UNSUPPORTED
        binding.rootRunButton.isEnabled =
            RootActions.RUN_ENABLED && status.state == RootState.PROFILE_MATCH && !busy

        binding.rootStateText.setTextColor(
            MaterialColors.getColor(binding.root, com.google.android.material.R.attr.colorPrimary),
        )
        when (status) {
            is RootStatus.Matched -> {
                binding.rootStateText.text =
                    getString(R.string.root_match_profile, status.profile.name)
                binding.rootProfileText.text = status.profile.deviceLine
                binding.rootReasonText.isVisible = false
            }
            is RootStatus.Rooted -> {
                binding.rootStateText.text = getString(R.string.root_no_match)
                binding.rootReasonText.text = "Root is already available."
                binding.rootReasonText.isVisible = true
            }
            is RootStatus.Unsupported -> {
                binding.rootStateText.text = getString(R.string.root_no_match)
                binding.rootStateText.setTextColor(
                    MaterialColors.getColor(
                        binding.root,
                        com.google.android.material.R.attr.colorError,
                    ),
                )
                binding.rootReasonText.text = status.reason
                binding.rootReasonText.isVisible = true
            }
        }

        binding.rootAnswerText.text = when (answer) {
            RootAnswer.GRANTED -> getString(R.string.root_answer_granted)
            RootAnswer.DENIED -> getString(R.string.root_answer_denied)
            RootAnswer.FAILED -> getString(R.string.root_answer_failed)
            null -> ""
        }
        renderLog()
    }

    private fun renderLog() {
        val entries = engine.log.last(60)
        binding.rootLogText.text = if (entries.isEmpty()) {
            getString(R.string.root_log_empty)
        } else {
            entries.joinToString("\n") { entry ->
                val mark = if (entry.ok) "" else "  [!]"
                "${entry.event}: ${entry.detail}$mark"
            }
        }
    }

    private fun confirmRun() {
        if (busy) return
        val status = engine.status
        val gate = RootRunGate.check(status)
        if (gate is RunGate.Closed) {
            engine.log.add("run", gate.reason, ok = false)
            renderLog()
            return
        }
        val profile = (status as RootStatus.Matched).profile
        val facts = RootDevice.readFacts()
        if (facts.kernel.trim() != profile.kernel) {
            engine.log.add("run", "Kernel changed since the match. Run refused.", ok = false)
            renderLog()
            return
        }
        RootConfirmDialog(this) { startRun(profile) }.show()
    }

    private fun startRun(profile: RootProfile) {
        if (busy) return
        busy = true
        binding.rootRunButton.isEnabled = false
        binding.rootAskButton.isEnabled = false
        engine.log.add("run", "Run confirmed for ${profile.name} (${profile.kernel}).")
        renderLog()
        lifecycleScope.launch {
            val outcome = withContext(Dispatchers.IO) { executeRun(profile) }
            busy = false
            binding.rootAskButton.isEnabled = true
            binding.rootRunButton.isEnabled =
                RootActions.RUN_ENABLED && engine.status.state == RootState.PROFILE_MATCH
            binding.rootRunLine.text = outcome
            renderLog()
        }
    }

    private fun executeRun(profile: RootProfile): String =
        RootRunRunner(this, engine.log).run(profile)

    /** Runs `su -c id` once and reads the answer. The owner decides. */
    private fun askRootNow(): RootAnswer = runCatching {
        val process = ProcessBuilder("su", "-c", "id").redirectErrorStream(true).start()
        val text = process.inputStream.bufferedReader().use { it.readText() }
        if (!process.waitFor(25, TimeUnit.SECONDS)) {
            process.destroy()
            RootAnswer.FAILED
        } else {
            RootRequest.read(process.exitValue(), text)
        }
    }.getOrDefault(RootAnswer.FAILED)

    private fun open(url: String) {
        runCatching {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }
    }

    private companion object {
        const val PREFS = "root_screen"
        const val KEY_LAST_KERNEL = "last_supported_kernel"
        const val URL_GHOSTLOCK =
            "https://github.com/NebuSec/CyberMeowfia/tree/main/IonStack/CVE-2026-43499"
        const val URL_DFROOT = "https://github.com/diabl0w/DFRoot"
        const val URL_ROOT_MY_DEVICE =
            "https://github.com/fynks/awesome-temporary-root/blob/main/docs/devices/xiaomi.md"
        const val URL_PORTS = "https://github.com/fynks/awesome-temporary-root"
    }
}

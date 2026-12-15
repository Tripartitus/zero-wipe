package com.tripartitus.zerowipe

import android.content.pm.PackageManager
import android.os.Bundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.tripartitus.zerowipe.databinding.ActivityShellApprovalBinding
import com.tripartitus.zerowipe.shell.PromptText
import com.tripartitus.zerowipe.shell.ShizukuProtocol
import com.tripartitus.zerowipe.shell.ShellApprovalStore

/**
 * The only new screen in phase 1. The shell server opens it when a client app
 * asks for permission. It shows the app, the package and the uid, and it saves
 * one of three answers.
 */
class ShellApprovalActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Only the shell server (uid 2000) or this app may open the prompt.
        val from = launchedFromUid
        val mine = android.os.Process.myUid()
        if (from != 2000 && from != mine) {
            finish()
            return
        }
        val packageName = intent.getStringExtra(ShizukuProtocol.EXTRA_APPROVAL_PACKAGE)
        if (packageName.isNullOrBlank()) {
            finish()
            return
        }
        val store = ShellApprovalStore(this)
        val uid = store.uidOf(packageName)
        if (uid < 0) {
            Toast.makeText(this, R.string.shell_approval_unknown, Toast.LENGTH_LONG).show()
            finish()
            return
        }
        val binding = ActivityShellApprovalBinding.inflate(layoutInflater)
        setContentView(binding.root)
        applySystemBarPadding(binding.root)

        val info = try {
            packageManager.getApplicationInfo(packageName, 0)
        } catch (e: PackageManager.NameNotFoundException) {
            null
        }
        val appName = info?.loadLabel(packageManager)?.toString() ?: packageName
        binding.approvalIcon.setImageDrawable(
            try {
                info?.loadIcon(packageManager)
            } catch (e: Exception) {
                null
            }
        )
        binding.approvalTitle.text = PromptText.title(appName)
        binding.approvalBody.text = PromptText.body(appName, packageName, uid)
        binding.approvalAllow.text = PromptText.allow()
        binding.approvalDeny.text = PromptText.deny()
        binding.approvalDenyForever.text = PromptText.denyForever()

        binding.approvalAllow.setOnClickListener {
            store.allow(packageName, uid)
            Toast.makeText(
                this,
                getString(R.string.shell_approval_saved_allow, appName),
                Toast.LENGTH_LONG,
            ).show()
            finish()
        }
        binding.approvalDeny.setOnClickListener {
            store.deny(packageName, uid)
            Toast.makeText(
                this,
                getString(R.string.shell_approval_saved_deny, appName),
                Toast.LENGTH_LONG,
            ).show()
            finish()
        }
        binding.approvalDenyForever.setOnClickListener {
            store.denyForever(packageName, uid)
            Toast.makeText(
                this,
                getString(R.string.shell_approval_saved_never, appName),
                Toast.LENGTH_LONG,
            ).show()
            finish()
        }
    }
}

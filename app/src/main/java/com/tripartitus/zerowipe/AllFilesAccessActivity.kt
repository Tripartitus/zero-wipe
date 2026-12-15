package com.tripartitus.zerowipe

import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import com.tripartitus.zerowipe.core.AllFilesAccess
import com.tripartitus.zerowipe.core.AllFilesAccessPrompt
import com.tripartitus.zerowipe.databinding.ActivityAllFilesAccessBinding

/**
 * One clear screen before the main screen. It is shown only when the permission
 * is missing and the user has not skipped it in this process session.
 */
class AllFilesAccessActivity : AppCompatActivity() {

    private lateinit var binding: ActivityAllFilesAccessBinding
    private var wentToSettings = false
    private var openingMain = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (AllFilesAccess.isGranted(this)) {
            openMain()
            return
        }

        binding = ActivityAllFilesAccessBinding.inflate(layoutInflater)
        setContentView(binding.root)
        applySystemBarPadding(binding.root)
        AllFilesAccessPrompt.markShown()

        binding.allFilesStatus.text = getString(R.string.all_files_not_granted)
        binding.allowAllFilesButton.setOnClickListener {
            wentToSettings = true
            AllFilesAccess.openSettings(this)
        }
        binding.notNowButton.setOnClickListener {
            openMain()
        }
    }

    override fun onResume() {
        super.onResume()
        if (openingMain) return
        if (AllFilesAccess.isGranted(this)) {
            openMain()
            return
        }
        if (wentToSettings) {
            binding.allFilesStatus.text = getString(R.string.all_files_not_granted_yet)
        }
    }

    private fun openMain() {
        if (openingMain) return
        openingMain = true
        startActivity(
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP)
        )
        finish()
    }
}

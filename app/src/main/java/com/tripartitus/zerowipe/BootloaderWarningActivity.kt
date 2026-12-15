package com.tripartitus.zerowipe

import android.content.Intent
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.MenuItem
import androidx.appcompat.app.AppCompatActivity
import com.tripartitus.zerowipe.databinding.ActivityBootloaderWarningBinding
import com.tripartitus.zerowipe.root.BootloaderWarningGate

/**
 * The warning screen in front of the bootloader screen. Only the warning text
 * scrolls; the typed word and the Cancel/Continue buttons stay fixed below it.
 * Continue turns on only when the typed word is exactly UNLOCK.
 */
class BootloaderWarningActivity : AppCompatActivity() {

    private lateinit var binding: ActivityBootloaderWarningBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityBootloaderWarningBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        applySystemBarPadding(binding.root)

        binding.bootloaderConfirmContinue.isEnabled = false
        binding.bootloaderConfirmWord.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {
            }

            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
            }

            override fun afterTextChanged(s: Editable?) {
                val allowed = BootloaderWarningGate.allows(s?.toString().orEmpty())
                binding.bootloaderConfirmContinue.isEnabled = allowed
                binding.bootloaderConfirmHint.text = getString(
                    if (allowed) R.string.bootloader_confirm_ok
                    else R.string.bootloader_confirm_hint,
                )
            }
        })
        binding.bootloaderConfirmCancel.setOnClickListener { finish() }
        binding.bootloaderConfirmContinue.setOnClickListener {
            val word = binding.bootloaderConfirmWord.text?.toString().orEmpty()
            if (!BootloaderWarningGate.allows(word)) return@setOnClickListener
            startActivity(Intent(this, BootloaderActivity::class.java))
            finish()
        }
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }
}

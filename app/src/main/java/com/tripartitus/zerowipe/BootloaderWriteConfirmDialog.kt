package com.tripartitus.zerowipe

import android.content.Context
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import androidx.appcompat.app.AlertDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.databinding.DialogBootloaderWriteConfirmBinding
import com.tripartitus.zerowipe.root.BootloaderWriteGate
import com.tripartitus.zerowipe.root.WriteOperation

/**
 * The typed-word confirmation before Step 3 writes lk_a and lk_b. The warning
 * stays in a capped scroll area; the confirm box, typed word and buttons stay
 * below it. The confirm button turns on only after the box is checked and the
 * exact word (WRITE or RESTORE) is typed.
 */
class BootloaderWriteConfirmDialog(
    private val context: Context,
    private val operation: WriteOperation,
    private val onConfirm: () -> Unit,
) {
    private val binding =
        DialogBootloaderWriteConfirmBinding.inflate(LayoutInflater.from(context))

    val view: View get() = binding.root

    fun create(): AlertDialog {
        val isWrite = operation == WriteOperation.WRITE
        binding.bootloaderWriteConfirmWarning.text = context.getString(
            if (isWrite) R.string.bootloader_write_dialog_write_warning
            else R.string.bootloader_write_dialog_restore_warning,
        )
        binding.bootloaderWriteConfirmCheck.text = context.getString(
            if (isWrite) R.string.bootloader_write_dialog_check_write
            else R.string.bootloader_write_dialog_check_restore,
        )
        binding.bootloaderWriteConfirmHint.text = context.getString(
            if (isWrite) R.string.bootloader_write_dialog_type_write
            else R.string.bootloader_write_dialog_type_restore,
        )
        binding.bootloaderWriteConfirmGo.text = context.getString(
            if (isWrite) R.string.bootloader_write_dialog_confirm_write
            else R.string.bootloader_write_dialog_confirm_restore,
        )
        binding.bootloaderWriteConfirmGo.isEnabled = false
        binding.bootloaderWriteConfirmCheck.setOnClickListener { updateConfirm() }
        binding.bootloaderWriteConfirmWord.addTextChangedListener(
            object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {
                }

                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                }

                override fun afterTextChanged(s: Editable?) {
                    updateConfirm()
                }
            },
        )
        val created = MaterialAlertDialogBuilder(context)
            .setTitle(
                context.getString(
                    if (isWrite) R.string.bootloader_write_dialog_title_write
                    else R.string.bootloader_write_dialog_title_restore,
                ),
            )
            .setView(binding.root)
            .create()
        binding.bootloaderWriteConfirmCancel.setOnClickListener { created.dismiss() }
        binding.bootloaderWriteConfirmGo.setOnClickListener {
            if (allowed()) {
                created.dismiss()
                onConfirm()
            }
        }
        return created
    }

    fun show(): AlertDialog {
        val created = create()
        created.show()
        return created
    }

    private fun allowed(): Boolean {
        val word = binding.bootloaderWriteConfirmWord.text?.toString().orEmpty()
        val checked = binding.bootloaderWriteConfirmCheck.isChecked
        return if (operation == WriteOperation.WRITE) {
            BootloaderWriteGate.confirmAllowed(word, checked)
        } else {
            BootloaderWriteGate.restoreConfirmAllowed(word, checked)
        }
    }

    private fun updateConfirm() {
        binding.bootloaderWriteConfirmGo.isEnabled = allowed()
    }
}

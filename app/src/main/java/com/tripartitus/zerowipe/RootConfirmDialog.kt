package com.tripartitus.zerowipe

import android.content.Context
import android.view.LayoutInflater
import android.view.View
import android.view.ViewTreeObserver
import androidx.appcompat.app.AlertDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.databinding.DialogRootConfirmBinding
import com.tripartitus.zerowipe.root.RootConsent

/**
 * The run confirmation dialog. The warning text sits in its own capped
 * ScrollView; both checkboxes and the Cancel/Run buttons stay below it as fixed
 * children so they are always reachable on a small screen or a large font.
 */
class RootConfirmDialog(
    private val context: Context,
    private val onRun: () -> Unit,
) {
    private val binding = DialogRootConfirmBinding.inflate(LayoutInflater.from(context))

    val view: View get() = binding.root

    fun create(): AlertDialog {
        binding.rootConfirmWarning.text = RootConsent.warningText()
        binding.rootConfirmFirst.text = RootConsent.FIRST_CHECK
        binding.rootConfirmSecond.text = RootConsent.SECOND_CHECK
        val updateRun = View.OnClickListener {
            binding.rootConfirmRun.isEnabled = consent().allowsRun()
        }
        binding.rootConfirmFirst.setOnClickListener(updateRun)
        binding.rootConfirmSecond.setOnClickListener(updateRun)
        binding.rootConfirmRun.isEnabled = false

        val created = MaterialAlertDialogBuilder(context)
            .setTitle(RootConsent.TITLE)
            .setView(binding.root)
            .create()
        binding.rootConfirmCancel.setOnClickListener { created.dismiss() }
        binding.rootConfirmRun.setOnClickListener {
            if (consent().allowsRun()) {
                created.dismiss()
                onRun()
            }
        }
        created.setOnShowListener { keepDialogOnScreen(created) }
        return created
    }

    fun show(): AlertDialog {
        val created = create()
        created.show()
        return created
    }

    private fun consent(): RootConsent = RootConsent(
        warningAccepted = binding.rootConfirmFirst.isChecked,
        secondAccepted = binding.rootConfirmSecond.isChecked,
    )

    private fun keepDialogOnScreen(created: AlertDialog) {
        binding.root.viewTreeObserver.addOnGlobalLayoutListener(
            object : ViewTreeObserver.OnGlobalLayoutListener {
                override fun onGlobalLayout() {
                    val decor = created.window?.decorView ?: return
                    if (decor.height <= 0) return
                    binding.root.viewTreeObserver.removeOnGlobalLayoutListener(this)
                    shrinkWarningForScreen(decor.height)
                }
            },
        )
    }

    private fun shrinkWarningForScreen(dialogHeightPx: Int) {
        val res = binding.root.resources
        val margin = res.getDimensionPixelSize(R.dimen.root_confirm_screen_margin)
        val maxDialog = (res.displayMetrics.heightPixels - 2 * margin).coerceAtLeast(1)
        val overflow = dialogHeightPx - maxDialog
        if (overflow <= 0) return
        val scroll = binding.rootConfirmScroll
        val minHeight = res.getDimensionPixelSize(R.dimen.root_confirm_warning_min_height)
        val target = (scroll.height - overflow).coerceAtLeast(minHeight)
        if (target >= scroll.height) return
        val layoutParams = scroll.layoutParams
        layoutParams.height = target
        scroll.layoutParams = layoutParams
    }
}

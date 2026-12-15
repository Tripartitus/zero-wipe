package com.tripartitus.zerowipe.apps

import android.app.AlertDialog
import android.content.Context
import android.view.View
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.tripartitus.zerowipe.R
import kotlinx.coroutines.launch

/**
 * Shows one row per app while removals run. It disables the Done button until
 * every command has a result.
 */
object RemovalProgressDialog {

    fun show(
        activity: AppCompatActivity,
        apps: List<AppEntry>,
        onFinished: (List<RemovalResult>) -> Unit,
    ) {
        if (apps.isEmpty()) return
        val context = activity
        val rows = LinkedHashMap<String, TextView>()
        val list = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
        }
        for (app in apps) {
            val row = TextView(context).apply {
                text = context.getString(R.string.apps_remove_waiting, app.label, app.packageName)
                textSize = 12f
                setTextColor(ContextCompat.getColor(context, R.color.zw_on_surface))
                setPadding(0, dp(context, 4), 0, dp(context, 4))
            }
            rows[app.packageName] = row
            list.addView(row)
        }
        val scroll = ScrollView(context).apply {
            addView(list)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(context, 280),
            )
        }
        val progress = ProgressBar(context).apply {
            isIndeterminate = true
        }
        val content = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(context, 24), dp(context, 8), dp(context, 24), 0)
            addView(progress)
            addView(scroll)
        }

        val dialog = MaterialAlertDialogBuilder(context)
            .setTitle(R.string.apps_removing_title)
            .setView(content)
            .setPositiveButton(R.string.apps_done, null)
            .setCancelable(false)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled = false
        }
        dialog.show()

        activity.lifecycleScope.launch {
            val results = ArrayList<RemovalResult>()
            try {
                AppRemoval.run(
                    context = context,
                    apps = apps,
                    onStart = { app ->
                        rows[app.packageName]?.text = context.getString(
                            R.string.apps_remove_running,
                            app.label,
                            app.packageName,
                        )
                    },
                    onResult = { result ->
                        results += result
                        rows[result.app.packageName]?.text = if (result.ok) {
                            context.getString(
                                R.string.apps_remove_done,
                                result.app.label,
                                result.app.packageName,
                            )
                        } else {
                            context.getString(
                                R.string.apps_remove_failed,
                                result.app.label,
                                result.app.packageName,
                                result.message,
                            )
                        }
                    },
                )
            } finally {
                if (!activity.isFinishing && !activity.isDestroyed) {
                    progress.isVisible = false
                    dialog.setTitle(R.string.apps_removal_done)
                    val done = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                    done.isEnabled = true
                    done.setOnClickListener { dialog.dismiss() }
                    onFinished(results)
                }
            }
        }
    }

    private fun dp(context: Context, value: Int): Int =
        (value * context.resources.displayMetrics.density).toInt()
}

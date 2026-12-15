package com.tripartitus.zerowipe

import android.content.Context
import android.widget.ScrollView
import android.widget.TextView
import androidx.core.content.ContextCompat
import com.google.android.material.dialog.MaterialAlertDialogBuilder

object LicencesDialog {

    fun show(context: Context) {
        val text = runCatching {
            context.assets.open("third_party_notices.txt")
                .bufferedReader(Charsets.UTF_8)
                .use { it.readText() }
        }.getOrElse {
            context.getString(R.string.protection_licences_missing)
        }
        val view = TextView(context).apply {
            this.text = text
            setTextIsSelectable(true)
            setPadding(48, 24, 48, 24)
            setTextColor(ContextCompat.getColor(context, R.color.zw_on_surface))
            textSize = 12f
        }
        val scroll = ScrollView(context).apply { addView(view) }
        MaterialAlertDialogBuilder(context)
            .setTitle(R.string.protection_settings_licences)
            .setView(scroll)
            .setPositiveButton(R.string.protection_close, null)
            .show()
    }
}

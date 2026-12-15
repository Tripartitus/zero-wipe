package com.tripartitus.zerowipe.protection

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.widget.Toast
import androidx.core.app.NotificationManagerCompat
import com.tripartitus.zerowipe.R

class IgnoreReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val key = intent.getStringExtra(EXTRA_KEY) ?: return
        ProtectionDatabase.get(context).addAllowed(key)
        NotificationManagerCompat.from(context).cancel(key.hashCode())
        Toast.makeText(context, R.string.protection_ignored, Toast.LENGTH_SHORT).show()
    }

    companion object {
        const val EXTRA_KEY = "ignore_key"
    }
}

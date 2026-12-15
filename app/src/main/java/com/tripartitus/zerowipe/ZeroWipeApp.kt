package com.tripartitus.zerowipe

import android.app.Application
import androidx.appcompat.app.AppCompatDelegate
import com.tripartitus.zerowipe.core.SettingsStore
import com.tripartitus.zerowipe.core.ThemeMode
import com.tripartitus.zerowipe.protection.NotificationHelper

class ZeroWipeApp : Application() {

    override fun onCreate() {
        super.onCreate()
        AppCompatDelegate.setDefaultNightMode(
            ThemeMode.nightMode(SettingsStore(this).themeMode)
        )
        NotificationHelper.createChannels(this)
    }
}

package com.tripartitus.zerowipe.tiles

import android.content.Intent
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.tripartitus.zerowipe.AppPickerActivity

/** Opens the per-app internet block picker. */
class FirewallTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        qsTile?.let { tile ->
            tile.label = getString(com.tripartitus.zerowipe.R.string.tile_firewall)
            tile.state = Tile.STATE_INACTIVE
            tile.updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        val intent = AppPickerActivity.intent(this, AppPickerActivity.MODE_FIREWALL).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (isLocked) {
            unlockAndRun { launch(intent) }
        } else {
            launch(intent)
        }
    }

    @Suppress("DEPRECATION")
    private fun launch(intent: Intent) {
        runCatching { startActivityAndCollapse(intent) }
    }
}

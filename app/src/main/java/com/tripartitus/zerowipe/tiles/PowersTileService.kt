package com.tripartitus.zerowipe.tiles

import android.content.Intent
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.tripartitus.zerowipe.SelfGrantActivity

/** Opens the Powers screen (ADB without a PC, Shizuku, root). */
class PowersTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        qsTile?.let { tile ->
            tile.label = getString(com.tripartitus.zerowipe.R.string.tile_powers)
            tile.state = Tile.STATE_INACTIVE
            tile.updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        val intent = Intent(this, SelfGrantActivity::class.java).apply {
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

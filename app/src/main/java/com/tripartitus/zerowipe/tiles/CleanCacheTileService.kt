package com.tripartitus.zerowipe.tiles

import android.content.Intent
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.tripartitus.zerowipe.MainActivity

/**
 * Opens ZeroWipe's clean-cache confirmation. It never clears cache from the
 * tile itself, because every changing action needs a confirm.
 */
class CleanCacheTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        qsTile?.let { tile ->
            tile.label = getString(com.tripartitus.zerowipe.R.string.tile_clean_cache)
            tile.state = Tile.STATE_INACTIVE
            tile.updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        val intent = Intent(this, MainActivity::class.java).apply {
            action = MainActivity.ACTION_CONFIRM_CLEAN_CACHE
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (isLocked) {
            unlockAndRun { startClean(intent) }
        } else {
            startClean(intent)
        }
    }

    @Suppress("DEPRECATION")
    private fun startClean(intent: Intent) {
        runCatching { startActivityAndCollapse(intent) }
    }
}

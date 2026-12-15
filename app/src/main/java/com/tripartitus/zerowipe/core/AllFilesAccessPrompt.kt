package com.tripartitus.zerowipe.core

import android.content.Context

/**
 * The prompt is shown once per process session. A cold start resets this flag,
 * so the user is asked again on the next launch after Not now.
 */
object AllFilesAccessPrompt {

    @Volatile
    private var shownThisSession = false

    fun shouldShow(context: Context): Boolean =
        !AllFilesAccess.isGranted(context) && !shownThisSession

    fun markShown() {
        shownThisSession = true
    }
}

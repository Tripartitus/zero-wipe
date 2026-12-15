package com.tripartitus.zerowipe.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class SweepUi(
    val running: Boolean = false,
    val pass: Int = 0,
    val passes: Int = 0,
    val percent: Int = 0,
    val bytesWritten: Long = 0L,
    val freeBytes: Long = 0L,
    val bytesPerSecond: Long = 0L,
    val etaSeconds: Long = -1L,
    val result: SpaceSweeper.Result? = null,
    val error: String? = null,
)

/**
 * Holds the state of the running sweep. The foreground service writes to it and
 * the screens read from it, so the UI survives activity restarts.
 */
object SweepState {

    private val _state = MutableStateFlow(SweepUi())
    val state: StateFlow<SweepUi> = _state.asStateFlow()

    val isRunning: Boolean
        get() = _state.value.running

    fun start(passes: Int) {
        _state.value = SweepUi(running = true, passes = passes)
    }

    fun update(progress: SpaceSweeper.Progress) {
        val current = _state.value
        _state.value = current.copy(
            running = true,
            pass = progress.pass,
            passes = progress.totalPasses,
            percent = progress.percent,
            bytesWritten = progress.bytesWritten,
            freeBytes = progress.freeBytes,
            bytesPerSecond = progress.bytesPerSecond,
            etaSeconds = progress.etaSeconds,
            result = null,
            error = null,
        )
    }

    fun finish(result: SpaceSweeper.Result) {
        _state.value = _state.value.copy(
            running = false,
            result = result,
            error = result.error,
            percent = 0,
            bytesPerSecond = 0L,
            etaSeconds = -1L,
        )
    }

    fun stopped() {
        _state.value = _state.value.copy(
            running = false,
            percent = 0,
            bytesPerSecond = 0L,
            etaSeconds = -1L,
        )
    }
}

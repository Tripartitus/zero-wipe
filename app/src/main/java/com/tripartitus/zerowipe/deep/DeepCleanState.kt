package com.tripartitus.zerowipe.deep

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

data class DeepCleanUi(
    val busy: Boolean = false,
    val paired: Boolean = false,
    val shellOk: Boolean = false,
    val message: String = "",
    val output: String = "",
    val packages: List<String> = emptyList(),
    val pairingAddress: String? = null,
    val connectAddress: String? = null,
    val deleteResult: String = "",
    val error: String? = null,
)

object DeepCleanState {

    private val _state = MutableStateFlow(DeepCleanUi())
    val state: StateFlow<DeepCleanUi> = _state.asStateFlow()

    fun setPaired(paired: Boolean) {
        _state.update { it.copy(paired = paired) }
    }

    fun start(message: String) {
        _state.update {
            it.copy(
                busy = true,
                message = message,
                output = "",
                deleteResult = "",
                error = null,
            )
        }
    }

    /** Keeps the work running, but shows a new step. */
    fun progress(message: String, output: String? = null) {
        _state.update {
            it.copy(
                busy = true,
                message = message,
                output = output ?: it.output,
                error = null,
            )
        }
    }

    /** The service is waiting for the user, not working. */
    fun ready(message: String) {
        _state.update { it.copy(busy = false, message = message, error = null) }
    }

    fun setPairingAddress(address: String?) {
        _state.update { it.copy(pairingAddress = address) }
    }

    fun finish(
        message: String,
        output: String? = null,
        packages: List<String>? = null,
        connectAddress: String? = null,
        shellOk: Boolean? = null,
        deleteResult: String? = null,
    ) {
        _state.update {
            it.copy(
                busy = false,
                message = message,
                error = null,
                output = output ?: it.output,
                packages = packages ?: it.packages,
                connectAddress = connectAddress ?: it.connectAddress,
                shellOk = shellOk ?: it.shellOk,
                deleteResult = deleteResult ?: it.deleteResult,
            )
        }
    }

    fun fail(message: String) {
        _state.update { it.copy(busy = false, message = message, error = message) }
    }

    fun resetAfterForget() {
        _state.value = DeepCleanUi(paired = false, message = "Not set up.")
    }
}

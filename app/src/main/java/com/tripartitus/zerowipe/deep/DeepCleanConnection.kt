package com.tripartitus.zerowipe.deep

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.IOException

/** The connection card shows one of these three states. */
enum class DeepCleanConnectionStatus { OFF, RECONNECTING, READY }

data class DeepCleanConnectionUi(
    val status: DeepCleanConnectionStatus = DeepCleanConnectionStatus.OFF,
    val address: String? = null,
    val attempt: Int = 0,
)

/** One live ADB socket. The holder keeps it until Disconnect. */
interface DeepCleanTransport {
    fun shell(command: String): String

    /** Cheap check for a socket that the phone already closed. */
    fun isAlive(): Boolean

    fun close()
}

/** Opens a socket with the saved key. It must never pair again. */
fun interface DeepCleanConnector {
    suspend fun open(host: String, port: Int): DeepCleanTransport?
}

/** Provides the last known address and, when needed, mDNS results. */
interface DeepCleanTargetProvider {
    fun saved(preferred: String?): Pair<String, Int>?

    suspend fun discover(): List<Pair<String, Int>>
}

/**
 * Holds one ADB socket outside the activities.
 *
 * A drop sets [DeepCleanConnectionStatus.RECONNECTING]. The holder then tries
 * the saved address and the mDNS address with a small backoff. A failed
 * reconnect stays in RECONNECTING. Only [disconnect] sets OFF.
 */
class DeepCleanConnection(
    private val connector: DeepCleanConnector,
    private val targets: DeepCleanTargetProvider,
    private val retryDelaysMs: List<Long> = DEFAULT_RETRY_DELAYS_MS,
    private val sleeper: suspend (Long) -> Unit = { delay(it) },
) {

    private val gate = Mutex()
    private val _state = MutableStateFlow(DeepCleanConnectionUi())
    val state: StateFlow<DeepCleanConnectionUi> = _state.asStateFlow()

    @Volatile
    private var transport: DeepCleanTransport? = null

    @Volatile
    private var desired = false

    @Volatile
    private var generation = 0L

    /** Connects, or does nothing when the socket is already Ready. */
    suspend fun start(preferredAddress: String? = null): Boolean {
        desired = true
        return gate.withLock {
            if (_state.value.status == DeepCleanConnectionStatus.READY && transport != null) {
                true
            } else {
                connectLocked(preferredAddress)
            }
        }
    }

    /**
     * Checks the live socket and reconnects when it is gone. This is the
     * keepalive path; it never clears the saved key.
     */
    suspend fun ensureReady(preferredAddress: String? = null): Boolean {
        if (!desired) return false
        return gate.withLock {
            val current = transport
            if (current != null && _state.value.status == DeepCleanConnectionStatus.READY) {
                val alive = runCatching { current.isAlive() }.getOrDefault(false)
                if (alive) return@withLock true
                closeLocked()
                publish(DeepCleanConnectionStatus.RECONNECTING, _state.value.address)
            }
            connectLocked(preferredAddress ?: _state.value.address)
        }
    }

    /** Runs one command. A drop triggers one reconnect and one retry. */
    suspend fun shell(command: String): String {
        if (!desired) throw IOException("ADB is not connected")
        return gate.withLock {
            if (transport == null || _state.value.status != DeepCleanConnectionStatus.READY) {
                if (!connectLocked(_state.value.address)) {
                    throw IOException("ADB is not connected")
                }
            }

            val current = transport ?: throw IOException("ADB is not connected")
            try {
                current.shell(command)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!desired) throw e
                closeLocked()
                publish(DeepCleanConnectionStatus.RECONNECTING, _state.value.address)
                if (!connectLocked(_state.value.address)) throw e
                transport?.shell(command) ?: throw e
            }
        }
    }

    /**
     * Closes the socket and sets Off. The saved key is not touched.
     * This is the only operation that sets Off from a live state.
     */
    fun disconnect() {
        desired = false
        generation++
        closeLocked()
        publish(DeepCleanConnectionStatus.OFF, null)
    }

    private suspend fun connectLocked(preferred: String?): Boolean {
        if (!desired) return false
        val gen = generation
        closeLocked()

        var candidates = try {
            listOfNotNull(targets.saved(preferred ?: _state.value.address))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            emptyList()
        }
        if (candidates.isEmpty()) candidates = discoverSafely()

        var attempts = 0
        for (delayMs in retryDelaysMs) {
            if (!desired || gen != generation) return false
            attempts++
            publish(DeepCleanConnectionStatus.RECONNECTING, _state.value.address, attempts)

            for ((host, port) in candidates.distinct()) {
                if (!desired || gen != generation) return false
                val opened = try {
                    connector.open(host, port)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    null
                }
                if (opened != null) {
                    if (!desired || gen != generation) {
                        runCatching { opened.close() }
                        return false
                    }
                    transport = opened
                    publish(
                        DeepCleanConnectionStatus.READY,
                        DeepCleanAddress.format(host, port),
                    )
                    return true
                }
            }

            // The connect port can change when wireless debugging restarts.
            candidates = discoverSafely()
            if (candidates.isEmpty()) {
                candidates = try {
                    listOfNotNull(targets.saved(preferred ?: _state.value.address))
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    emptyList()
                }
            }
            if (delayMs > 0 && desired && gen == generation) sleeper(delayMs)
        }

        if (desired && gen == generation) {
            publish(DeepCleanConnectionStatus.RECONNECTING, _state.value.address)
        }
        return false
    }

    private suspend fun discoverSafely(): List<Pair<String, Int>> = try {
        targets.discover()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        emptyList()
    }

    private fun closeLocked() {
        val current = transport
        transport = null
        runCatching { current?.close() }
    }

    private fun publish(
        status: DeepCleanConnectionStatus,
        address: String?,
        attempt: Int = 0,
    ) {
        _state.value = DeepCleanConnectionUi(status, address, attempt)
    }

    companion object {
        val DEFAULT_RETRY_DELAYS_MS = listOf(0L, 1_000L, 2_000L, 4_000L, 8_000L)
    }
}

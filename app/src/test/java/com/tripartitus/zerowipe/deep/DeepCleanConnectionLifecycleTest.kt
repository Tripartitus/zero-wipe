package com.tripartitus.zerowipe.deep

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Lifecycle-style tests for the holder. They simulate screen open/pause/close
 * on the JVM. The holder is the same object the service and screens use.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class DeepCleanConnectionLifecycleTest {

    private val address = "192.168.1.5" to 37000

    private class FakeTransport : DeepCleanTransport {
        var closed = false
        var nextShellFails = false
        var shellCalls = 0

        override fun shell(command: String): String {
            shellCalls++
            if (nextShellFails) {
                nextShellFails = false
                throw IllegalStateException("socket dropped")
            }
            return if (command == "id") "uid=2000(shell)" else "ok"
        }

        override fun isAlive(): Boolean = !closed

        override fun close() {
            closed = true
        }
    }

    private class FakeConnector(private val make: () -> FakeTransport) : DeepCleanConnector {
        var connectCount = 0
        var failConnects = 0
        val transports = mutableListOf<FakeTransport>()

        override suspend fun open(host: String, port: Int): DeepCleanTransport? {
            connectCount++
            if (failConnects > 0) {
                failConnects--
                return null
            }
            return make().also { transports += it }
        }
    }

    private class FakeTargets(private val address: Pair<String, Int>) : DeepCleanTargetProvider {
        var savedCalls = 0
        var discoverCalls = 0

        override fun saved(preferred: String?): Pair<String, Int>? {
            savedCalls++
            return address
        }

        override suspend fun discover(): List<Pair<String, Int>> {
            discoverCalls++
            return listOf(address)
        }
    }

    private fun holder(
        connector: FakeConnector,
        targets: FakeTargets = FakeTargets(address),
    ): DeepCleanConnection = DeepCleanConnection(
        connector = connector,
        targets = targets,
        retryDelaysMs = listOf(0L, 0L, 0L),
        sleeper = {},
    )

    private fun TestScope.record(connection: DeepCleanConnection): MutableList<DeepCleanConnectionStatus> {
        val seen = mutableListOf<DeepCleanConnectionStatus>()
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            connection.state.collect { seen += it.status }
        }
        return seen
    }

    private class Screen(private val connection: DeepCleanConnection) {
        var job: Job? = null

        fun open(scope: TestScope) {
            job = scope.backgroundScope.launch(UnconfinedTestDispatcher(scope.testScheduler)) {
                connection.state.collect { }
            }
        }

        fun pause() {
            job?.cancel()
        }

        fun stop() {
            job?.cancel()
            job = null
        }
    }

    @Test
    fun `screen recreate keeps the same connection`() = runTest {
        val connector = FakeConnector { FakeTransport() }
        val connection = holder(connector)
        assertTrue(connection.start())
        val transport = connector.transports.single()

        val firstScreen = Screen(connection)
        firstScreen.open(this)
        firstScreen.stop()

        val newScreen = Screen(connection)
        newScreen.open(this)
        advanceUntilIdle()

        assertEquals(DeepCleanConnectionStatus.READY, connection.state.value.status)
        assertEquals(1, connector.connectCount)
        assertFalse(transport.closed)
        assertEquals("192.168.1.5:37000", connection.state.value.address)
    }

    @Test
    fun `pause and stop do not close the connection`() = runTest {
        val connector = FakeConnector { FakeTransport() }
        val connection = holder(connector)
        assertTrue(connection.start())
        val transport = connector.transports.single()

        val screen = Screen(connection)
        screen.open(this)
        screen.pause()
        screen.stop()
        advanceUntilIdle()

        assertEquals(DeepCleanConnectionStatus.READY, connection.state.value.status)
        assertEquals(1, connector.connectCount)
        assertFalse(transport.closed)
    }

    @Test
    fun `a dropped socket reconnects with the saved address and stays ready`() = runTest {
        val connector = FakeConnector { FakeTransport() }
        val targets = FakeTargets(address)
        val connection = holder(connector, targets)
        assertTrue(connection.start())
        val first = connector.transports.single()

        first.nextShellFails = true
        val output = connection.shell("id")

        assertEquals("uid=2000(shell)", output)
        assertEquals(DeepCleanConnectionStatus.READY, connection.state.value.status)
        assertEquals(2, connector.connectCount)
        assertTrue(first.closed)
        assertFalse(connector.transports.last().closed)
        assertTrue(targets.savedCalls >= 1)
    }

    @Test
    fun `repeated Start does not reopen or close the socket`() = runTest {
        val connector = FakeConnector { FakeTransport() }
        val connection = holder(connector)
        assertTrue(connection.start())
        val transport = connector.transports.single()

        repeat(5) {
            assertTrue(connection.start())
        }
        advanceUntilIdle()

        assertEquals(1, connector.connectCount)
        assertFalse(transport.closed)
        assertEquals(DeepCleanConnectionStatus.READY, connection.state.value.status)
    }

    @Test
    fun `Ready goes to Reconnecting and back to Ready after a drop`() = runTest {
        val connector = FakeConnector { FakeTransport() }
        val connection = holder(connector)
        assertTrue(connection.start())
        val seen = record(connection)
        advanceUntilIdle()
        seen.clear()

        connector.transports.single().nextShellFails = true
        connection.shell("id")
        advanceUntilIdle()

        val reconnectingAt = seen.indexOf(DeepCleanConnectionStatus.RECONNECTING)
        val readyAt = seen.lastIndexOf(DeepCleanConnectionStatus.READY)
        assertTrue(reconnectingAt >= 0)
        assertTrue(readyAt > reconnectingAt)
    }

    @Test
    fun `Ready goes Off only through Disconnect`() = runTest {
        val connector = FakeConnector { FakeTransport() }
        val connection = holder(connector)
        assertTrue(connection.start())
        val seen = record(connection)
        advanceUntilIdle()
        seen.clear()

        connector.failConnects = 3
        connector.transports.single().nextShellFails = true
        runCatching { connection.shell("id") }
        advanceUntilIdle()

        assertEquals(DeepCleanConnectionStatus.RECONNECTING, connection.state.value.status)
        assertFalse(seen.contains(DeepCleanConnectionStatus.OFF))

        connection.disconnect()
        advanceUntilIdle()

        assertEquals(DeepCleanConnectionStatus.OFF, connection.state.value.status)
        assertTrue(seen.contains(DeepCleanConnectionStatus.OFF))
    }

    @Test
    fun `Disconnect closes the socket and leaves the key alone`() = runTest {
        val connector = FakeConnector { FakeTransport() }
        val connection = holder(connector)
        assertTrue(connection.start())
        val transport = connector.transports.single()

        // The holder has no key deletion API. A failed reconnect also must not clear it.
        connector.failConnects = 3
        transport.nextShellFails = true
        runCatching { connection.shell("id") }
        advanceUntilIdle()
        assertEquals(DeepCleanConnectionStatus.RECONNECTING, connection.state.value.status)

        connection.disconnect()
        advanceUntilIdle()

        assertTrue(connector.transports.all { it.closed })
        assertEquals(DeepCleanConnectionStatus.OFF, connection.state.value.status)
        assertEquals(1, connector.transports.size)
    }
}

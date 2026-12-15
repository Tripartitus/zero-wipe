package com.tripartitus.zerowipe.shell

import android.content.Context
import com.tripartitus.zerowipe.deep.DeepCleanConnection
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import kotlinx.coroutines.delay

/**
 * Starts and stops the shell server and reads its log. It never runs a command
 * from a client app.
 */
object ShellLauncher {

    data class Result(val ok: Boolean, val message: String, val log: String)

    suspend fun start(context: Context, connection: DeepCleanConnection): Result {
        if (!connection.start(DeepCleanConnectionHolder.lastAddress(context))) {
            return Result(
                false,
                "ADB is not connected. Set up and connect Android/data deep clean first.",
                "",
            )
        }
        val dex = try {
            ShellDex.prepare(context)
        } catch (e: Exception) {
            return Result(false, "The shell dex is missing from this build: ${e.message}", "")
        }
        val clients = ShizukuClients.joined(context)
        // Always try to start. The server's own lock rejects a second process,
        // so an old state file cannot make this skip a needed start.
        val output = runCatching {
            connection.shell(ShellStartCommand.start(dex.path, dex.sha256, clients))
        }.getOrElse {
            return Result(false, "Start failed: ${it.message}", "")
        }
        if (!output.contains("STARTED:")) {
            val fallback = runCatching {
                connection.shell(ShellStartCommand.fallback(dex.path, dex.sha256, clients))
            }.getOrElse {
                return Result(false, "Start failed: ${it.message}", output)
            }
            if (!fallback.contains("FALLBACK_STARTED:")) {
                return Result(
                    false,
                    "The server did not start. The start log is below.",
                    output + "\n" + fallback + "\n" + readLog(connection),
                )
            }
        }
        var status = ""
        for (attempt in 1..10) {
            delay(500)
            status = runCatching { connection.shell(ShellStartCommand.statusCommand()) }
                .getOrDefault("")
            if (status.contains("running pid=")) break
        }
        val log = readLog(connection)
        return if (status.contains("running pid=")) {
            Result(true, "The shell server is running. " + status.trim(), log)
        } else {
            Result(false, "The start command finished but the server is not running.", log)
        }
    }

    suspend fun stop(connection: DeepCleanConnection): Result {
        val output = runCatching { connection.shell(ShellStartCommand.stopCommand()) }
            .getOrElse { return Result(false, "Stop failed: ${it.message}", "") }
        var status = ""
        for (attempt in 1..6) {
            delay(500)
            status = runCatching { connection.shell(ShellStartCommand.statusCommand()) }
                .getOrDefault("")
            if (!status.contains("running pid=")) break
        }
        return Result(
            !status.contains("running pid="),
            if (status.contains("running pid=")) "The server is still running." else "The shell server is off.",
            output + "\n" + readLog(connection),
        )
    }

    suspend fun status(connection: DeepCleanConnection): String =
        runCatching { connection.shell(ShellStartCommand.statusCommand()) }
            .getOrDefault("")

    suspend fun clearLog(connection: DeepCleanConnection): Boolean {
        val output = runCatching { connection.shell(ShellStartCommand.clearLogCommand()) }
            .getOrDefault("")
        return output.contains("LOG_CLEARED")
    }

    suspend fun readLog(connection: DeepCleanConnection): String {
        val server = runCatching { connection.shell(ShellStartCommand.logCommand()) }
            .getOrDefault("")
        val start = runCatching { connection.shell(ShellStartCommand.startLogCommand()) }
            .getOrDefault("")
        val ring = LogRing(ShizukuProtocol.LOG_LINES)
        server.lineSequence().forEach(ring::add)
        start.lineSequence().forEach(ring::add)
        return ring.snapshot().joinToString("\n")
    }
}

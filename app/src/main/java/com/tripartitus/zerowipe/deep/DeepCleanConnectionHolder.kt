package com.tripartitus.zerowipe.deep

import android.content.Context
import com.flyfishxu.kadb.Kadb
import com.flyfishxu.kadb.mdns.KadbMdnsAndroid
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The process-wide holder. Activities and the service get this same object.
 * The Activities never open or close the socket.
 */
object DeepCleanConnectionHolder {

    private const val PREFS = "deep_clean_connection"
    private const val KEY_ADDRESS = "last_address"
    private const val KEY_STAY_CONNECTED = "stay_connected"
    private const val DISCOVERY_MS = 20_000L

    @Volatile
    private var instance: DeepCleanConnection? = null

    fun get(context: Context): DeepCleanConnection {
        val current = instance
        if (current != null) return current
        return synchronized(this) {
            instance ?: create(context.applicationContext).also { instance = it }
        }
    }

    fun setStayConnected(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_STAY_CONNECTED, enabled).apply()
    }

    fun stayConnected(context: Context): Boolean =
        prefs(context).getBoolean(KEY_STAY_CONNECTED, false)

    fun lastAddress(context: Context): String? =
        prefs(context).getString(KEY_ADDRESS, null)

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun create(context: Context): DeepCleanConnection {
        DeepCleanEngine.ensureConfigured(context)
        val prefs = prefs(context)
        return DeepCleanConnection(
            connector = DeepCleanConnector { host, port -> open(context, prefs, host, port) },
            targets = object : DeepCleanTargetProvider {
                override fun saved(preferred: String?): Pair<String, Int>? =
                    DeepCleanAddress.parse(preferred)
                        ?: DeepCleanAddress.parse(prefs.getString(KEY_ADDRESS, null))

                override suspend fun discover(): List<Pair<String, Int>> =
                    discoverConnectTargets(context)
            },
        )
    }

    private suspend fun open(
        context: Context,
        prefs: android.content.SharedPreferences,
        host: String,
        port: Int,
    ): DeepCleanTransport? {
        var kadb: Kadb? = null
        return try {
            kadb = Kadb.create(host, port, connectTimeout = 8_000, socketTimeout = 15_000)
            val id = kadb.shell("id")
            if (!id.allOutput.contains("uid=2000(shell)")) {
                runCatching { kadb.close() }
                null
            } else {
                prefs.edit()
                    .putString(KEY_ADDRESS, DeepCleanAddress.format(host, port))
                    .apply()
                KadbTransport(kadb)
            }
        } catch (e: Exception) {
            runCatching { kadb?.close() }
            null
        }
    }

    private suspend fun discoverConnectTargets(context: Context): List<Pair<String, Int>> {
        val discovery = runCatching { KadbMdnsAndroid(context) }.getOrNull() ?: return emptyList()
        return try {
            discovery.start()
            withTimeoutOrNull(DISCOVERY_MS) {
                discovery.state.mapNotNull { state ->
                    state.connectDevices.takeIf { it.isNotEmpty() }
                }.first()
            }?.map { it.host to it.port }?.distinct() ?: emptyList()
        } finally {
            runCatching {
                discovery.stop()
                discovery.close()
            }
        }
    }

    private class KadbTransport(private val kadb: Kadb) : DeepCleanTransport {
        override fun shell(command: String): String = kadb.shell(command).allOutput

        override fun isAlive(): Boolean = runCatching { kadb.connectionCheck() }.getOrDefault(false)

        override fun close() {
            runCatching { kadb.close() }
        }
    }
}

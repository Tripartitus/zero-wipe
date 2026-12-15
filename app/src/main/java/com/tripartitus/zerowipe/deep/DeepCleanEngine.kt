package com.tripartitus.zerowipe.deep

import android.content.Context
import com.flyfishxu.kadb.cert.KadbCert
import com.flyfishxu.kadb.cert.KadbCertPolicy
import com.flyfishxu.kadb.cert.OkioFilePrivateKeyStore
import okio.Path.Companion.toPath
import java.io.File

/**
 * Holds the ADB host key in the private app folder. Kadb writes the key when it
 * pairs for the first time and reads the same key on every later connection.
 */
object DeepCleanEngine {

    @Volatile
    private var configured = false

    fun ensureConfigured(context: Context) {
        if (configured) return
        synchronized(this) {
            if (configured) return
            val dir = File(context.filesDir, "adb")
            if (!dir.exists()) dir.mkdirs()
            val keyPath = File(dir, "adbkey.pem").absolutePath.toPath()
            KadbCert.configure(
                store = OkioFilePrivateKeyStore(keyPath),
                policy = KadbCertPolicy(),
            )
            configured = true
        }
    }

    /** True when a key is already on disk. This does not generate a new key. */
    fun hasKey(context: Context): Boolean {
        ensureConfigured(context)
        return runCatching { KadbCert.exportPrivateKeyOrNull() != null }.getOrDefault(false)
    }

    fun forget(context: Context): Boolean {
        ensureConfigured(context)
        return runCatching {
            KadbCert.clear()
            true
        }.getOrDefault(false)
    }
}

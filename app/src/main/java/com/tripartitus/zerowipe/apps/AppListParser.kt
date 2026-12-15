package com.tripartitus.zerowipe.apps

data class ShellPackageRow(
    val packageName: String,
    val path: String,
    val installer: String?,
)

/**
 * Parses the output of the shell commands used by the All apps screen.
 * The functions are pure so the tests do not need a phone.
 */
object AppListParser {

    fun parsePackages(output: String): List<ShellPackageRow> {
        val rows = ArrayList<ShellPackageRow>()
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            if (!line.startsWith("package:")) continue
            val body = line.removePrefix("package:")
            val eq = body.indexOf('=')
            if (eq <= 0) continue
            val path = body.substring(0, eq).trim()
            val rest = body.substring(eq + 1)
            val packageName = rest.substringBefore(' ').trim()
            if (packageName.isEmpty() || path.isEmpty()) continue
            val installer = Regex("""installer=(\S+)""")
                .find(rest)
                ?.groupValues
                ?.getOrNull(1)
                ?.takeIf { it != "null" }
            rows += ShellPackageRow(packageName, path, installer)
        }
        return rows.distinctBy { it.packageName }
    }

    /** Parses `stat -c '%s %n' path...`. */
    fun parseFileSizes(output: String): Map<String, Long> {
        val sizes = LinkedHashMap<String, Long>()
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            val split = line.indexOf(' ')
            if (split <= 0) continue
            val bytes = line.substring(0, split).toLongOrNull() ?: continue
            val path = line.substring(split + 1).trim()
            if (path.isNotEmpty()) sizes[path] = bytes
        }
        return sizes
    }

    /** Parses `du -sk /data/data/package...` output. The value is in KB. */
    fun parseDataSizes(output: String): Map<String, Long> {
        val sizes = LinkedHashMap<String, Long>()
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            val split = line.indexOfFirst { it == ' ' || it == '\t' }
            if (split <= 0) continue
            val kb = line.substring(0, split).toLongOrNull() ?: continue
            val path = line.substring(split).trim()
            if (path.isEmpty()) continue
            val packageName = path.substringAfterLast('/')
            if (packageName.isNotEmpty()) sizes[packageName] = kb * 1024L
        }
        return sizes
    }

    fun isSystemPath(path: String): Boolean =
        SYSTEM_PREFIXES.any { path.startsWith(it) }

    private val SYSTEM_PREFIXES = listOf(
        "/system/",
        "/system_ext/",
        "/product/",
        "/vendor/",
        "/apex/",
        "/odm/",
        "/oem/",
    )
}

package com.tripartitus.zerowipe.root

/**
 * One supported phone build. The kernel string is the match key and must be
 * the full `uname -r` release. The other fields are for the screen.
 */
data class RootProfile(
    val id: String,
    val name: String,
    val codename: String,
    val model: String,
    val kernel: String,
    val patch: String,
) {
    val deviceLine: String
        get() = "$name · $model" + if (codename.isNotBlank()) " · $codename" else ""
}

object RootProfiles {

    const val MAX_KERNEL = 120
    const val MAX_TEXT = 80

    private val KERNEL = Regex("[0-9]+\\.[0-9]+(\\.[0-9]+)?-[A-Za-z0-9._-]+")

    /** A full release string only. A short or padded value is not a kernel. */
    fun isKernel(text: String): Boolean =
        text.length in 8..MAX_KERNEL && KERNEL.matches(text)

    /**
     * Exact match on the full release string. No prefix, no family, no
     * nearest value. GhostLock does the same.
     */
    fun match(profiles: List<RootProfile>, kernel: String): RootProfile? {
        val wanted = kernel.trim()
        if (wanted.isEmpty()) return null
        return profiles.firstOrNull { it.kernel == wanted }
    }

    /** A broken or empty file gives an empty list. It never throws. */
    fun parse(text: String?): List<RootProfile> {
        if (text.isNullOrBlank()) return emptyList()
        return runCatching { read(text) }.getOrElse { emptyList() }
    }

    private fun read(text: String): List<RootProfile> {
        val clean = text.trim().removePrefix("\uFEFF")
        if (!clean.startsWith("{") && !clean.startsWith("[")) return emptyList()
        val root = MiniJson(clean).parse() ?: return emptyList()
        val list = when (root) {
            is Map<*, *> -> root["profiles"] as? List<*>
            is List<*> -> root
            else -> null
        } ?: return emptyList()
        return list.mapNotNull { entry -> profile(entry) }.distinctBy { it.kernel }
    }

    private fun profile(entry: Any?): RootProfile? {
        val map = entry as? Map<*, *> ?: return null
        val id = field(map, "id")
        val name = field(map, "name")
        val model = field(map, "model")
        val kernel = field(map, "kernel")
        val codename = field(map, "codename")
        val patch = field(map, "patch")
        if (id.isEmpty() || name.isEmpty() || model.isEmpty()) return null
        if (!isKernel(kernel)) return null
        return RootProfile(
            id = id.take(MAX_TEXT),
            name = name.take(MAX_TEXT),
            codename = codename.take(MAX_TEXT),
            model = model.take(MAX_TEXT),
            kernel = kernel,
            patch = patch.take(MAX_TEXT),
        )
    }

    private fun field(map: Map<*, *>, key: String): String =
        (map[key] as? String)?.trim().orEmpty()
}

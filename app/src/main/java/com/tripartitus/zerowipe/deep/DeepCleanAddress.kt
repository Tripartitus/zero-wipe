package com.tripartitus.zerowipe.deep

/** Formats and reads "IP:port" without accepting a missing or invalid port. */
object DeepCleanAddress {

    fun format(host: String, port: Int): String =
        if (host.contains(':')) "[$host]:$port" else "$host:$port"

    fun parse(raw: String?): Pair<String, Int>? {
        val text = raw?.trim().orEmpty()
        if (text.isEmpty()) return null

        val host: String
        val portText: String
        if (text.startsWith("[")) {
            val end = text.indexOf(']')
            if (end <= 1 || end + 2 >= text.length || text[end + 1] != ':') return null
            host = text.substring(1, end)
            portText = text.substring(end + 2)
        } else {
            val colon = text.lastIndexOf(':')
            if (colon <= 0 || colon == text.length - 1) return null
            host = text.substring(0, colon)
            portText = text.substring(colon + 1)
        }

        val port = portText.toIntOrNull() ?: return null
        if (port !in 1..65535) return null
        if (host.isBlank() || host.contains('/') || host.contains('\\')) return null
        return host to port
    }
}

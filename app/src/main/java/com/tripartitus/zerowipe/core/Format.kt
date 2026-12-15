package com.tripartitus.zerowipe.core

import java.util.Locale

fun formatBytes(bytes: Long): String {
    if (bytes < 0) return "?"
    if (bytes < 1024) return "$bytes B"
    var value = bytes.toDouble()
    var unit = -1
    val units = arrayOf("KB", "MB", "GB", "TB")
    while (value >= 1024.0 && unit < units.size - 1) {
        value /= 1024.0
        unit++
    }
    return String.format(Locale.getDefault(), "%.1f %s", value, units[unit])
}

fun formatSpeed(bytesPerSecond: Long): String = formatBytes(bytesPerSecond) + "/s"

fun formatDuration(seconds: Long): String {
    if (seconds < 0) return "?"
    if (seconds < 60) return "$seconds s"
    val minutes = seconds / 60
    val rest = seconds % 60
    if (minutes < 60) return "$minutes min $rest s"
    val hours = minutes / 60
    return "$hours h ${minutes % 60} min"
}

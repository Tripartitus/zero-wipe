package com.tripartitus.zerowipe.root

data class RootLogEntry(
    val time: Long,
    val event: String,
    val detail: String,
    val ok: Boolean,
)

/**
 * The log of the Root screen. Every state change, every match result and
 * every root request goes here.
 */
class RootLog(
    private val clock: () -> Long = System::currentTimeMillis,
    private val limit: Int = 200,
) {
    private val items = ArrayList<RootLogEntry>()

    fun add(event: String, detail: String = "", ok: Boolean = true): RootLogEntry {
        val entry = RootLogEntry(clock(), event, detail, ok)
        items.add(entry)
        while (items.size > limit) items.removeAt(0)
        return entry
    }

    fun entries(): List<RootLogEntry> = items.toList()

    fun last(count: Int): List<RootLogEntry> = items.takeLast(count)

    fun clear() = items.clear()
}

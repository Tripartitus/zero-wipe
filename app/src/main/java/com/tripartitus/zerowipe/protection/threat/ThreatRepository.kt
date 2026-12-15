/*
 * ZeroWipe 4.7 -- cached threat-list repository used by scans and link checks.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import android.content.Context

class ThreatRepository internal constructor(
    private val store: ThreatStore,
    private val statuses: ThreatStatusStore?,
) {
    private val lock = Any()

    @Volatile
    private var cached: ThreatIndex? = null

    fun index(): ThreatIndex {
        cached?.let { return it }
        return synchronized(lock) {
            cached ?: store.loadIndex().also { cached = it }
        }
    }

    /** Returns the loaded index without touching disk. Useful on the UI/event thread. */
    fun cachedIndex(): ThreatIndex? = cached

    fun refresh() {
        cached = null
    }

    fun store(): ThreatStore = store

    fun overview(): List<ThreatListOverview> {
        val index = index()
        val bundled = store.bundledMeta()
        return ThreatLists.ALL.map { definition ->
            val lastStatus = statuses?.get(definition.id)
            if (definition.optional) {
                val installed = index.phishingMeta != null
                ThreatListOverview(
                    definition = definition,
                    active = index.phishingMeta,
                    bundled = null,
                    installed = installed,
                    usingBundled = false,
                    origin = if (installed) SnapshotOrigin.OPTIONAL else SnapshotOrigin.NONE,
                    lastStatus = lastStatus,
                )
            } else {
                val bundledMeta = bundled.byId(definition.id)
                val activeMeta = index.activeMeta.firstOrNull { it.id == definition.id }
                    ?: if (index.origin == SnapshotOrigin.BUNDLED) bundledMeta else null
                ThreatListOverview(
                    definition = definition,
                    active = activeMeta,
                    bundled = bundledMeta,
                    installed = true,
                    usingBundled = index.origin == SnapshotOrigin.BUNDLED,
                    origin = index.origin,
                    lastStatus = lastStatus,
                )
            }
        }
    }

    fun bundledDate(): String? = store.bundledMeta().bundledDate

    companion object {
        @Volatile
        private var instance: ThreatRepository? = null

        fun get(context: Context): ThreatRepository {
            val current = instance
            if (current != null) return current
            return synchronized(this) {
                instance ?: ThreatRepository(
                    store = ThreatStore(context.applicationContext),
                    statuses = ThreatStatusStore(context.applicationContext),
                ).also { instance = it }
            }
        }

        internal fun resetForTest() {
            synchronized(this) { instance = null }
        }
    }
}

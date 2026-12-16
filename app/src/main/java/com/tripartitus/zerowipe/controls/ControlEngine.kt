package com.tripartitus.zerowipe.controls

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class ActionOutcome(val ok: Boolean, val message: String)

data class FreezeState(
    val installed: Boolean,
    val enabled: Boolean,
    val suspended: Boolean,
    val system: Boolean,
)

data class RestoreResult(
    val ok: Boolean,
    val restored: Int,
    val failed: List<String>,
)

object ControlEngine {

    private fun fail(output: String): ActionOutcome =
        ActionOutcome(false, ControlRules.cleanMessage(output))

    private fun ok(message: String): ActionOutcome = ActionOutcome(true, message)

    suspend fun readOp(session: BackendSession, packageName: String, op: String): OpValue {
        val output = session.run(ControlRules.opGet(packageName, op))
        return ControlRules.parseOpOutput(op, output)
    }

    /**
     * Changes one app op, then reads it back. A silent command is not success.
     * Background ops keep a change record so the user can undo them.
     */
    suspend fun setOp(
        session: BackendSession,
        packageName: String,
        label: String,
        op: String,
        mode: OpMode,
        store: ControlStore?,
    ): ActionOutcome {
        val command = ControlRules.opSet(packageName, op, mode)
        val output = session.run(command)
        if (ControlRules.isFailure(output)) return fail(output)
        val back = readOp(session, packageName, op)
        val matches = when (mode) {
            OpMode.DEFAULT -> back is OpValue.Default
            else -> back is OpValue.Set && back.mode == mode
        }
        if (!matches) {
            val reason = when (back) {
                is OpValue.Unavailable -> back.reason
                is OpValue.Set -> "Android reports ${back.mode.label}."
                OpValue.Default -> "Android reports the default."
            }
            return ActionOutcome(false, "Android did not apply the change. $reason")
        }
        if (store != null && op in BACKGROUND_OPS) {
            refreshBackgroundRecord(session, packageName, label, store)
        }
        return ok("Set to ${mode.label.lowercase()}.")
    }

    private val BACKGROUND_OPS = setOf("RUN_IN_BACKGROUND", "RUN_ANY_IN_BACKGROUND")

    private suspend fun refreshBackgroundRecord(
        session: BackendSession,
        packageName: String,
        label: String,
        store: ControlStore,
    ) {
        val blocked = readBackgroundBlocked(session, packageName)
        if (blocked) {
            store.record(packageName, label, ChangeType.BACKGROUND_BLOCKED)
        } else {
            store.remove(packageName, ChangeType.BACKGROUND_BLOCKED)
        }
    }

    suspend fun readBackgroundBlocked(session: BackendSession, packageName: String): Boolean {
        val one = readOp(session, packageName, "RUN_IN_BACKGROUND")
        val two = readOp(session, packageName, "RUN_ANY_IN_BACKGROUND")
        return (one is OpValue.Set && one.mode == OpMode.IGNORE) ||
            (two is OpValue.Set && two.mode == OpMode.IGNORE)
    }

    /** Blocks or restores background work through the two Android app ops. */
    suspend fun setBackground(
        session: BackendSession,
        packageName: String,
        label: String,
        block: Boolean,
        store: ControlStore,
    ): ActionOutcome {
        val turns = ArrayList<ActionOutcome>()
        for (op in listOf("RUN_IN_BACKGROUND", "RUN_ANY_IN_BACKGROUND")) {
            val mode = if (block) OpMode.IGNORE else OpMode.DEFAULT
            val output = session.run(ControlRules.opSet(packageName, op, mode))
            val back = readOp(session, packageName, op)
            val good = if (block) {
                back is OpValue.Set && back.mode == OpMode.IGNORE
            } else {
                back is OpValue.Default || (back is OpValue.Set && back.mode != OpMode.IGNORE)
            }
            if (good) {
                turns.add(ok("done"))
            } else {
                turns.add(
                    ActionOutcome(
                        false,
                        if (ControlRules.isFailure(output)) ControlRules.cleanMessage(output)
                        else "Android did not report the requested background state."
                    )
                )
            }
        }
        val anyGood = turns.any { it.ok }
        val allGood = turns.all { it.ok }
        if (block) {
            if (!anyGood) {
                return ActionOutcome(false, turns.first { !it.ok }.message)
            }
            store.record(packageName, label, ChangeType.BACKGROUND_BLOCKED)
            return ok(
                if (allGood) "Background work is blocked. Undo: Restore background work."
                else "Background work is partly blocked. Android refused one of the two switches."
            )
        }
        val blockedNow = readBackgroundBlocked(session, packageName)
        if (blockedNow) {
            return ActionOutcome(false, "Android still reports background work as blocked.")
        }
        store.remove(packageName, ChangeType.BACKGROUND_BLOCKED)
        return ok("Background work is allowed again.")
    }

    suspend fun readPermission(context: Context, packageName: String, permission: String): Boolean =
        runCatching {
            context.packageManager.checkPermission(permission, packageName) ==
                PackageManager.PERMISSION_GRANTED
        }.getOrDefault(false)

    suspend fun setPermission(
        session: BackendSession,
        packageName: String,
        permission: String,
        grant: Boolean,
    ): ActionOutcome {
        val output = session.run(ControlRules.permissionSet(packageName, permission, grant))
        if (ControlRules.isFailure(output)) return fail(output)
        val check = session.run(ControlRules.checkPermission(permission, packageName))
        val state = ControlRules.parsePermissionCheck(check)
        if (state == null) {
            return ActionOutcome(false, "Android gave no clear answer for this permission.")
        }
        if (state != grant) {
            return ActionOutcome(
                false,
                "Android reports the permission is still ${if (state) "granted" else "not granted"}.",
            )
        }
        return ok(if (grant) "Permission granted." else "Permission revoked.")
    }

    fun readFreezeState(context: Context, packageName: String): FreezeState {
        val pm = context.packageManager
        return try {
            val info = pm.getPackageInfo(packageName, PackageManager.MATCH_UNINSTALLED_PACKAGES)
            val app = info.applicationInfo
            FreezeState(
                installed = true,
                enabled = app?.enabled ?: true,
                suspended = ((app?.flags ?: 0) and FLAG_SUSPENDED) != 0,
                system = ((app?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM) != 0,
            )
        } catch (e: Exception) {
            FreezeState(installed = false, enabled = false, suspended = false, system = false)
        }
    }

    private val FLAG_SUSPENDED = 1 shl 30

    suspend fun suspendApp(
        context: Context,
        session: BackendSession,
        packageName: String,
        label: String,
        store: ControlStore,
    ): ActionOutcome {
        val output = session.run(ControlRules.suspendCommand(packageName))
        if (ControlRules.isFailure(output)) return fail(output)
        val state = readFreezeState(context, packageName)
        if (!state.suspended) {
            return ActionOutcome(false, "Android did not report the app as suspended. Nothing is recorded.")
        }
        store.record(packageName, label, ChangeType.SUSPENDED)
        return ok("Frozen (suspended). Undo: Restore app.")
    }

    suspend fun unsuspendApp(
        context: Context,
        session: BackendSession,
        packageName: String,
        store: ControlStore,
    ): ActionOutcome {
        val output = session.run(ControlRules.unsuspendCommand(packageName))
        if (ControlRules.isFailure(output)) return fail(output)
        val state = readFreezeState(context, packageName)
        if (state.suspended) {
            return ActionOutcome(false, "Android still reports the app as suspended.")
        }
        store.remove(packageName, ChangeType.SUSPENDED)
        return ok("App is no longer suspended.")
    }

    suspend fun disableApp(
        context: Context,
        session: BackendSession,
        packageName: String,
        label: String,
        store: ControlStore,
    ): ActionOutcome {
        val output = session.run(ControlRules.disableCommand(packageName))
        if (ControlRules.isFailure(output)) return fail(output)
        val state = readFreezeState(context, packageName)
        if (state.installed && state.enabled) {
            return ActionOutcome(false, "Android still reports the app as enabled. Nothing is recorded.")
        }
        store.record(packageName, label, ChangeType.DISABLED)
        return ok("Disabled. Undo: Enable app.")
    }

    suspend fun enableApp(
        context: Context,
        session: BackendSession,
        packageName: String,
        store: ControlStore,
    ): ActionOutcome {
        val output = session.run(ControlRules.enableCommand(packageName))
        if (ControlRules.isFailure(output)) return fail(output)
        val state = readFreezeState(context, packageName)
        if (state.installed && !state.enabled) {
            return ActionOutcome(false, "Android still reports the app as disabled.")
        }
        store.remove(packageName, ChangeType.DISABLED)
        return ok("App is enabled again.")
    }

    /** Removes a system app for the current user and keeps a restore record. */
    suspend fun uninstallForUser(
        session: BackendSession,
        packageName: String,
        label: String,
        store: ControlStore,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): ActionOutcome {
        val output = session.run(ControlRules.uninstallUserCommand(packageName))
        if (ControlRules.isFailure(output)) {
            return ActionOutcome(
                false,
                ControlRules.removalRefusal(output, sdkInt) ?: ControlRules.cleanMessage(output),
            )
        }
        store.remove(packageName, ChangeType.DISABLED)
        store.record(packageName, label, ChangeType.REMOVED_SYSTEM)
        return ok("Removed for this user. Restore is available in Removed apps.")
    }

    suspend fun disableSystem(
        context: Context,
        session: BackendSession,
        packageName: String,
        label: String,
        store: ControlStore,
    ): ActionOutcome {
        val output = session.run(ControlRules.disableCommand(packageName))
        if (ControlRules.isFailure(output)) return fail(output)
        val state = readFreezeState(context, packageName)
        if (state.installed && state.enabled) {
            return ActionOutcome(false, "Android did not report the app as disabled.")
        }
        store.record(packageName, label, ChangeType.DISABLED)
        return ok("Disabled. You can enable it again below.")
    }

    suspend fun readFirewallChain(session: BackendSession): FirewallRead =
        ControlRules.parseChain3(session.run(ControlRules.chain3Read()))

    suspend fun readFirewall(
        session: BackendSession,
        packageName: String,
    ): FirewallRead {
        val chain = readFirewallChain(session)
        if (!chain.supported) return chain
        val packageRead = ControlRules.parsePackageFirewall(
            packageName,
            session.run(ControlRules.packageFirewallRead(packageName)),
        )
        if (!packageRead.supported) return packageRead.copy(chainEnabled = chain.chainEnabled)
        return packageRead.copy(chainEnabled = chain.chainEnabled)
    }

    suspend fun setFirewall(
        session: BackendSession,
        packageName: String,
        label: String,
        block: Boolean,
        store: ControlStore,
    ): ActionOutcome {
        val chain = readFirewallChain(session)
        if (!chain.supported) {
            return ActionOutcome(false, chain.message)
        }
        if (block) {
            if (!chain.chainEnabled) {
                val enable = session.run(ControlRules.chain3Set(true))
                if (ControlRules.isFailure(enable)) return fail(enable)
                val after = readFirewallChain(session)
                if (!after.supported || !after.chainEnabled) {
                    return ActionOutcome(false, "Android refused to turn on the per-app firewall.")
                }
            }
            val output = session.run(ControlRules.packageFirewallSet(packageName, allowed = false))
            if (ControlRules.isFailure(output)) return fail(output)
            val state = readFirewall(session, packageName)
            if (!state.supported) return ActionOutcome(false, state.message)
            if (state.blocked != true) {
                return ActionOutcome(false, "Android did not report this app as blocked.")
            }
            store.record(packageName, label, ChangeType.FIREWALL_BLOCKED)
            return ok("Internet is blocked for this app until reboot. Undo: Allow internet.")
        }
        val output = session.run(ControlRules.packageFirewallSet(packageName, allowed = true))
        if (ControlRules.isFailure(output)) return fail(output)
        val state = readFirewall(session, packageName)
        if (!state.supported) return ActionOutcome(false, state.message)
        if (state.blocked != false) {
            return ActionOutcome(false, "Android still reports this app as blocked.")
        }
        store.remove(packageName, ChangeType.FIREWALL_BLOCKED)
        return ok("Internet is allowed for this app again.")
    }

    /** Fixes one permission finding from the scanner. */
    suspend fun fixPermission(
        session: BackendSession,
        packageName: String,
        permission: String?,
    ): ActionOutcome {
        val fix = ControlRules.fixForPermission(permission) ?: return ActionOutcome(
            false, "This permission has no safe one-tap fix. Open app controls instead.",
        )
        val command = ControlRules.fixCommand(packageName, permission) ?: return ActionOutcome(
            false, "This permission cannot be changed.",
        )
        val output = session.run(command)
        if (ControlRules.isFailure(output)) return fail(output)
        return when (fix.kind) {
            FixAction.Kind.REVOKE_PERMISSION -> {
                val check = session.run(ControlRules.checkPermission(fix.value, packageName))
                val granted = ControlRules.parsePermissionCheck(check)
                if (granted == false) ok("Permission revoked.")
                else ActionOutcome(false, "Android did not confirm the permission revoke.")
            }
            FixAction.Kind.BLOCK_OP -> {
                val back = readOp(session, packageName, fix.value)
                if (back is OpValue.Set && back.mode == OpMode.IGNORE) {
                    ok("This control is now blocked.")
                } else {
                    ActionOutcome(false, "Android did not confirm the block.")
                }
            }
        }
    }

    suspend fun restoreForPackage(
        session: BackendSession,
        store: ControlStore,
        packageName: String,
    ): RestoreResult = restoreRecords(session, store, store.forPackage(packageName))

    suspend fun restoreAll(session: BackendSession, store: ControlStore): RestoreResult =
        restoreRecords(session, store, store.records())

    private suspend fun restoreRecords(
        session: BackendSession,
        store: ControlStore,
        records: List<ChangeRecord>,
    ): RestoreResult {
        if (records.isEmpty()) return RestoreResult(true, 0, emptyList())
        var restored = 0
        val failed = ArrayList<String>()
        // Restore removed apps first, then state changes.
        val ordered = records.sortedBy {
            when (it.type) {
                ChangeType.REMOVED_SYSTEM -> 0
                ChangeType.FIREWALL_BLOCKED -> 1
                else -> 2
            }
        }
        for (record in ordered) {
            val commands = ControlRules.undoCommands(record.packageName, record.type)
            var allOk = true
            var reason = ""
            for (command in commands) {
                val output = session.run(command)
                if (ControlRules.isFailure(output)) {
                    allOk = false
                    reason = ControlRules.cleanMessage(output)
                    break
                }
            }
            if (allOk) {
                store.remove(record.packageName, record.type)
                restored++
            } else {
                failed.add("${record.label}: $reason")
            }
        }
        return RestoreResult(
            ok = failed.isEmpty(),
            restored = restored,
            failed = failed,
        )
    }

    suspend fun readInstalledApps(context: Context): List<Pair<String, String>> =
        withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val apps = runCatching { pm.getInstalledPackages(0) }.getOrDefault(emptyList())
            apps.mapNotNull { info ->
                val app = info.applicationInfo ?: return@mapNotNull null
                val label = runCatching { pm.getApplicationLabel(app).toString() }
                    .getOrDefault(info.packageName)
                info.packageName to label
            }.sortedBy { it.second.lowercase() }
        }
}

package com.tripartitus.zerowipe.controls

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ControlRulesTest {

    // ---------- allowlists ----------

    @Test
    fun appOpsListIsStrictAndUnique() {
        assertEquals(28, ControlRules.APP_OPS.size)
        assertEquals(28, ControlRules.OP_IDS.size)
        for (def in ControlRules.APP_OPS) {
            assertTrue(def.id, def.id.matches(Regex("[A-Z_]+")))
            assertTrue(def.id, def.label.isNotBlank())
            assertTrue(def.id, def.detail.isNotBlank())
        }
        assertFalse("GET_USAGE_STATS" in ControlRules.OP_IDS)
        assertFalse("MANAGE_EXTERNAL_STORAGE" in ControlRules.OP_IDS)
        assertFalse("INSTALL_PACKAGES" in ControlRules.OP_IDS)
        assertTrue("CAMERA" in ControlRules.OP_IDS)
        assertTrue("READ_CLIPBOARD" in ControlRules.OP_IDS)
        assertTrue("BODY_SENSORS" in ControlRules.OP_IDS)
        assertTrue("RUN_IN_BACKGROUND" in ControlRules.OP_IDS)
    }

    @Test
    fun permissionListIsStrictAndUnique() {
        assertEquals(21, ControlRules.PERMISSIONS.size)
        assertEquals(21, ControlRules.PERMISSION_NAMES.size)
        for (def in ControlRules.PERMISSIONS) {
            assertTrue(def.name, def.name.startsWith("android.permission."))
            assertTrue(def.name, def.label.isNotBlank())
        }
        assertFalse("android.permission.DUMP" in ControlRules.PERMISSION_NAMES)
        assertFalse("android.permission.WRITE_SECURE_SETTINGS" in ControlRules.PERMISSION_NAMES)
        assertFalse("android.permission.INSTALL_PACKAGES" in ControlRules.PERMISSION_NAMES)
        assertTrue("android.permission.CAMERA" in ControlRules.PERMISSION_NAMES)
    }

    @Test
    fun fixerOffersOnlySafeAllowlistedFixes() {
        val camera = ControlRules.fixForPermission("android.permission.CAMERA")
        assertNotNull(camera)
        assertEquals(FixAction.Kind.REVOKE_PERMISSION, camera!!.kind)

        val overlay = ControlRules.fixForPermission("android.permission.SYSTEM_ALERT_WINDOW")
        assertEquals(FixAction.Kind.BLOCK_OP, overlay!!.kind)
        assertEquals("SYSTEM_ALERT_WINDOW", overlay.value)

        val install = ControlRules.fixForPermission("android.permission.REQUEST_INSTALL_PACKAGES")
        assertEquals(FixAction.Kind.BLOCK_OP, install!!.kind)

        assertNull(ControlRules.fixForPermission(null))
        assertNull(ControlRules.fixForPermission(""))
        assertNull(ControlRules.fixForPermission("android.permission.DUMP"))
        assertNull(ControlRules.fixForPermission("android.permission.WRITE_SECURE_SETTINGS"))
        assertNull(ControlRules.fixForPermission("android.permission.INSTALL_PACKAGES"))
        assertNull(ControlRules.fixCommand("com.example.app", "android.permission.DUMP"))
    }

    // ---------- critical app protection ----------

    @Test
    fun criticalAppsAreProtected() {
        val own = "com.tripartitus.zerowipe"
        val protected = listOf(
            own,
            "com.android.systemui",
            "com.android.settings",
            "com.android.launcher3",
            "com.google.android.apps.nexuslauncher",
            "com.android.dialer",
            "com.google.android.dialer",
            "com.android.contacts",
            "com.samsung.android.messaging",
            "com.android.phone",
            "com.android.server.telecom",
            "com.android.mms",
            "com.android.packageinstaller",
            "com.google.android.permissioncontroller",
            "com.google.android.gms",
            "com.android.vending",
            "com.google.android.inputmethod.latin",
            "com.android.inputmethod.latin",
            "com.samsung.android.honeyboard",
            "com.touchtype.swiftkey",
            "com.sohu.inputmethod.sogou",
        )
        for (pkg in protected) {
            assertNotNull("$pkg must be protected", ControlRules.protectedReason(pkg, own))
        }
        assertNotNull(ControlRules.protectedReason("com.example.other", own, "com.example.other"))
        assertNotNull(
            ControlRules.protectedReason(
                "com.example.ime", own, null, setOf("com.example.ime"),
            )
        )
    }

    @Test
    fun ordinaryAppsAreNotProtected() {
        val own = "com.tripartitus.zerowipe"
        val allowed = listOf(
            "com.example.chat",
            "com.instagram.android",
            "com.google.android.youtube",
            "com.miui.analytics",
            "org.mozilla.firefox",
        )
        for (pkg in allowed) {
            assertNull(pkg, ControlRules.protectedReason(pkg, own))
        }
        assertTrue(ControlRules.isPlainPackage("com.example.chat"))
        assertFalse(ControlRules.isPlainPackage("example"))
        assertFalse(ControlRules.isPlainPackage("com.example.chat; reboot"))
        assertFalse(ControlRules.isPlainPackage("com.example/chat"))
    }

    // ---------- command builders ----------

    @Test
    fun commandBuildersAreFixedShapes() {
        assertEquals("appops get com.example.app CAMERA", ControlRules.opGet("com.example.app", "CAMERA"))
        assertEquals(
            "appops set com.example.app CAMERA ignore",
            ControlRules.opSet("com.example.app", "CAMERA", OpMode.IGNORE),
        )
        assertEquals(
            "appops set com.example.app RUN_IN_BACKGROUND default",
            ControlRules.opSet("com.example.app", "RUN_IN_BACKGROUND", OpMode.DEFAULT),
        )
        assertEquals(
            "pm revoke com.example.app android.permission.CAMERA",
            ControlRules.permissionSet("com.example.app", "android.permission.CAMERA", grant = false),
        )
        assertEquals(
            "pm grant com.example.app android.permission.CAMERA",
            ControlRules.permissionSet("com.example.app", "android.permission.CAMERA", grant = true),
        )
        assertEquals(
            "pm check-permission android.permission.CAMERA com.example.app",
            ControlRules.checkPermission("android.permission.CAMERA", "com.example.app"),
        )
        assertEquals("pm suspend --user 0 com.example.app", ControlRules.suspendCommand("com.example.app"))
        assertEquals("pm unsuspend --user 0 com.example.app", ControlRules.unsuspendCommand("com.example.app"))
        assertEquals("pm disable-user --user 0 com.example.app", ControlRules.disableCommand("com.example.app"))
        assertEquals("pm enable --user 0 com.example.app", ControlRules.enableCommand("com.example.app"))
        assertEquals(
            "pm uninstall --user 0 com.example.app",
            ControlRules.uninstallUserCommand("com.example.app"),
        )
        assertEquals(
            "cmd package install-existing --user 0 com.example.app",
            ControlRules.installExistingCommand("com.example.app"),
        )
        assertEquals("pm path com.example.app", ControlRules.apkPathCommand("com.example.app"))
        assertEquals("cmd connectivity get-chain3-enabled", ControlRules.chain3Read())
        assertEquals("cmd connectivity set-chain3-enabled true", ControlRules.chain3Set(true))
        assertEquals("cmd connectivity set-chain3-enabled false", ControlRules.chain3Set(false))
        assertEquals(
            "cmd connectivity get-package-networking-enabled com.example.app",
            ControlRules.packageFirewallRead("com.example.app"),
        )
        assertEquals(
            "cmd connectivity set-package-networking-enabled false com.example.app",
            ControlRules.packageFirewallSet("com.example.app", allowed = false),
        )
        assertEquals(
            "cmd connectivity set-package-networking-enabled true com.example.app",
            ControlRules.packageFirewallSet("com.example.app", allowed = true),
        )
        assertEquals("settings get global private_dns_mode", ControlRules.dnsModeRead())
        assertEquals(
            "settings put global private_dns_mode hostname",
            ControlRules.dnsModeWrite(DnsMode.HOSTNAME),
        )
        assertEquals(
            "settings put global private_dns_mode opportunistic",
            ControlRules.dnsModeWrite(DnsMode.AUTOMATIC),
        )
        assertEquals(
            "settings put global private_dns_specifier dns.nextdns.io",
            ControlRules.dnsSpecifierWrite("dns.nextdns.io"),
        )
        assertEquals(
            "appops set com.example.app SYSTEM_ALERT_WINDOW ignore",
            ControlRules.fixCommand("com.example.app", "android.permission.SYSTEM_ALERT_WINDOW"),
        )
        assertEquals(
            "pm revoke com.example.app android.permission.CAMERA",
            ControlRules.fixCommand("com.example.app", "android.permission.CAMERA"),
        )
    }

    @Test
    fun undoCommandsMatchEachChangeType() {
        assertEquals(
            listOf("pm unsuspend --user 0 com.example.app"),
            ControlRules.undoCommands("com.example.app", ChangeType.SUSPENDED),
        )
        assertEquals(
            listOf("pm enable --user 0 com.example.app"),
            ControlRules.undoCommands("com.example.app", ChangeType.DISABLED),
        )
        assertEquals(
            listOf(
                "appops set com.example.app RUN_IN_BACKGROUND default",
                "appops set com.example.app RUN_ANY_IN_BACKGROUND default",
            ),
            ControlRules.undoCommands("com.example.app", ChangeType.BACKGROUND_BLOCKED),
        )
        assertEquals(
            listOf("cmd connectivity set-package-networking-enabled true com.example.app"),
            ControlRules.undoCommands("com.example.app", ChangeType.FIREWALL_BLOCKED),
        )
        assertEquals(
            listOf("cmd package install-existing --user 0 com.example.app"),
            ControlRules.undoCommands("com.example.app", ChangeType.REMOVED_SYSTEM),
        )
    }

    // ---------- parsers ----------

    @Test
    fun opParserReadsTheRealModes() {
        assertEquals(
            OpValue.Set(OpMode.ALLOW),
            ControlRules.parseOpOutput("CAMERA", "CAMERA: allow"),
        )
        assertEquals(
            OpValue.Set(OpMode.IGNORE),
            ControlRules.parseOpOutput("CAMERA", "CAMERA: ignore; time=+1s"),
        )
        assertEquals(
            OpValue.Set(OpMode.FOREGROUND),
            ControlRules.parseOpOutput("CAMERA", "CAMERA: foreground"),
        )
        assertEquals(
            OpValue.Set(OpMode.IGNORE),
            ControlRules.parseOpOutput("CAMERA", "CAMERA: deny"),
        )
        assertEquals(
            OpValue.Default,
            ControlRules.parseOpOutput("CAMERA", "CAMERA: default"),
        )
        assertEquals(
            OpValue.Default,
            ControlRules.parseOpOutput("CAMERA", "No operations."),
        )
        assertTrue(
            ControlRules.parseOpOutput("CAMERA", "Unknown operation CAMERA") is OpValue.Unavailable,
        )
        assertTrue(
            ControlRules.parseOpOutput("CAMERA", "Error: java.lang.SecurityException") is OpValue.Unavailable,
        )
        assertEquals(
            OpValue.Set(OpMode.ALLOW),
            ControlRules.parseOpOutput("CAMERA", "Other: ignore\nCAMERA: allow\n"),
        )
    }

    @Test
    fun permissionCheckParserIsStrict() {
        assertEquals(true, ControlRules.parsePermissionCheck("granted"))
        assertEquals(false, ControlRules.parsePermissionCheck("denied\n"))
        assertNull(ControlRules.parsePermissionCheck("denied: some reason"))
        assertNull(ControlRules.parsePermissionCheck("Error: not allowed"))
        assertNull(ControlRules.parsePermissionCheck(""))
        assertNull(ControlRules.parsePermissionCheck("maybe"))
    }

    @Test
    fun firewallParsersShowSupportedAndUnsupportedPhones() {
        val on = ControlRules.parseChain3("chain:enabled")
        assertTrue(on.supported)
        assertTrue(on.chainEnabled)

        val off = ControlRules.parseChain3("chain:disabled")
        assertTrue(off.supported)
        assertFalse(off.chainEnabled)

        val refused = ControlRules.parseChain3("Unknown command: get-chain3-enabled")
        assertFalse(refused.supported)
        assertTrue(refused.message.contains("refuses"))
        assertFalse(ControlRules.parseChain3("Error: unsupported").supported)
        assertFalse(ControlRules.parseChain3("").supported)

        val blocked = ControlRules.parsePackageFirewall("com.example.app", "com.example.app:deny")
        assertTrue(blocked.supported)
        assertEquals(true, blocked.blocked)

        val allowed = ControlRules.parsePackageFirewall("com.example.app", "com.example.app:allow")
        assertTrue(allowed.supported)
        assertEquals(false, allowed.blocked)

        assertFalse(ControlRules.parsePackageFirewall("com.example.app", "Unknown command").supported)
        assertFalse(ControlRules.parsePackageFirewall("com.example.app", "something else").supported)
    }

    @Test
    fun backupPathParserKeepsOnlyPlainApks() {
        val output = """
            package:/data/app/~~aBc==/com.example.app-xYz==/base.apk
            package:/data/app/~~aBc==/com.example.app-xYz==/split_config.arm64_v8a.apk
            package:/data/app/../etc/passwd
            warning: something
            package:/data/app/com.example.app/base.txt
        """.trimIndent()
        val paths = ControlRules.parsePmPath(output)
        assertEquals(2, paths.size)
        assertEquals("/data/app/~~aBc==/com.example.app-xYz==/base.apk", paths[0])
        assertTrue(paths[1].endsWith("split_config.arm64_v8a.apk"))
        assertTrue(ControlRules.parsePmPath("Error: package not found").isEmpty())
        assertTrue(ControlRules.parsePmPath("").isEmpty())
    }

    @Test
    fun backupNamesStayInsideZeroWipesFolder() {
        assertEquals("com.example.app", ControlRules.backupDirName("com.example.app"))
        assertEquals("base.apk", ControlRules.backupFileName("/data/app/x/base.apk", 0))
        assertEquals("split_config.en.apk", ControlRules.backupFileName("/data/app/x/split_config.en.apk", 1))
        assertEquals("part-2.apk", ControlRules.backupFileName("/data/app/x/../evil.txt", 2))
        assertEquals("part-3.apk", ControlRules.backupFileName("/data/app/x/a b.apk", 3))
        val dir = ControlRules.backupFolder("com.example.app")
        assertTrue(dir.startsWith("/sdcard/Android/data/com.tripartitus.zerowipe/files/Backups/"))
        val dest = ControlRules.backupDestination(
            "com.example.app", "/data/app/x/base.apk", 0,
        )
        assertTrue(dest.endsWith("/Backups/com.example.app/base.apk"))
        assertEquals("cp /data/app/x/base.apk $dest", ControlRules.apkCopy("/data/app/x/base.apk", dest))
    }

    @Test
    fun dnsParsersAndHosts() {
        assertEquals(DnsMode.AUTOMATIC, ControlRules.parseDnsMode("opportunistic"))
        assertEquals(DnsMode.HOSTNAME, ControlRules.parseDnsMode("hostname\n"))
        assertEquals(DnsMode.OFF, ControlRules.parseDnsMode("off"))
        assertNull(ControlRules.parseDnsMode("Error: not found"))
        assertNull(ControlRules.parseDnsMode(""))

        assertEquals("dns.nextdns.io", ControlRules.parseDnsSpecifier("dns.nextdns.io"))
        assertEquals("", ControlRules.parseDnsSpecifier("null"))
        assertEquals("", ControlRules.parseDnsSpecifier("Error: denied"))

        assertEquals("dns.nextdns.io", ControlRules.nextDnsHost(""))
        assertEquals("abc123.dns.nextdns.io", ControlRules.nextDnsHost("abc123"))
        assertEquals("dns.nextdns.io", ControlRules.nextDnsHost("bad id!"))
        assertEquals("dns.nextdns.io", ControlRules.nextDnsHost("evil.com/x"))

        assertTrue(ControlRules.isHostName("dns.adguard-dns.com"))
        assertTrue(ControlRules.isHostName("one.one.one.one"))
        assertTrue(ControlRules.isHostName("abc123.dns.nextdns.io"))
        assertFalse(ControlRules.isHostName("localhost"))
        assertFalse(ControlRules.isHostName("dns..example.com"))
        assertFalse(ControlRules.isHostName("dns.example.com; reboot"))
        assertFalse(ControlRules.isHostName("https://dns.example.com"))

        val ids = ControlRules.DNS_PRESETS.map { it.id }
        assertEquals(listOf("automatic", "adguard", "nextdns", "cloudflare"), ids)
        assertEquals("dns.adguard-dns.com", ControlRules.DNS_PRESETS.first { it.id == "adguard" }.host)
        assertEquals("one.one.one.one", ControlRules.DNS_PRESETS.first { it.id == "cloudflare" }.host)
        assertEquals(DnsMode.AUTOMATIC, ControlRules.DNS_PRESETS.first { it.id == "automatic" }.mode)
    }

    @Test
    fun android17RefusalHasAClearMessage() {
        val refusal = ControlRules.removalRefusal("Failure [DELETE_FAILED_INTERNAL_ERROR]", 37)
        assertNotNull(refusal)
        assertTrue(refusal!!.contains("Android 17 refused"))
        assertTrue(refusal.contains("Nothing was removed"))

        val old = ControlRules.removalRefusal("Failure [DELETE_FAILED_INTERNAL_ERROR]", 36)
        assertNull(old)

        val text = ControlRules.removalRefusal("Android 17: only root can delete system app", 36)
        assertNotNull(text)
        assertTrue(text!!.contains("Disable instead"))
        assertNull(ControlRules.removalRefusal("Success", 37))
    }

    // ---------- backend choice ----------

    @Test
    fun backendChoiceKeepsRootThenAdbThenShizuku() {
        assertEquals(BackendPath.ROOT, BackendChoice.choose(true, true, true))
        assertEquals(BackendPath.ROOT, BackendChoice.choose(true, false, false))
        assertEquals(BackendPath.ADB, BackendChoice.choose(false, true, true))
        assertEquals(BackendPath.ADB, BackendChoice.choose(false, true, false))
        assertEquals(BackendPath.SHIZUKU, BackendChoice.choose(false, false, true))
        assertNull(BackendChoice.choose(false, false, false))
        assertTrue(BackendChoice.message(null).contains("No shell path"))
        assertTrue(BackendChoice.message(BackendPath.ROOT).contains("root"))
        assertTrue(BackendChoice.message(BackendPath.ADB).contains("ADB"))
        assertTrue(BackendChoice.message(BackendPath.SHIZUKU).contains("Shizuku"))
    }

    // ---------- debloat safe list ----------

    @Test
    fun debloatSafeListHasDescriptionsAndSafetyLevels() {
        assertTrue(DebloatSafeList.ENTRIES.size >= 30)
        val seen = HashSet<String>()
        for (entry in DebloatSafeList.ENTRIES) {
            assertTrue(entry.packageName, ControlRules.isPlainPackage(entry.packageName))
            assertTrue(entry.packageName, seen.add(entry.packageName))
            assertTrue(entry.packageName, entry.description.length > 20)
            assertTrue(entry.packageName, entry.label.isNotBlank())
            assertTrue(entry.packageName, entry.group.isNotBlank())
            assertFalse(
                "Safe list must never mark a protected app safe: ${entry.packageName}",
                ControlRules.protectedReason(entry.packageName, "com.tripartitus.zerowipe") != null &&
                    entry.safety != DebloatSafety.CRITICAL,
            )
        }
        val safe = DebloatSafeList.ENTRIES.first { it.safety == DebloatSafety.SAFE }
        assertTrue(safe.safety.canRemove)
        val careful = DebloatSafeList.ENTRIES.first { it.safety == DebloatSafety.CAREFUL }
        assertFalse(careful.safety.canRemove)
        assertFalse(DebloatSafety.UNKNOWN.canRemove)
        assertFalse(DebloatSafety.CRITICAL.canRemove)
        assertTrue(DebloatSafety.UNKNOWN.label.isNotBlank())
    }

    @Test
    fun debloatInfoBlocksCoreAppsAndLimitsUnknownToDisable() {
        val own = "com.tripartitus.zerowipe"
        val critical = DebloatSafeList.infoFor("com.android.systemui", own)
        assertEquals(DebloatSafety.CRITICAL, critical.safety)
        assertFalse(critical.canRemove)
        assertFalse(critical.canDisable)
        assertTrue(critical.description.contains("stays"))
        assertNotNull(ControlRules.protectedReason("com.android.systemui", own))

        val unknown = DebloatSafeList.infoFor("com.vendor.mystery", own)
        assertEquals(DebloatSafety.UNKNOWN, unknown.safety)
        assertFalse(unknown.canRemove)
        assertTrue(unknown.canDisable)
        assertTrue(unknown.description.contains("Disable"))

        val safe = DebloatSafeList.infoFor("com.miui.analytics", own)
        assertEquals(DebloatSafety.SAFE, safe.safety)
        assertTrue(safe.canRemove)
        assertTrue(safe.canDisable)

        val careful = DebloatSafeList.infoFor("com.samsung.android.scloud", own)
        assertEquals(DebloatSafety.CAREFUL, careful.safety)
        assertFalse(careful.canRemove)
        assertTrue(careful.canDisable)

        // Even if an entry is listed as safe, a protected package must stay critical.
        val listedButProtected = DebloatSafeList.infoFor(
            "com.miui.analytics", own, defaultHome = "com.miui.analytics",
        )
        assertEquals(DebloatSafety.CRITICAL, listedButProtected.safety)
    }

    // ---------- usage sort ----------

    private fun usage(
        pkg: String,
        label: String,
        apk: Long,
        data: Long,
        cache: Long = 0,
        wifi: Long = 0,
        mobile: Long = 0,
    ) = AppUsage(pkg, label, false, apk, data, cache, wifi, mobile)

    @Test
    fun usageSortOrdersBySizeAndData() {
        val a = usage("com.a", "Alpha", apk = 100, data = 50, wifi = 10, mobile = 90)
        val b = usage("com.b", "Beta", apk = 20, data = 200, wifi = 500, mobile = 5)
        val c = usage("com.c", "Gamma", apk = 70, data = 30, wifi = 0, mobile = 300)
        val list = listOf(a, b, c)

        assertEquals(listOf("com.b", "com.a", "com.c"), UsageRules.sort(list, UsageSort.SIZE).map { it.packageName })
        assertEquals(listOf("com.c", "com.a", "com.b"), UsageRules.sort(list, UsageSort.MOBILE).map { it.packageName })
        assertEquals(listOf("com.b", "com.a", "com.c"), UsageRules.sort(list, UsageSort.WIFI).map { it.packageName })
        assertEquals(listOf("com.b", "com.c", "com.a"), UsageRules.sort(list, UsageSort.DATA).map { it.packageName })
        assertEquals(listOf("com.a", "com.b", "com.c"), UsageRules.sort(list, UsageSort.NAME).map { it.packageName })
        assertEquals(505L, b.totalNetworkBytes)
        assertEquals(220L, b.totalBytes)
    }
}

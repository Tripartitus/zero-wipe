package com.tripartitus.zerowipe.root

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ControlGuardTest {

    private fun allowed(command: String): GuardResult.Allowed =
        RootCommandGuard.check(command) as GuardResult.Allowed

    private fun refused(command: String) {
        assertTrue(
            "$command must be refused",
            RootCommandGuard.check(command) is GuardResult.Refused,
        )
    }

    @Test
    fun appOpCommandsAllowOnlyListedOpsAndModes() {
        assertEquals(
            RootUse.APP_OP_READ,
            allowed("appops get com.example.app CAMERA").use,
        )
        assertEquals(
            RootUse.APP_OP_READ,
            allowed("appops get com.example.app READ_CLIPBOARD").use,
        )
        for (mode in listOf("allow", "ignore", "foreground", "default")) {
            val result = allowed("appops set com.example.app RUN_IN_BACKGROUND $mode")
            assertEquals(RootUse.APP_OP_SET, result.use)
            assertEquals("com.example.app", result.packageName)
        }
        assertEquals(
            RootUse.APP_OP_SET,
            allowed("appops set com.example.app BODY_SENSORS ignore").use,
        )
        val refusedCommands = listOf(
            "appops set com.example.app GET_USAGE_STATS allow",
            "appops set com.example.app MANAGE_EXTERNAL_STORAGE ignore",
            "appops set com.example.app INSTALL_PACKAGES allow",
            "appops set com.example.app UNKNOWN_OP ignore",
            "appops set com.example.app CAMERA deny",
            "appops set com.example.app CAMERA allow extra",
            "appops get com.example.app GET_USAGE_STATS",
            "appops get com.example.app WRITE_SETTINGS",
            "appops get com.example.app",
            "appops set com.example.app CAMERA ignore; reboot",
            "appops set com.tripartitus.zerowipe CAMERA ignore",
        )
        for (command in refusedCommands) refused(command)
    }

    @Test
    fun permissionCommandsAllowOnlyListedRuntimePermissions() {
        assertEquals(
            RootUse.PERMISSION_SET,
            allowed("pm revoke com.example.app android.permission.CAMERA").use,
        )
        assertEquals(
            RootUse.PERMISSION_SET,
            allowed("pm grant com.example.app android.permission.READ_CONTACTS").use,
        )
        assertEquals(
            RootUse.PERMISSION_READ,
            allowed("pm check-permission android.permission.CAMERA com.example.app").use,
        )
        for (permission in listOf(
            "android.permission.READ_LOGS",
            "android.permission.DUMP",
            "android.permission.WRITE_SECURE_SETTINGS",
            "android.permission.INSTALL_PACKAGES",
            "android.permission.WRITE_SECURE_SETTINGS",
            "android.permission.PACKAGE_USAGE_STATS",
        )) {
            refused("pm grant com.example.app $permission")
            refused("pm revoke com.example.app $permission")
            refused("pm check-permission $permission com.example.app")
        }
        refused("pm revoke com.tripartitus.zerowipe android.permission.CAMERA")
        refused("pm grant com android.permission.CAMERA")
        refused("pm revoke com.example.app android.permission.CAMERA extra")
    }

    @Test
    fun freezeAndDebloatCommandsAreFixedShapes() {
        assertEquals(
            RootUse.APP_SUSPEND,
            allowed("pm suspend --user 0 com.example.app").use,
        )
        assertEquals(
            RootUse.APP_RESTORE,
            allowed("pm unsuspend --user 0 com.example.app").use,
        )
        assertEquals(
            RootUse.APP_DISABLE,
            allowed("pm disable-user --user 0 com.example.app").use,
        )
        assertEquals(
            RootUse.APP_RESTORE,
            allowed("pm enable --user 0 com.example.app").use,
        )
        assertEquals(
            RootUse.APP_UNINSTALL_USER,
            allowed("pm uninstall --user 0 com.example.app").use,
        )
        assertEquals(
            RootUse.APP_RESTORE,
            allowed("cmd package install-existing --user 0 com.example.app").use,
        )
        assertEquals(
            RootUse.APK_PATH,
            allowed("pm path com.example.app").use,
        )

        // Bare removal without --user 0 is never allowed.
        refused("pm uninstall com.example.app")
        refused("pm disable com.example.app")
        refused("pm suspend com.example.app")
        refused("pm enable com.example.app")
        refused("pm uninstall --user 0 com")
        refused("pm uninstall --user 10 com.example.app")
        refused("pm uninstall --user 0 com.tripartitus.zerowipe")
        refused("cmd package install-existing com.example.app")
        refused("cmd package install-existing --user 0 com.example.app; reboot")
        refused("pm path example")
        refused("pm path com.example.app extra")
    }

    @Test
    fun criticalPackagesAreBlockedForChangingCommands() {
        val critical = listOf(
            "com.android.systemui",
            "com.android.settings",
            "com.android.launcher3",
            "com.google.android.apps.nexuslauncher",
            "com.android.dialer",
            "com.google.android.dialer",
            "com.android.phone",
            "com.android.server.telecom",
            "com.android.mms",
            "com.android.packageinstaller",
            "com.android.contacts",
            "com.samsung.android.messaging",
            "com.google.android.permissioncontroller",
            "com.google.android.gms",
            "com.android.vending",
            "com.google.android.inputmethod.latin",
            "com.samsung.android.honeyboard",
            "com.touchtype.swiftkey",
            "com.tripartitus.zerowipe",
        )
        for (pkg in critical) {
            refused("pm suspend --user 0 $pkg")
            refused("pm unsuspend --user 0 $pkg")
            refused("pm disable-user --user 0 $pkg")
            refused("pm enable --user 0 $pkg")
            refused("pm uninstall --user 0 $pkg")
            refused("pm revoke $pkg android.permission.CAMERA")
            refused("pm grant $pkg android.permission.CAMERA")
            refused("appops set $pkg CAMERA ignore")
            refused("cmd connectivity set-package-networking-enabled false $pkg")
        }
        // A protected package can never be changed, even through a plausible name.
        refused("pm uninstall --user 0 com.example.launcher.helper")
        refused("pm disable-user --user 0 com.vendor.systemui.plugin")
        assertTrue(RootCommandGuard.isProtected("com.android.systemui"))
        assertTrue(RootCommandGuard.isProtected("com.android.settings"))
        assertTrue(RootCommandGuard.isProtected("com.tripartitus.zerowipe"))
        assertTrue(!RootCommandGuard.isProtected("com.example.chat"))
    }

    @Test
    fun firewallCommandsFollowTheChain3Shape() {
        assertEquals(
            RootUse.FIREWALL_READ,
            allowed("cmd connectivity get-chain3-enabled").use,
        )
        assertEquals(
            RootUse.FIREWALL_SET,
            allowed("cmd connectivity set-chain3-enabled true").use,
        )
        assertEquals(
            RootUse.FIREWALL_SET,
            allowed("cmd connectivity set-chain3-enabled false").use,
        )
        val read = allowed("cmd connectivity get-package-networking-enabled com.example.app")
        assertEquals(RootUse.FIREWALL_READ, read.use)
        assertEquals("com.example.app", read.packageName)
        val block = allowed(
            "cmd connectivity set-package-networking-enabled false com.example.app",
        )
        assertEquals(RootUse.FIREWALL_SET, block.use)
        assertEquals("com.example.app", block.packageName)
        val allow = allowed(
            "cmd connectivity set-package-networking-enabled true com.example.app",
        )
        assertEquals(RootUse.FIREWALL_SET, allow.use)

        refused("cmd connectivity set-chain3-enabled yes")
        refused("cmd connectivity set-chain3-enabled")
        refused("cmd connectivity get-chain3-enabled extra")
        refused("cmd connectivity get-package-networking-enabled")
        refused("cmd connectivity get-package-networking-enabled com")
        refused("cmd connectivity set-package-networking-enabled com.example.app")
        refused("cmd connectivity set-package-networking-enabled false")
        refused("cmd connectivity set-package-networking-enabled false com")
        refused("cmd connectivity set-package-networking-enabled false com.example.app extra")
        refused("cmd connectivity set-package-networking-enabled false com.tripartitus.zerowipe")
        refused("cmd connectivity set-package-networking-enabled false com.android.systemui")
        refused("cmd connectivity reset-chain3 com.example.app")
    }

    @Test
    fun backupCopyIsLimitedToApksAndZeroWipesFolder() {
        val src = "/data/app/~~aBc==/com.example.app-xYz==/base.apk"
        val split = "/data/app/~~aBc==/com.example.app-xYz==/split_config.arm64_v8a.apk"
        val dest = "/sdcard/Android/data/com.tripartitus.zerowipe/files/Backups/com.example.app/base.apk"
        assertEquals(RootUse.APK_COPY, allowed("cp $src $dest").use)
        val splitDest =
            "/sdcard/Android/data/com.tripartitus.zerowipe/files/Backups/com.example.app/split_config.arm64_v8a.apk"
        assertEquals(RootUse.APK_COPY, allowed("cp $split $splitDest").use)
        allowed("cp /product/app/Chrome/Chrome.apk $dest")
        allowed("cp /system/priv-app/Settings/Settings.apk $dest")

        val bad = listOf(
            "cp /data/data/com.example.app/files/secret.db $dest",
            "cp /sdcard/Download/evil.apk $dest",
            "cp $src /sdcard/Download/base.apk",
            "cp $src /sdcard/Android/data/com.tripartitus.zerowipe/files/Backups/com.example.app/../../evil.apk",
            "cp $src /sdcard/Android/data/com.tripartitus.zerowipe/files/Backups/com.example.app/base.txt",
            "cp /data/app/../system/app/x.apk $dest",
            "cp $src",
            "cp $src $dest extra",
            "cp $src $dest; reboot",
            "cp $src /data/local/tmp/base.apk",
        )
        for (command in bad) refused(command)
    }

    @Test
    fun privateDnsWritesAllowOnlyDnsKeysAndHostnames() {
        assertEquals(
            RootUse.SETTINGS_READ,
            allowed("settings get global private_dns_mode").use,
        )
        assertEquals(
            RootUse.SETTINGS_READ,
            allowed("settings get global private_dns_specifier").use,
        )
        for (mode in listOf("opportunistic", "hostname", "off")) {
            assertEquals(
                RootUse.SETTINGS_WRITE,
                allowed("settings put global private_dns_mode $mode").use,
            )
        }
        assertEquals(
            RootUse.SETTINGS_WRITE,
            allowed("settings put global private_dns_specifier dns.nextdns.io").use,
        )
        assertEquals(
            RootUse.SETTINGS_WRITE,
            allowed("settings put global private_dns_specifier one.one.one.one").use,
        )
        val refusedCommands = listOf(
            "settings put global wifi_on 1",
            "settings put secure enabled_accessibility_services x",
            "settings put system screen_brightness 0",
            "settings delete global private_dns_mode",
            "settings put global private_dns_mode automatic",
            "settings put global private_dns_specifier localhost",
            "settings put global private_dns_specifier dns.example.com; reboot",
            "settings put global private_dns_specifier dns..example.com",
            "settings get secure lock_screen_lock_after_timeout",
            "settings get global lockscreen.disabled",
            "settings get vendor private_dns_mode",
        )
        for (command in refusedCommands) refused(command)
    }

    @Test
    fun chainedControlCommandsAreAlwaysRefused() {
        val commands = listOf(
            "pm suspend --user 0 com.example.app; reboot",
            "pm disable-user --user 0 com.example.app && id",
            "cmd connectivity get-chain3-enabled | sh",
            "appops get com.example.app CAMERA > /sdcard/x",
            "pm path com.example.app\$\nid",
            "pm grant com.example.app android.permission.CAMERA\nreboot",
        )
        for (command in commands) refused(command)
    }
}

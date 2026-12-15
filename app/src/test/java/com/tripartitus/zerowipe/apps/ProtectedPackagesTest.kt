package com.tripartitus.zerowipe.apps

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ProtectedPackagesTest {

    private val own = "com.tripartitus.zerowipe"

    @Test
    fun wordRulesProtectCorePackages() {
        val packages = listOf(
            "com.android.launcher3",
            "com.google.android.apps.nexuslauncher",
            "com.android.settings",
            "com.android.systemui",
            "com.google.android.gms",
            "com.android.vending",
            "com.android.telecom",
            "com.android.phone",
            "com.android.mms",
            "com.android.packageinstaller",
            "com.android.permissioncontroller",
        )
        for (packageName in packages) {
            assertNotNull(packageName, AppRules.protectedReason(packageName, own))
        }
    }

    @Test
    fun exactRulesProtectDialerSmsAndCoreProviders() {
        val packages = listOf(
            "com.google.android.dialer",
            "com.google.android.apps.messaging",
            "com.google.android.gsf",
            "com.android.providers.media",
        )
        for (packageName in packages) {
            assertNotNull(packageName, AppRules.protectedReason(packageName, own))
        }
    }

    @Test
    fun ownPackageIsProtected() {
        assertNotNull(AppRules.protectedReason(own, own))
    }

    @Test
    fun normalUserAppIsNotProtected() {
        assertNull(AppRules.protectedReason("com.example.notes", own))
    }
}

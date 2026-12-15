package com.tripartitus.zerowipe.protection

import com.tripartitus.zerowipe.protection.threat.ThreatLists
import com.tripartitus.zerowipe.protection.threat.ThreatMatch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RiskRulesTest {

    @Test
    fun cleanPlayStoreAppHasNoFindings() {
        val findings = RiskRules.evaluate(base())
        assertTrue(findings.isEmpty())
    }

    @Test
    fun sideloadedAccessibilityIsAlwaysHigh() {
        val findings = RiskRules.evaluate(
            base(installer = "com.android.packageinstaller", accessibility = true)
        )
        assertTrue(
            findings.any {
                it.severity == Severity.HIGH && it.title.contains("Sideloaded") &&
                    it.category == FindingCategory.SPYWARE
            }
        )
    }

    @Test
    fun accessibilityAndInternetIsHigh() {
        val findings = RiskRules.evaluate(base(accessibility = true, internet = true))
        assertTrue(
            findings.any {
                it.severity == Severity.HIGH && it.title == "Accessibility and internet"
            }
        )
    }

    @Test
    fun knownStoreIsNotSideloaded() {
        val findings = RiskRules.evaluate(base(installer = "com.android.vending"))
        assertFalse(findings.any { it.title == "Installed outside a known store" })
    }

    @Test
    fun debugSignatureIsMedium() {
        val findings = RiskRules.evaluate(base(debugSigned = true))
        assertTrue(
            findings.any {
                it.severity == Severity.MEDIUM && it.title == "Debug or test signature"
            }
        )
    }

    @Test
    fun smsAndInternetIsHighAndHasPermission() {
        val findings = RiskRules.evaluate(
            base(permissions = setOf("android.permission.INTERNET", "android.permission.SEND_SMS"))
        )
        val sms = findings.firstOrNull { it.title == "SMS and internet" }
        assertTrue(sms != null)
        assertTrue(sms!!.severity == Severity.HIGH)
        assertTrue(sms.permission == "android.permission.SEND_SMS")
    }

    @Test
    fun threatListMatchReportsListNameAndReasonAsRiskwareNotMalware() {
        val findings = RiskRules.evaluate(
            base(
                threatMatches = listOf(
                    ThreatMatch(
                        host = "login.evil-phish.com",
                        listedDomain = "evil-phish.com",
                        list = ThreatLists.CERT,
                    )
                )
            )
        )
        val finding = findings.firstOrNull {
            it.title == "Links to a listed phishing/scam domain"
        }
        assertTrue(finding != null)
        assertEquals(FindingCategory.RISKWARE, finding!!.category)
        assertTrue(finding.evidence.contains("CERT Polska: phishing domain"))
        assertTrue(finding.evidence.contains("evil-phish.com"))
        assertFalse(finding.title.contains("malware", ignoreCase = true))
        assertTrue(finding.evidence.contains("do not identify malware apps", ignoreCase = true) || finding.evidence.contains("not malware apps", ignoreCase = true))
    }

    @Test
    fun debugCertificateSubjectIsRecognised() {
        assertTrue(RiskRules.isDebugCert("CN=Android Debug, O=Android, C=US"))
        assertTrue(RiskRules.isDebugCert("CN=Test Key"))
        assertFalse(RiskRules.isDebugCert("CN=Some Release Key"))
    }

    private fun base(
        installer: String? = "com.android.vending",
        accessibility: Boolean = false,
        deviceAdmin: Boolean = false,
        notificationListener: Boolean = false,
        overlay: Boolean = false,
        internet: Boolean = true,
        debugSigned: Boolean = false,
        certChanged: Boolean = false,
        trackerSignatures: List<String> = emptyList(),
        firstInstallTime: Long = System.currentTimeMillis() - 30L * 24L * 60L * 60L * 1000L,
        knownPackage: Boolean = false,
        adwareDomain: String? = null,
        phishingDomain: String? = null,
        threatMatches: List<ThreatMatch> = emptyList(),
        permissions: Set<String> = setOf("android.permission.INTERNET"),
    ): AppSignals = AppSignals(
        packageName = "com.example.app",
        label = "Example",
        systemApp = false,
        installer = installer,
        permissions = permissions,
        accessibility = accessibility,
        deviceAdmin = deviceAdmin,
        notificationListener = notificationListener,
        overlay = overlay,
        internet = internet,
        debugSigned = debugSigned,
        certChanged = certChanged,
        trackerSignatures = trackerSignatures,
        firstInstallTime = firstInstallTime,
        knownPackage = knownPackage,
        adwareDomain = adwareDomain,
        phishingDomain = phishingDomain,
        apkPath = null,
        apkHash = null,
        certHash = null,
        threatMatches = threatMatches,
    )
}

package ai.kael.moblab.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiSecurityAuditorTest {
    @Test
    fun requiresAnExplicitPermissionConfirmation() {
        val result = WifiSecurityAuditor.audit(
            targetSsid = "OwnerRouter",
            observedSecurity = "WPA2-Personal",
            permissionConfirmed = false
        )

        assertFalse(result.authorized)
        assertTrue(result.findings.any { it.status == WifiAuditStatus.BLOCKED })
    }

    @Test
    fun refusesToAuditAnEmptyNetworkName() {
        val result = WifiSecurityAuditor.audit(
            targetSsid = " ",
            observedSecurity = "WPA2-Personal",
            permissionConfirmed = true
        )

        assertFalse(result.authorized)
        assertTrue(result.findings.any { it.status == WifiAuditStatus.BLOCKED })
    }

    @Test
    fun flagsAnOpenNetworkForImmediateReview() {
        val result = WifiSecurityAuditor.audit(
            targetSsid = "LabRouter",
            observedSecurity = "Open",
            permissionConfirmed = true
        )

        assertTrue(result.authorized)
        assertTrue(result.findings.any {
            it.title == "Encryption" && it.status == WifiAuditStatus.REVIEW
        })
    }

    @Test
    fun recognizesWpa3ButDoesNotPretendToVerifyWps() {
        val result = WifiSecurityAuditor.audit(
            targetSsid = "LabRouter",
            observedSecurity = "WPA3-Personal",
            permissionConfirmed = true
        )

        assertTrue(result.authorized)
        assertTrue(result.findings.any {
            it.title == "Encryption" && it.status == WifiAuditStatus.PASS
        })
        assertEquals(
            WifiAuditStatus.UNKNOWN,
            result.findings.first { it.title == "WPS configuration" }.status
        )
    }

    @Test
    fun labelsWpa2AsReviewRatherThanAutomaticallyVulnerable() {
        val result = WifiSecurityAuditor.audit(
            targetSsid = "LabRouter",
            observedSecurity = "WPA2-Personal/CCMP",
            permissionConfirmed = true
        )

        assertEquals(
            WifiAuditStatus.REVIEW,
            result.findings.first { it.title == "Encryption" }.status
        )
    }
}

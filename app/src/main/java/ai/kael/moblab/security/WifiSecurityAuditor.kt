package ai.kael.moblab.security

enum class WifiAuditStatus {
    PASS,
    REVIEW,
    UNKNOWN,
    BLOCKED
}

data class WifiAuditFinding(
    val title: String,
    val status: WifiAuditStatus,
    val detail: String
)

data class WifiSecurityAuditResult(
    val targetSsid: String,
    val authorized: Boolean,
    val findings: List<WifiAuditFinding>,
    val summary: String
)

/**
 * Evaluates only user-entered, observable Wi-Fi security information.
 * It does not connect to a target, guess credentials, capture handshakes,
 * probe router administration, or claim that hidden settings were verified.
 */
object WifiSecurityAuditor {
    fun audit(
        targetSsid: String,
        observedSecurity: String,
        permissionConfirmed: Boolean
    ): WifiSecurityAuditResult {
        val ssid = targetSsid.trim()
        if (!permissionConfirmed) {
            return WifiSecurityAuditResult(
                targetSsid = ssid,
                authorized = false,
                findings = listOf(
                    WifiAuditFinding(
                        title = "Authorization",
                        status = WifiAuditStatus.BLOCKED,
                        detail = "Confirm that you own this network or have explicit permission before starting."
                    )
                ),
                summary = "Audit not started: explicit permission is required."
            )
        }
        if (ssid.isBlank()) {
            return WifiSecurityAuditResult(
                targetSsid = "",
                authorized = false,
                findings = listOf(
                    WifiAuditFinding(
                        title = "Target network",
                        status = WifiAuditStatus.BLOCKED,
                        detail = "Enter the SSID of the network you are authorized to assess."
                    )
                ),
                summary = "Audit not started: a target network is required."
            )
        }

        val security = observedSecurity.trim().uppercase()
        val encryptionFinding = when {
            security.contains("WPA3") && !security.contains("WPA2") ->
                WifiAuditFinding(
                    "Encryption",
                    WifiAuditStatus.PASS,
                    "WPA3 was reported. Confirm the router is using WPA3-Personal with a strong unique passphrase."
                )
            security.contains("WPA2") ->
                WifiAuditFinding(
                    "Encryption",
                    WifiAuditStatus.REVIEW,
                    "WPA2 was reported. Use WPA2-AES/CCMP at minimum and consider WPA3-Personal when all devices support it."
                )
            security.contains("WEP") || security.contains("OPEN") || security == "NONE" ->
                WifiAuditFinding(
                    "Encryption",
                    WifiAuditStatus.REVIEW,
                    "Legacy or no Wi-Fi encryption was reported. Configure WPA2-AES/CCMP or WPA3-Personal."
                )
            else ->
                WifiAuditFinding(
                    "Encryption",
                    WifiAuditStatus.UNKNOWN,
                    "The encryption type is unknown. A nearby scan may not expose every router security setting."
                )
        }

        val findings = listOf(
            WifiAuditFinding(
                "Authorization",
                WifiAuditStatus.PASS,
                "You confirmed that you own this network or have explicit permission to assess it."
            ),
            encryptionFinding,
            WifiAuditFinding(
                "WPS configuration",
                WifiAuditStatus.UNKNOWN,
                "Android's normal Wi-Fi scan does not reveal whether WPS is enabled. Check this in the router settings."
            ),
            WifiAuditFinding(
                "Router administration",
                WifiAuditStatus.UNKNOWN,
                "Admin password, firmware, guest isolation, and management exposure cannot be verified without router-owner access."
            ),
            WifiAuditFinding(
                "Password resilience",
                WifiAuditStatus.UNKNOWN,
                "Not tested against the network. Use the separate offline passphrase checker with a password you are authorized to assess."
            )
        )
        val reviewCount = findings.count { it.status == WifiAuditStatus.REVIEW }
        val unknownCount = findings.count { it.status == WifiAuditStatus.UNKNOWN }
        val summary = when {
            reviewCount > 0 -> "$reviewCount item(s) need review; $unknownCount item(s) cannot be verified from this phone."
            unknownCount > 0 -> "No visible critical encryption issue was identified; $unknownCount item(s) still need owner-side verification."
            else -> "No review items were identified in the available information."
        }
        return WifiSecurityAuditResult(
            targetSsid = ssid,
            authorized = true,
            findings = findings,
            summary = summary
        )
    }
}

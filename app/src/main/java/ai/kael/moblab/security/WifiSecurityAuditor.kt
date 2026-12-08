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
        val hasWpa3 = "WPA3" in security || "SAE" in security
        val hasWpa2 = "WPA2" in security || "RSN" in security
        val hasWps = "[WPS]" in security || Regex("""\bWPS\b""").containsMatchIn(security)

        val encryptionFinding = when {
            hasWpa3 && hasWpa2 ->
                WifiAuditFinding(
                    "Encryption",
                    WifiAuditStatus.REVIEW,
                    "WPA2/WPA3 Transition mode detected. Legacy WPA2 clients remain exposed to downgrade/PMKID attacks; switch to WPA3-only where supported."
                )
            hasWpa3 ->
                WifiAuditFinding(
                    "Encryption",
                    WifiAuditStatus.PASS,
                    "WPA3 was reported. Confirm the router is using WPA3-Personal with a strong unique passphrase."
                )
            hasWpa2 ->
                WifiAuditFinding(
                    "Encryption",
                    WifiAuditStatus.REVIEW,
                    "WPA2 was reported. Use WPA2-AES/CCMP at minimum and consider WPA3-Personal when all devices support it."
                )
            "WEP" in security || "OPEN" in security || security == "NONE" ->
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

        val wpsFinding = if (hasWps) {
            WifiAuditFinding(
                "WPS configuration",
                WifiAuditStatus.REVIEW,
                "WPS capability flag was advertised in the AP scan capabilities. Disable WPS in router settings to prevent PIN brute-force attacks."
            )
        } else {
            WifiAuditFinding(
                "WPS configuration",
                WifiAuditStatus.UNKNOWN,
                "No [WPS] flag was present in the provided security string. Confirm WPS is disabled in router settings."
            )
        }

        val findings = listOf(
            WifiAuditFinding(
                "Authorization",
                WifiAuditStatus.PASS,
                "You confirmed that you own this network or have explicit permission to assess it."
            ),
            encryptionFinding,
            wpsFinding
        )
        val reviewCount = findings.count { it.status == WifiAuditStatus.REVIEW }
        val unknownCount = findings.count { it.status == WifiAuditStatus.UNKNOWN }
        val summary = when {
            reviewCount > 0 -> "$reviewCount item(s) need review; $unknownCount item(s) still require router-side verification."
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

package ai.kael.moblab.security

import ai.kael.moblab.model.WifiApItem

enum class EvilTwinSeverity {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
}

data class ApBaseline(
    val ssid: String,
    val knownBssids: Set<String>,
    val expectedSecurityRank: Int,
    val typicalMaxRssiDbm: Int? = null
)

data class EvilTwinAlert(
    val ssid: String,
    val bssids: List<String>,
    val severity: EvilTwinSeverity,
    val score: Int,
    val reasons: List<String>
)

object EvilTwinDetector {

    private val OUI_VENDORS = mapOf(
        "00:1A:2B" to "Ayecom",
        "00:1B:63" to "Apple",
        "00:25:9C" to "Cisco-Linksys",
        "04:D4:C4" to "ASUSTek",
        "14:CC:20" to "TP-Link",
        "18:E8:29" to "Ubiquiti",
        "28:C6:8E" to "Netgear",
        "3C:37:86" to "Netgear",
        "50:C7:BF" to "TP-Link",
        "68:FF:7B" to "TP-Link",
        "74:DA:38" to "Edimax",
        "84:16:F9" to "TP-Link",
        "B0:BE:76" to "TP-Link",
        "C8:3A:35" to "Tenda",
        "D8:0D:17" to "TP-Link",
        "DC:A6:32" to "RaspberryPi",
        "E4:5F:01" to "RaspberryPi",
        "F4:F2:6D" to "TP-Link"
    )

    fun securityRank(securitySummary: String): Int {
        val u = securitySummary.uppercase()
        return when {
            "WPA3" in u || "SAE" in u -> 4
            "WPA2" in u || "RSN" in u -> 3
            "WPA" in u -> 2
            "WEP" in u -> 1
            else -> 0
        }
    }

    fun ouiOf(bssid: String): String =
        bssid.uppercase().trim().split(':').take(3).joinToString(":")

    fun vendorOf(bssid: String): String {
        val oui = ouiOf(bssid)
        return OUI_VENDORS[oui] ?: "OUI-$oui"
    }

    fun analyze(
        nearbyAps: List<WifiApItem>,
        baselines: Map<String, ApBaseline> = emptyMap()
    ): List<EvilTwinAlert> {
        val bySsid = nearbyAps
            .filter { it.ssid.isNotBlank() && it.ssid != "<Hidden SSID>" }
            .groupBy { it.ssid }

        val alerts = mutableListOf<EvilTwinAlert>()
        for ((ssid, aps) in bySsid) {
            val distinctAps = aps.distinctBy { it.bssid.uppercase() }
            val baseline = baselines[ssid]
            if (distinctAps.size <= 1 && baseline == null) continue

            var score = 0
            val reasons = mutableListOf<String>()

            if (distinctAps.size > 1) {
                val vendors = distinctAps.map { vendorOf(it.bssid) }.distinct()
                if (vendors.size > 1) {
                    score += 35
                    reasons += "OUI vendor mismatch across BSSIDs (${vendors.joinToString(" vs ")})"
                }
                val ranks = distinctAps.map { securityRank(it.securitySummary) }
                if (ranks.max() - ranks.min() >= 2) {
                    score += 45
                    reasons += "Security mismatch on same SSID (${distinctAps.joinToString(" vs ") { it.securitySummary }})"
                }
            }

            if (baseline != null) {
                for (ap in distinctAps) {
                    val normBssid = ap.bssid.uppercase()
                    val rank = securityRank(ap.securitySummary)
                    if (rank < baseline.expectedSecurityRank) {
                        score += 50
                        reasons += "Security downgrade on $normBssid (${ap.securitySummary}, expected rank >= ${baseline.expectedSecurityRank})"
                    }
                    if (normBssid !in baseline.knownBssids.map { it.uppercase() }) {
                        val strongerThanBaseline = baseline.typicalMaxRssiDbm != null &&
                            ap.rssiDbm >= baseline.typicalMaxRssiDbm + 10
                        if (strongerThanBaseline) {
                            score += 40
                            reasons += "New BSSID $normBssid with stronger RSSI (${ap.rssiDbm} dBm vs baseline ${baseline.typicalMaxRssiDbm} dBm)"
                        } else {
                            score += 15
                            reasons += "Unseen BSSID $normBssid for known SSID"
                        }
                    }
                }
            }

            if (score > 0 && reasons.isNotEmpty()) {
                val clamped = score.coerceIn(0, 100)
                val severity = when {
                    clamped >= 80 -> EvilTwinSeverity.CRITICAL
                    clamped >= 55 -> EvilTwinSeverity.HIGH
                    clamped >= 30 -> EvilTwinSeverity.MEDIUM
                    else -> EvilTwinSeverity.LOW
                }
                alerts += EvilTwinAlert(
                    ssid = ssid,
                    bssids = distinctAps.map { it.bssid.uppercase() },
                    severity = severity,
                    score = clamped,
                    reasons = reasons.distinct()
                )
            }
        }
        return alerts.sortedByDescending { it.score }
    }

    fun formatCompact(alerts: List<EvilTwinAlert>): String {
        if (alerts.isEmpty()) return "no evil-twin anomalies detected"
        return alerts.joinToString("\n") { a ->
            "${a.severity} score=${a.score} ssid=${a.ssid} bssids=${a.bssids.joinToString(",")} :: ${a.reasons.joinToString("; ")}"
        }
    }
}

package ai.kael.moblab.security

import ai.kael.moblab.model.WifiApItem
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EvilTwinDetectorTest {

    private fun ap(ssid: String, bssid: String, rssi: Int, sec: String) = WifiApItem(
        ssid = ssid,
        bssid = bssid,
        rssiDbm = rssi,
        frequencyMhz = 2437,
        bandLabel = "2.4 GHz",
        channelNumber = 6,
        securitySummary = sec,
        channelWidthMhz = 20
    )

    @Test
    fun flagsOuiMismatchAndSecurityDowngradeAsCritical() {
        val aps = listOf(
            ap("CorpWiFi", "14:CC:20:AA:BB:01", -68, "WPA2-PSK"),
            ap("CorpWiFi", "DC:A6:32:11:22:33", -42, "OPEN")
        )
        val alerts = EvilTwinDetector.analyze(aps)
        assertEquals(1, alerts.size)
        assertEquals(EvilTwinSeverity.CRITICAL, alerts[0].severity)
        assertTrue(alerts[0].score >= 80)
    }

    @Test
    fun flagsNewBssidWithStrongerRssiAgainstBaseline() {
        val baseline = mapOf(
            "HomeNet" to ApBaseline(
                ssid = "HomeNet",
                knownBssids = setOf("14:CC:20:AA:BB:01"),
                expectedSecurityRank = 3,
                typicalMaxRssiDbm = -65
            )
        )
        val aps = listOf(
            ap("HomeNet", "14:CC:20:AA:BB:01", -66, "WPA2-PSK"),
            ap("HomeNet", "DC:A6:32:99:88:77", -45, "OPEN")
        )
        val alerts = EvilTwinDetector.analyze(aps, baseline)
        assertEquals(1, alerts.size)
        assertEquals(EvilTwinSeverity.CRITICAL, alerts[0].severity)
        assertTrue(alerts[0].reasons.any { "stronger RSSI" in it })
        assertTrue(alerts[0].reasons.any { "Security downgrade" in it })
    }

    @Test
    fun returnsEmptyWhenSingleNormalApMatchesBaseline() {
        val baseline = mapOf(
            "HomeNet" to ApBaseline("HomeNet", setOf("14:CC:20:AA:BB:01"), 3, -60)
        )
        val alerts = EvilTwinDetector.analyze(
            listOf(ap("HomeNet", "14:CC:20:AA:BB:01", -62, "WPA2-PSK")),
            baseline
        )
        assertTrue(alerts.isEmpty())
    }
}

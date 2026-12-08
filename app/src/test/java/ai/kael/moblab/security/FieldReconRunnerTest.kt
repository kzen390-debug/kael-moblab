package ai.kael.moblab.security

import ai.kael.moblab.model.WifiApItem
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class FieldReconRunnerTest {

    private fun sampleAp(ssid: String, bssid: String, rssi: Int, sec: String) = WifiApItem(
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
    fun runPortScanRejectsInvalidHostAndEmptyPortSpec() = runBlocking {
        val badHost = FieldReconRunner.runPortScan(host = "not a host!", ports = "80")
        assertTrue(badHost is FieldReconOutcome.Unavailable)
        assertEquals(
            "Unavailable: enter a valid IPv4 host.",
            (badHost as FieldReconOutcome.Unavailable).uiMessage
        )

        val badPorts = FieldReconRunner.runPortScan(
            host = "192.168.1.1",
            ports = "bad",
            scanFn = { _, _, _ -> "no valid ports in spec" }
        )
        assertTrue(badPorts is FieldReconOutcome.Unavailable)
        assertEquals(
            "Unavailable: no valid ports in specification.",
            (badPorts as FieldReconOutcome.Unavailable).uiMessage
        )
    }

    @Test
    fun runPortScanProducesMediumFindingOnOpenPortsAndTruncatesAtCap() = runBlocking {
        val raw = "192.168.1.1 80 open http HTTP/1.1 200 OK\n192.168.1.1 443 open https TLS subj=CN=gw"
        val res = FieldReconRunner.runPortScan(
            host = "192.168.1.1",
            ports = "80,443",
            scanFn = { _, _, _ -> raw },
            nowMs = { 1_700_000_000_000L }
        )
        assertTrue(res is FieldReconOutcome.Ok)
        val ok = res as FieldReconOutcome.Ok
        assertEquals("PORT_SCAN", ok.finding.category)
        assertEquals("MEDIUM", ok.finding.severity)
        assertEquals("2 open port(s) on 192.168.1.1", ok.finding.summary)
        assertEquals(raw, ok.finding.rawOutput)

        val huge = FieldReconRunner.runPortScan(
            host = "192.168.1.1",
            ports = "80",
            scanFn = { _, _, _ -> "x".repeat(FieldReconRunner.MAX_OUTPUT_CHARS + 500) }
        ) as FieldReconOutcome.Ok
        assertEquals(FieldReconRunner.MAX_OUTPUT_CHARS, huge.rawOutput.length)
    }

    @Test
    fun runPortScanReturnsUnavailableOnTimeout() = runBlocking {
        val res = FieldReconRunner.runPortScan(
            host = "192.168.1.1",
            ports = "80",
            timeoutMs = 50L,
            scanFn = { _, _, _ ->
                delay(500L)
                "192.168.1.1 80 open http"
            }
        )
        assertTrue(res is FieldReconOutcome.Unavailable)
        assertEquals(
            "Unavailable: port scan timed out after 50ms.",
            (res as FieldReconOutcome.Unavailable).uiMessage
        )
    }

    @Test
    fun runEvilTwinReturnsUnavailableWhenScanListEmptyAndCriticalOnSpoof() = runBlocking {
        val empty = FieldReconRunner.runEvilTwin(emptyList())
        assertTrue(empty is FieldReconOutcome.Unavailable)
        assertEquals(
            "Unavailable: no nearby Wi-Fi scan results available. Run Scan nearby Wi-Fi first.",
            (empty as FieldReconOutcome.Unavailable).uiMessage
        )

        val aps = listOf(
            sampleAp("CorpWiFi", "14:CC:20:AA:BB:01", -68, "WPA2-PSK"),
            sampleAp("CorpWiFi", "DC:A6:32:11:22:33", -42, "OPEN")
        )
        val res = FieldReconRunner.runEvilTwin(aps)
        assertTrue(res is FieldReconOutcome.Ok)
        val ok = res as FieldReconOutcome.Ok
        assertEquals("EVIL_TWIN", ok.finding.category)
        assertEquals("CRITICAL", ok.finding.severity)
        assertTrue(ok.rawOutput.contains("CRITICAL"))
    }

    @Test
    fun exportReportRejectsEmptyFindingsAndWritesBothFiles() = runBlocking {
        val dir = File(System.getProperty("java.io.tmpdir"), "kael-recon-test-${System.nanoTime()}")
        try {
            val empty = FieldReconRunner.exportReport(dir, "Audit", emptyList())
            assertTrue(empty is FieldReconOutcome.Unavailable)
            assertEquals(
                "Unavailable: run at least one recon check before exporting a report.",
                (empty as FieldReconOutcome.Unavailable).uiMessage
            )

            val finding = SecurityFinding(
                id = "F-1",
                title = "Open Port",
                severity = "MEDIUM",
                category = "PORT_SCAN",
                summary = "1 open port(s) on 192.168.1.1",
                rawOutput = "192.168.1.1 80 open http",
                timestampMs = 1_700_000_000_000L
            )
            val written = FieldReconRunner.exportReport(dir, "Audit", listOf(finding), nowMs = { 1_700_000_000_000L })
            assertTrue(written is FieldReconOutcome.ReportWritten)
            val rw = (written as FieldReconOutcome.ReportWritten).report
            assertTrue(rw.jsonFile.exists() && rw.jsonFile.length() > 0L)
            assertTrue(rw.htmlFile.exists() && rw.htmlFile.length() > 0L)
            assertTrue(rw.jsonFile.readText().contains("192.168.1.1 80 open http"))
        } finally {
            dir.deleteRecursively()
        }
    }
}

package ai.kael.moblab.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class WifiPmkidAuditorTest {
    private val validCaptureLine =
        "WPA*01*7defd3495fa7665c25b0bd993e47031b*001122334455*66778899aabb*4b41454c2d4c4142***"

    @Test
    fun parsesValidHc22000PmkidRecord() {
        val capture = WifiPmkidAuditor.parseCaptureLine(validCaptureLine)
        assertNotNull(capture)
        assertEquals("KAEL-LAB", capture!!.ssidText)
        assertEquals("00:11:22:33:44:55", capture.accessPointMac)
        assertEquals("66:77:88:99:AA:BB", capture.clientMac)
    }

    @Test
    fun rejectsUnsupportedAndMalformedCaptureRecords() {
        assertNull(WifiPmkidAuditor.parseCaptureLine("WPA*02*not-a-pmkid"))
        assertNull(WifiPmkidAuditor.parseCaptureLine("not-a-hash"))
        assertNull(WifiPmkidAuditor.parseCaptureLine("WPA*01*1234*001122334455*66778899aabb*4b41454c2d4c4142***"))
    }

    @Test
    fun derivesKnownPmkidForWpa2Passphrase() {
        val capture = WifiPmkidAuditor.parseCaptureLine(validCaptureLine)!!
        val calculated = WifiPmkidAuditor.derivePmkid("TestPass123!", capture)
        assertArrayEquals(hexToBytes("7defd3495fa7665c25b0bd993e47031b"), calculated)
    }

    @Test
    fun findsMatchingPassphraseInOfflineWordlist() {
        val capture = WifiPmkidAuditor.parseCaptureLine(validCaptureLine)!!
        val result = WifiPmkidAuditor.audit(
            capture = capture,
            candidates = sequenceOf("password123", "wrong-passphrase", "TestPass123!")
        )
        assertEquals(WifiPmkidAuditStatus.MATCH_FOUND, result.status)
        assertEquals("TestPass123!", result.recoveredPassphrase)
        assertEquals(3, result.testedCandidates)
    }

    @Test
    fun returnsNoMatchWhenWordlistDoesNotContainPassphrase() {
        val capture = WifiPmkidAuditor.parseCaptureLine(validCaptureLine)!!
        val result = WifiPmkidAuditor.audit(
            capture = capture,
            candidates = sequenceOf("password123", "wrong-passphrase")
        )
        assertEquals(WifiPmkidAuditStatus.NO_MATCH, result.status)
        assertNull(result.recoveredPassphrase)
        assertEquals(2, result.testedCandidates)
    }

    @Test
    fun skipsCandidatesOutsideWpaPersonalLengthRange() {
        val capture = WifiPmkidAuditor.parseCaptureLine(validCaptureLine)!!
        val result = WifiPmkidAuditor.audit(
            capture = capture,
            candidates = sequenceOf("short", "x".repeat(64), "TestPass123!")
        )
        assertEquals(WifiPmkidAuditStatus.MATCH_FOUND, result.status)
        assertEquals(2, result.skippedCandidates)
        assertEquals(1, result.testedCandidates)
    }

    @Test
    fun stopsAtConfiguredCandidateLimit() {
        val capture = WifiPmkidAuditor.parseCaptureLine(validCaptureLine)!!
        val result = WifiPmkidAuditor.audit(
            capture = capture,
            candidates = sequenceOf("password123", "wrong-passphrase", "TestPass123!"),
            maxCandidates = 2
        )
        assertEquals(WifiPmkidAuditStatus.CANDIDATE_LIMIT_REACHED, result.status)
        assertEquals(2, result.testedCandidates)
        assertNull(result.recoveredPassphrase)
    }

    @Test
    fun stopsWhenCancellationIsRequested() {
        val capture = WifiPmkidAuditor.parseCaptureLine(validCaptureLine)!!
        val result = WifiPmkidAuditor.audit(
            capture = capture,
            candidates = sequenceOf("password123", "wrong-passphrase"),
            isCancelled = { true }
        )
        assertEquals(WifiPmkidAuditStatus.CANCELLED, result.status)
        assertEquals(0, result.testedCandidates)
    }

    @Test
    fun reportsProgressForLongWordlists() {
        val capture = WifiPmkidAuditor.parseCaptureLine(validCaptureLine)!!
        var latestProgress = 0
        WifiPmkidAuditor.audit(
            capture = capture,
            candidates = sequenceOf("wrong-password"),
            onProgress = { latestProgress = it }
        )
        assertEquals(1, latestProgress)
    }


    @Test
    fun parsesMultipleSupportedPmkidRecordsInFileOrder() {
        val secondRecord = validCaptureLine
            .replace("001122334455", "AABBCCDDEEFF")
            .replace("4b41454c2d4c4142", "4b41454c2d4c414232")

        val captures = WifiPmkidAuditor.parseCaptureLines(
            sequenceOf(validCaptureLine, "not-a-record", secondRecord)
        )

        assertEquals(2, captures.size)
        assertEquals("KAEL-LAB", captures[0].ssidText)
        assertEquals("00:11:22:33:44:55", captures[0].accessPointMac)
        assertEquals("KAEL-LAB2", captures[1].ssidText)
        assertEquals("AA:BB:CC:DD:EE:FF", captures[1].accessPointMac)
    }

    @Test
    fun ignoresUnsupportedEapolAndMalformedLinesWhenParsingCaptureFile() {
        val captures = WifiPmkidAuditor.parseCaptureLines(
            sequenceOf("WPA*02*unsupported", "bad", validCaptureLine, "WPA*01*broken")
        )

        assertEquals(1, captures.size)
        assertEquals("KAEL-LAB", captures.single().ssidText)
    }

    @Test
    fun stopsParsingAfterConfiguredRecordLimit() {
        val secondRecord = validCaptureLine.replace("001122334455", "AABBCCDDEEFF")
        val captures = WifiPmkidAuditor.parseCaptureLines(
            sequenceOf(validCaptureLine, secondRecord, validCaptureLine),
            maxRecords = 1
        )

        assertEquals(1, captures.size)
        assertEquals("00:11:22:33:44:55", captures.single().accessPointMac)
    }

    private fun hexToBytes(value: String): ByteArray =
        value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}


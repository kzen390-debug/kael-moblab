package ai.kael.moblab.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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


    private val validWpa02Sha1 = "WPA*02*37accd9d66b1e41e3897c30ac9893c27*001122334455*66778899aabb*4b41454c2d4c4142*11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff*0203005f02010a00000000000000000000ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211000000000000000000000000000000000000000000000000000000000000000037accd9d66b1e41e3897c30ac9893c270000*00"
    private val validWpa02Md5 = "WPA*02*c7b61457a3483f3bf292daf469f92aad*001122334455*66778899aabb*4b41454c2d4c4142*11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff*0203005f02010900000000000000000000ffeeddccbbaa00998877665544332211ffeeddccbbaa009988776655443322110000000000000000000000000000000000000000000000000000000000000000c7b61457a3483f3bf292daf469f92aad0000*02"

    @Test
    fun parsesAndCracksKnownVectorWpa02Pair00() = kotlinx.coroutines.runBlocking {
        val parsed = WifiPmkidAuditor.parseWpa02Line(validWpa02Sha1)
        assertTrue(parsed is Wpa02Parse.Ok)
        val rec = (parsed as Wpa02Parse.Ok).record
        assertEquals(0, rec.messagePair)
        assertEquals("HmacSHA1", rec.algorithm)

        val ok = WifiPmkidAuditor.auditWpa02(rec, sequenceOf("wrongpass", "TestPass123!"))
        assertEquals(WifiPmkidAuditStatus.MATCH_FOUND, ok.status)
        assertEquals("TestPass123!", ok.recoveredPassphrase)

        val fail = WifiPmkidAuditor.auditWpa02(rec, sequenceOf("wrongpass"))
        assertEquals(WifiPmkidAuditStatus.NO_MATCH, fail.status)
    }

    @Test
    fun parsesAndCracksKdv1HmacMd5AndStripsFlagBits() = kotlinx.coroutines.runBlocking {
        val flagged = validWpa02Md5.dropLast(2) + "82"
        val parsed = WifiPmkidAuditor.parseWpa02Line(flagged)
        assertTrue(parsed is Wpa02Parse.Ok)
        val rec = (parsed as Wpa02Parse.Ok).record
        assertEquals(2, rec.messagePair)
        assertEquals("HmacMD5", rec.algorithm)

        val ok = WifiPmkidAuditor.auditWpa02(rec, sequenceOf("TestPass123!"))
        assertEquals(WifiPmkidAuditStatus.MATCH_FOUND, ok.status)
    }

    @Test
    fun rejectsM4ZeroedNonceKdv3TruncatedEapolAndWpa3Sae() {
        val fields = validWpa02Sha1.split('*').toMutableList()
        val eapolBytes = hexToBytes(fields[7])
        for (i in 17 until 49) eapolBytes[i] = 0
        fields[7] = eapolBytes.joinToString("") { "%02x".format(it) }
        fields[8] = "01"
        val zeroM4 = WifiPmkidAuditor.parseWpa02Line(fields.joinToString("*"))
        assertTrue(zeroM4 is Wpa02Parse.Bad && zeroM4.reason == Wpa02Reject.M4_NONCE_ZEROED)

        val kdv3Fields = validWpa02Sha1.split('*').toMutableList()
        val kdv3Bytes = hexToBytes(kdv3Fields[7])
        kdv3Bytes[6] = 0x0B.toByte()
        kdv3Fields[7] = kdv3Bytes.joinToString("") { "%02x".format(it) }
        val kdv3 = WifiPmkidAuditor.parseWpa02Line(kdv3Fields.joinToString("*"))
        assertTrue(kdv3 is Wpa02Parse.Bad && kdv3.reason == Wpa02Reject.UNSUPPORTED_KDV)

        val truncFields = validWpa02Sha1.split('*').toMutableList()
        truncFields[7] = truncFields[7].dropLast(2)
        val trunc = WifiPmkidAuditor.parseWpa02Line(truncFields.joinToString("*"))
        assertTrue(trunc is Wpa02Parse.Bad && trunc.reason == Wpa02Reject.BAD_SHAPE)

        val v1Fields = validWpa02Sha1.split('*').toMutableList()
        v1Fields[7] = "01" + v1Fields[7].drop(2)
        assertTrue(WifiPmkidAuditor.parseWpa02Line(v1Fields.joinToString("*")) is Wpa02Parse.Ok)

        val sae = WifiPmkidAuditor.parseWpa02Line("WPA*03*sae-capture")
        assertTrue(sae is Wpa02Parse.Bad && sae.reason == Wpa02Reject.WPA3_SAE_UNSUPPORTED)
    }

    @Test
    fun wpa02RecordsWithIdenticalBytesAreEqual() {
        val a = (WifiPmkidAuditor.parseWpa02Line(validWpa02Sha1) as Wpa02Parse.Ok).record
        val b = (WifiPmkidAuditor.parseWpa02Line(validWpa02Sha1) as Wpa02Parse.Ok).record
        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())
    }

    private fun hexToBytes(value: String): ByteArray =
        value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}


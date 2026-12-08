package ai.kael.moblab.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsIntelTest {

    @Test
    fun buildsValidEdns0DnsQueryPacket() {
        val pkt = DnsIntel.buildQueryPacket("example.com", DnsIntel.TYPE_A, txId = 0x1234)
        assertEquals(0x12.toByte(), pkt[0])
        assertEquals(0x34.toByte(), pkt[1])
        assertEquals(0x01.toByte(), pkt[2])
        assertEquals(0x20.toByte(), pkt[3])
        assertEquals(0x01.toByte(), pkt[11])
    }

    @Test
    fun parsesDnsResponseWithAdBitAndARecord() {
        val raw = byteArrayOf(
            0x12, 0x34, 0x81.toByte(), 0xA0.toByte(), 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x01, 'a'.code.toByte(), 0x01, 'b'.code.toByte(), 0x00, 0x00, 0x01, 0x00, 0x01,
            0xC0.toByte(), 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
            93, 184.toByte(), 216.toByte(), 34
        )
        val parsed = DnsIntel.parseResponsePacket(raw, raw.size, rttMs = 18L)
        assertNotNull(parsed)
        assertEquals(0, parsed!!.rcode)
        assertTrue(parsed.adFlag)
        assertEquals(1, parsed.answers.size)
        assertEquals("93.184.216.34", parsed.answers[0].value)
        assertEquals(60L, parsed.answers[0].ttl)
    }
}

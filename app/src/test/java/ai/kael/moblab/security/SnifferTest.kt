package ai.kael.moblab.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress

class SnifferTest {

    @Test
    fun parsesRfc6066TlsClientHelloSni() {
        val host = "api.github.com".toByteArray(Charsets.US_ASCII)
        val out = ByteArrayOutputStream()
        // 5-byte TLS record header (0x16 Handshake, TLS 1.2)
        out.write(byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x00))
        // 4-byte Handshake header (0x01 ClientHello) + 2-byte version + 32-byte random = 38 bytes
        out.write(0x01)
        out.write(ByteArray(37))
        // Session ID len=0, Cipher Suites len=2 (0x1301), Compression len=1 (0x00)
        out.write(byteArrayOf(0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00))
        // Extensions: SNI (0x0000)
        val sniEntryLen = 3 + host.size
        val sniExtLen = 2 + sniEntryLen
        val totalExtLen = 4 + sniExtLen
        out.write(byteArrayOf(((totalExtLen ushr 8) and 0xFF).toByte(), (totalExtLen and 0xFF).toByte()))
        out.write(byteArrayOf(0x00, 0x00, ((sniExtLen ushr 8) and 0xFF).toByte(), (sniExtLen and 0xFF).toByte()))
        out.write(byteArrayOf(((sniEntryLen ushr 8) and 0xFF).toByte(), (sniEntryLen and 0xFF).toByte()))
        out.write(0x00) // host_name type
        out.write(byteArrayOf(((host.size ushr 8) and 0xFF).toByte(), (host.size and 0xFF).toByte()))
        out.write(host)

        val buf = out.toByteArray()
        assertEquals("api.github.com", Sniffer.parseTlsSni(buf, 0, buf.size))
    }

    @Test
    fun rejectsNonHandshakeAndNullConnectivityManager() {
        assertNull(Sniffer.parseTlsSni(ByteArray(64), 0, 64))
        assertEquals(
            -1,
            Sniffer.resolveOwnerUid(null, 6, InetSocketAddress("10.0.0.1", 12345), InetSocketAddress("1.1.1.1", 443))
        )
    }
}

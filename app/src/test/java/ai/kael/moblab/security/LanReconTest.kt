package ai.kael.moblab.security

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LanReconTest {

    @Test
    fun parsesPortsWithRangesAndDeduplication() {
        val ports = LanRecon.parsePorts("22, 80, 8000-8002, 22, 99999, -1, bad")
        assertEquals(listOf(22, 80, 8000, 8001, 8002), ports)
    }

    @Test
    fun enforcesMaxPortCeiling() {
        val ports = LanRecon.parsePorts("1-65535")
        assertEquals(LanRecon.MAX_PORTS, ports.size)
        assertEquals(1, ports.first())
        assertEquals(LanRecon.MAX_PORTS, ports.last())
    }

    @Test
    fun matchesSmtpBeforeFtpOn220Banner() {
        assertEquals("smtp", LanRecon.guessService(25, "220 mail.local ESMTP Postfix"))
        assertEquals("ftp", LanRecon.guessService(21, "220 (vsFTPd 3.0.5)"))
        assertEquals("ssh", LanRecon.guessService(2222, "SSH-2.0-OpenSSH_9.6"))
        assertEquals("https", LanRecon.guessService(443, ""))
    }

    @Test
    fun scanPortsRespectsOverallTimeoutOnBlackholedHost() = runBlocking {
        // 192.0.2.1 is TEST-NET-1 (RFC 5737)
        val out = LanRecon.scanPorts(
            host = "192.0.2.1",
            ports = "80,443,22",
            overallTimeoutMs = 100L
        )
        assertTrue(out.startsWith("TIMEOUT after") || out == "no open ports")
    }
}

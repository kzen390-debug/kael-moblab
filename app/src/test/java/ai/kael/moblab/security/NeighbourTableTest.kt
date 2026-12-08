package ai.kael.moblab.security

import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class NeighbourTableTest {

    @Test
    fun parsesProcNetArpIgnoringIncompleteFlagsColumn() {
        val lines = listOf(
            "IP address       HW type     Flags       HW address            Mask     Device",
            "192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0",
            "192.168.1.2      0x1         0x0         11:22:33:44:55:66     *        wlan0",
            "192.168.1.3      0x1         0x2         00:00:00:00:00:00     *        wlan0"
        )
        val parsed = NeighbourTable.parseProcLines(lines)
        assertEquals(2, parsed.size)
        assertEquals("192.168.1.1", parsed[0].ip)
        assertEquals("aa:bb:cc:dd:ee:ff", parsed[0].mac)
        assertEquals("192.168.1.3", parsed[1].ip)
        assertEquals(null, parsed[1].mac)
    }

    @Test
    fun watchdogKillsProcessThatNeverClosesStdout() = runBlocking {
        val destroyed = AtomicBoolean(false)
        val fake = object : Process() {
            override fun getInputStream(): InputStream = object : InputStream() {
                override fun read(): Int {
                    while (!destroyed.get()) {
                        runCatching { Thread.sleep(20) }
                    }
                    return -1
                }
            }
            override fun getOutputStream() = ByteArrayOutputStream()
            override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
            override fun waitFor() = 0
            override fun waitFor(timeout: Long, unit: TimeUnit) = destroyed.get()
            override fun exitValue() = if (destroyed.get()) 137 else 0
            override fun destroy() = Unit
            override fun destroyForcibly(): Process {
                destroyed.set(true)
                return this
            }
            override fun isAlive() = !destroyed.get()
        }

        val result = withTimeout(2_000) {
            NeighbourTable.fromIpNeigh(timeoutMs = 200L) { fake }
        }
        assertTrue(destroyed.get())
        assertTrue(result.isEmpty())
    }
}

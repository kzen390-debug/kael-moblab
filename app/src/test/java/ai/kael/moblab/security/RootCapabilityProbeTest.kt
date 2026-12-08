package ai.kael.moblab.security

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class RootCapabilityProbeTest {

    private fun simpleProcess(stdout: String = "", exit: Int = 0, onDestroy: () -> Unit = {}): Process =
        object : Process() {
            override fun getInputStream(): InputStream = ByteArrayInputStream(stdout.toByteArray())
            override fun getOutputStream() = ByteArrayOutputStream()
            override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
            override fun waitFor() = exit
            override fun waitFor(timeout: Long, unit: TimeUnit) = true
            override fun exitValue() = exit
            override fun destroy() = onDestroy()
            override fun destroyForcibly(): Process { onDestroy(); return this }
            override fun isAlive() = false
        }

    @Test
    fun probeDistinguishesSuBinaryMissingFromPipeErrorAndDenied() = runBlocking {
        val missing = RootCapabilityProbe.probe { _, _ -> throw SuBinaryMissing(IOException("ENOENT")) }
        assertTrue(missing is RootStatus.Unrooted && "no su binary" in missing.reason)

        val pipe = RootCapabilityProbe.probe { _, _ -> throw IOException("broken pipe") }
        assertTrue(pipe is RootStatus.Unrooted && "no su binary" !in pipe.reason)

        val denied = RootCapabilityProbe.probe { _, _ -> RootCapabilityProbe.CmdOutcome(1, "", false) }
        assertTrue(denied is RootStatus.Unrooted && "denied" in denied.reason)
    }

    @Test
    fun probeDetectsRootedPartialAndRootedReady() = runBlocking {
        val partial = RootCapabilityProbe.probe { cmd, _ ->
            when {
                cmd == "id" -> RootCapabilityProbe.CmdOutcome(0, "uid=0(root)", false)
                "iw" in cmd -> RootCapabilityProbe.CmdOutcome(0, "/system/bin/iw", false)
                else -> RootCapabilityProbe.CmdOutcome(1, "", false)
            }
        }
        assertTrue(partial is RootStatus.RootedPartial)
        val p = partial as RootStatus.RootedPartial
        assertEquals(setOf("iw"), p.availableBinaries)
        assertEquals(setOf("tcpdump"), p.missingBinaries)

        val ready = RootCapabilityProbe.probe { cmd, _ ->
            if (cmd == "id") RootCapabilityProbe.CmdOutcome(0, "uid=0(root)", false)
            else RootCapabilityProbe.CmdOutcome(0, "/system/bin/ok", false)
        }
        assertTrue(ready is RootStatus.RootedReady)
    }

    @Test
    fun probeCachedRespectsTtlAndInvalidate() = runBlocking {
        RootCapabilityProbe.invalidate()
        var calls = 0
        val exec: suspend (String, Long) -> RootCapabilityProbe.CmdOutcome = { _, _ ->
            calls++
            RootCapabilityProbe.CmdOutcome(1, "", false)
        }
        RootCapabilityProbe.probeCached(exec = exec)
        RootCapabilityProbe.probeCached(exec = exec)
        assertEquals(1, calls)
        RootCapabilityProbe.invalidate()
        RootCapabilityProbe.probeCached(exec = exec)
        assertEquals(2, calls)
    }

    @Test
    fun scanWifiIwSurfacesEbusyAndRejectsUnsafeIface() = runBlocking {
        val bad = RootCapabilityProbe.scanWifiIw("wlan0; reboot", status = RootStatus.RootedReady(setOf("iw", "tcpdump")))
        assertTrue(bad is RootExecResult.FallbackToUnrooted)

        val busy = RootCapabilityProbe.scanWifiIw(
            iface = "wlan0",
            status = RootStatus.RootedReady(setOf("iw", "tcpdump"))
        ) { _, _ -> RootCapabilityProbe.CmdOutcome(1, "command failed: Device or resource busy (-16)", false) }
        assertTrue(busy is RootExecResult.FallbackToUnrooted && "busy" in busy.reason)
    }

    @Test
    fun isPcapRejects24ByteEmptyPcapAnd27BytePcapng() {
        val dir = File(System.getProperty("java.io.tmpdir"), "kael-pcap-test-${System.nanoTime()}").apply { mkdirs() }
        try {
            val pcap24 = File(dir, "empty.pcap").apply {
                writeBytes(byteArrayOf(0xD4.toByte(), 0xC3.toByte(), 0xB2.toByte(), 0xA1.toByte()) + ByteArray(20))
            }
            assertFalse(RootCapabilityProbe.isPcap(pcap24))

            val pcap40 = File(dir, "ok.pcap").apply {
                writeBytes(byteArrayOf(0xD4.toByte(), 0xC3.toByte(), 0xB2.toByte(), 0xA1.toByte()) + ByteArray(36))
            }
            assertTrue(RootCapabilityProbe.isPcap(pcap40))

            val pcapng27 = File(dir, "short.pcapng").apply {
                writeBytes(byteArrayOf(0x0A, 0x0D, 0x0D, 0x0A) + ByteArray(23))
            }
            assertFalse(RootCapabilityProbe.isPcap(pcapng27))

            val pcapng28 = File(dir, "ok.pcapng").apply {
                writeBytes(byteArrayOf(0x0A, 0x0D, 0x0D, 0x0A) + ByteArray(24))
            }
            assertTrue(RootCapabilityProbe.isPcap(pcapng28))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun capturePcapIssuesUmaskAndSigIntToPid() = runBlocking {
        val dir = File(System.getProperty("java.io.tmpdir"), "kael-cap-${System.nanoTime()}").apply { mkdirs() }
        val outFile = File(dir, "test.pcap")
        val cmds = mutableListOf<String>()
        var destroyedDirectly = false
        try {
            val res = RootCapabilityProbe.capturePcap(
                iface = "wlan0",
                outputFile = outFile,
                durationMs = 1_000L,
                status = RootStatus.RootedReady(setOf("iw", "tcpdump"))
            ) { cmd ->
                cmds += cmd
                if ("tcpdump" in cmd) {
                    outFile.writeBytes(byteArrayOf(0xD4.toByte(), 0xC3.toByte(), 0xB2.toByte(), 0xA1.toByte()) + ByteArray(48))
                    simpleProcess(stdout = "4321\n", onDestroy = { destroyedDirectly = true })
                } else {
                    simpleProcess()
                }
            }
            assertTrue(res is RootExecResult.Ok)
            assertTrue(cmds.any { "umask 022" in it })
            assertTrue(cmds.any { it == "kill -2 4321" })
            assertFalse(destroyedDirectly)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun capturePcapBailsQuicklyWhenSuStallsBeforePid() = runBlocking {
        val dir = File(System.getProperty("java.io.tmpdir"), "kael-stall-${System.nanoTime()}").apply { mkdirs() }
        val outFile = File(dir, "stall.pcap")
        val killed = AtomicBoolean(false)
        try {
            val t0 = System.currentTimeMillis()
            val res = RootCapabilityProbe.capturePcap(
                iface = "wlan0",
                outputFile = outFile,
                durationMs = 15_000L,
                status = RootStatus.RootedReady(setOf("iw", "tcpdump")),
                pidReadTimeoutMs = 200L
            ) {
                object : Process() {
                    override fun getInputStream(): InputStream = object : InputStream() {
                        override fun read(): Int {
                            while (!killed.get()) runCatching { Thread.sleep(20) }
                            return -1
                        }
                    }
                    override fun getOutputStream() = ByteArrayOutputStream()
                    override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
                    override fun waitFor() = 0
                    override fun waitFor(timeout: Long, unit: TimeUnit) = killed.get()
                    override fun exitValue() = 137
                    override fun destroy() { killed.set(true) }
                    override fun destroyForcibly(): Process { killed.set(true); return this }
                    override fun isAlive() = !killed.get()
                }
            }
            val elapsed = System.currentTimeMillis() - t0
            assertTrue(res is RootExecResult.FallbackToUnrooted)
            assertTrue("Expected fast bailout, took ${elapsed}ms", elapsed < 2_500L)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun deauthFrameIsExplicitlyTier3Unimplemented() {
        val res = RootCapabilityProbe.deauthFrame("wlan0", "00:11:22:33:44:55")
        assertTrue(res is RootExecResult.Unimplemented && res.tier == "Tier 3")
    }
}

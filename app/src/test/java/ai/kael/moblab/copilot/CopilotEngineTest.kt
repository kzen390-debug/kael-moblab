package ai.kael.moblab.copilot

import ai.kael.moblab.security.RootStatus
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CopilotEngineTest {

    @Test
    fun tokenTrimmerRetainsPriorityLinesWithinBudget() {
        val filler = (1..300).map { "noise line #$it " + "x".repeat(60) }.toMutableList()
        filler[150] = "192.168.1.1 22 open ssh SSH-2.0-OpenSSH_9.6"
        filler[151] = "CRITICAL score=95 ssid=CorpWiFi evil twin"
        val big = filler.joinToString("\n")

        val trimmed = TokenTrimmer.trim(big, maxTokens = 200)
        assertTrue(trimmed.length <= 200 * 4 + 120)
        assertTrue(trimmed.contains("192.168.1.1 22 open ssh"))
        assertTrue(trimmed.contains("CRITICAL score=95"))
        assertTrue(trimmed.contains("trimmed"))
    }

    @Test
    fun parsesToolCallsAndRejectsMismatchedInterface() {
        val call = CopilotToolBridge.parseCall("""scan_ports(host="192.168.1.1", ports=22,80)""")
        assertNotNull(call)
        assertEquals("scan_ports", call!!.name)
        assertEquals("192.168.1.1", call.args["host"])
        assertEquals("22,80", call.args["ports"])

        assertEquals("wlan1", CopilotToolBridge.resolveSafeIface(null, "wlan1"))
        assertNull(CopilotToolBridge.resolveSafeIface("wlan0", "wlan1"))
    }

    @Test
    fun filtersRootedToolsWhenUnrooted() {
        val unrootedTools = CopilotTools.availableFor(RootStatus.Unrooted("no su")).map { it.name }
        assertTrue("capture_pcap" !in unrootedTools)
        assertTrue("scan_lan" in unrootedTools)

        val readyTools = CopilotTools.availableFor(RootStatus.RootedReady(setOf("tcpdump", "iw"))).map { it.name }
        assertTrue("capture_pcap" in readyTools)
    }

    @Test
    fun engineHardStopsAtMaxRoundsAndRoutesKeywordFallback() = runBlocking {
        var rounds = 0
        val turns = CopilotEngine.runTurn(
            userPrompt = "loop",
            rootStatus = RootStatus.Unrooted("no su"),
            nanoState = NanoState.Ready,
            envHeader = "[ENV] iface=wlan0",
            executeTool = { "ok" },
            modelGenerate = {
                rounds++
                Result.success("scan_lan()")
            }
        )
        assertEquals(CopilotEngine.MAX_ROUNDS, rounds)
        assertTrue(turns.last().text.contains("Stopped after"))

        val fallback = CopilotEngine.runTurn(
            userPrompt = "please scan lan now",
            rootStatus = RootStatus.Unrooted("no su"),
            nanoState = NanoState.Unsupported("none"),
            envHeader = "[ENV] iface=wlan0",
            executeTool = { call -> "ran ${call.name}" }
        )
        assertTrue(fallback.any { it.role == "tool" && "ran scan_lan" in it.text })
    }

    @Test
    fun excludesMutateToolsBelowRequiredCapabilityTier() {
        val t0Names = CopilotTools.availableForTier(ai.kael.moblab.security.CapabilityTier.T0).map { it.name }
        assertTrue("scan_lan" in t0Names)
        assertTrue("set_vpn_mode" !in t0Names)
        assertTrue("capture_pcap" !in t0Names)

        val t1Names = CopilotTools.availableForTier(ai.kael.moblab.security.CapabilityTier.T1).map { it.name }
        assertTrue("set_vpn_mode" in t1Names)
        assertTrue("capture_pcap" in t1Names)
    }
}

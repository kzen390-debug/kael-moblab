package ai.kael.moblab.copilot

import ai.kael.moblab.security.CapabilityTier
import ai.kael.moblab.security.RootStatus

enum class ToolCategory {
    READ,
    MUTATE
}

data class CopilotToolParam(
    val name: String,
    val type: String,
    val description: String,
    val required: Boolean = true
)

data class CopilotToolSpec(
    val name: String,
    val description: String,
    val requiresRootBinary: String? = null,
    val category: ToolCategory = ToolCategory.READ,
    val minTier: CapabilityTier = CapabilityTier.T0,
    val params: List<CopilotToolParam> = emptyList()
)

object CopilotTools {

    val ALL: List<CopilotToolSpec> = listOf(
        CopilotToolSpec(
            name = "scan_wifi",
            description = "Inspect nearby Wi-Fi APs with RSSI, channel, band, and security posture."
        ),
        CopilotToolSpec(
            name = "scan_lan",
            description = "Sweep local neighbour table (ARP / ip neigh) and confirm reachable LAN hosts."
        ),
        CopilotToolSpec(
            name = "scan_ports",
            description = "Run a bounded TCP connect + banner scan against a LAN host.",
            params = listOf(
                CopilotToolParam("host", "string", "Target IPv4 address on the LAN"),
                CopilotToolParam("ports", "string", "Port spec e.g. 22,80,443,8000-8080", required = false)
            )
        ),
        CopilotToolSpec(
            name = "inspect_tls",
            description = "Inspect TLS certificate subject, issuer, and SANs on a host:port.",
            params = listOf(
                CopilotToolParam("host", "string", "Target host or IPv4"),
                CopilotToolParam("port", "string", "TLS port (default 443)", required = false)
            )
        ),
        CopilotToolSpec(
            name = "dns_intel",
            description = "Query active UDP/53 resolver for A/AAAA/CNAME/MX/TXT, wildcard, DNSSEC AD-bit, and RTT.",
            params = listOf(
                CopilotToolParam("domain", "string", "Domain name to inspect")
            )
        ),
        CopilotToolSpec(
            name = "audit_pmkid",
            description = "Verify a supplied hc22000 WPA*01 or WPA*02 line against a candidate passphrase.",
            params = listOf(
                CopilotToolParam("line", "string", "Hashcat 22000 WPA*01 or WPA*02 line"),
                CopilotToolParam("passphrase", "string", "Candidate passphrase (8..63 bytes)")
            )
        ),
        CopilotToolSpec(
            name = "detect_evil_twin",
            description = "Analyze nearby APs for OUI mismatches, security downgrades, and RSSI spoofing."
        ),
        CopilotToolSpec(
            name = "explain_ap",
            description = "Summarize security posture and hardening recommendations for an SSID/BSSID.",
            params = listOf(
                CopilotToolParam("ssid", "string", "Target SSID", required = false)
            )
        ),
        CopilotToolSpec(
            name = "list_clients",
            description = "List observed LAN and hotspot clients from NeighbourTable."
        ),
        CopilotToolSpec(
            name = "set_vpn_mode",
            description = "Toggle local VPN diagnostic routing mode (narrow DNS vs full-tunnel allowlist).",
            category = ToolCategory.MUTATE,
            minTier = CapabilityTier.T1,
            params = listOf(
                CopilotToolParam("mode", "string", "narrow or full")
            )
        ),
        CopilotToolSpec(
            name = "capture_pcap",
            description = "Capture bounded raw packets via root tcpdump on the active interface.",
            requiresRootBinary = "tcpdump",
            category = ToolCategory.MUTATE,
            minTier = CapabilityTier.T1,
            params = listOf(
                CopilotToolParam("seconds", "string", "Capture duration (1..120)", required = false)
            )
        ),
        CopilotToolSpec(
            name = "get_last_evidence",
            description = "Retrieve the raw output from the most recently executed tool."
        )
    )

    /** Filters tool declarations based on verified [RootStatus] so the model never hallucinates root tools. */
    fun availableFor(rootStatus: RootStatus): List<CopilotToolSpec> = ALL.filter { spec ->
        val req = spec.requiresRootBinary ?: return@filter true
        when (rootStatus) {
            is RootStatus.Unrooted -> false
            is RootStatus.RootedPartial -> req in rootStatus.availableBinaries
            is RootStatus.RootedReady -> req in rootStatus.availableBinaries
        }
    }

    /** Excludes MUTATE tools from schema whenever the live [CapabilityTier] is below [CopilotToolSpec.minTier]. */
    fun availableForTier(tier: CapabilityTier): List<CopilotToolSpec> = ALL.filter { spec ->
        spec.category == ToolCategory.READ || tier.ordinal >= spec.minTier.ordinal
    }
}

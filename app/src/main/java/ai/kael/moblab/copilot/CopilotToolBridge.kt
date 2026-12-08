package ai.kael.moblab.copilot

import ai.kael.moblab.model.WifiApItem
import ai.kael.moblab.security.DnsIntel
import ai.kael.moblab.security.EvilTwinDetector
import ai.kael.moblab.security.LanRecon
import ai.kael.moblab.security.RootCapabilityProbe
import ai.kael.moblab.security.RootExecResult
import ai.kael.moblab.security.RootStatus
import ai.kael.moblab.security.WifiPmkidAuditor
import ai.kael.moblab.security.Wpa02Parse
import android.content.Context
import android.net.ConnectivityManager
import java.io.File

data class ToolCall(val name: String, val args: Map<String, String>)

object CopilotToolBridge {

    private val CALL_RE = Regex("^([a-zA-Z0-9_]+)\\((.*)\\)$", RegexOption.DOT_MATCHES_ALL)
    private val ARG_RE = Regex("""([a-zA-Z0-9_]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|(.+?))(?=(?:\s*,\s*[a-zA-Z0-9_]+\s*=)|$)""")

    @Volatile
    private var lastEvidence: String = "No tool evidence collected yet."

    fun parseCall(raw: String): ToolCall? {
        val m = CALL_RE.matchEntire(raw.trim()) ?: return null
        val name = m.groupValues[1].trim()
        val body = m.groupValues[2].trim()
        if (body.isEmpty()) return ToolCall(name, emptyMap())

        val args = LinkedHashMap<String, String>()
        for (arg in ARG_RE.findAll(body)) {
            val k = arg.groupValues[1].trim()
            val v = (arg.groupValues[2].ifEmpty {
                arg.groupValues[3].ifEmpty { arg.groupValues[4] }
            }).trim()
            args[k] = v
        }
        return ToolCall(name, args)
    }

    fun activeInterface(context: Context): String? = runCatching {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        cm.getLinkProperties(cm.activeNetwork)?.interfaceName
    }.getOrNull()

    fun buildEnvHeader(context: Context, rootStatus: RootStatus): String {
        val inv = LanRecon.interfaceInventory(context).replace('\n', ' ')
        val rootTag = when (rootStatus) {
            is RootStatus.Unrooted -> "Unrooted(${rootStatus.reason})"
            is RootStatus.RootedPartial -> "RootedPartial(missing=${rootStatus.missingBinaries.joinToString(",")})"
            is RootStatus.RootedReady -> "RootedReady(${rootStatus.availableBinaries.joinToString(",")})"
        }
        return "[ENV] $inv root=$rootTag"
    }

    internal fun resolveSafeIface(requested: String?, activeIface: String?): String? {
        if (activeIface.isNullOrBlank()) return null
        if (requested.isNullOrBlank()) return activeIface
        return requested.takeIf { it == activeIface }
    }

    suspend fun dispatch(
        context: Context,
        call: ToolCall,
        rootStatus: RootStatus,
        nearbyAps: List<WifiApItem> = emptyList(),
        activeIface: String? = activeInterface(context)
    ): String {
        val result = when (call.name) {
            "scan_wifi" -> {
                if (nearbyAps.isEmpty()) "unavailable: no Wi-Fi scan results cached"
                else nearbyAps.take(25).joinToString("\n") {
                    "${it.ssid} (${it.bssid}) ${it.rssiDbm}dBm ${it.bandLabel} ch${it.channelNumber} ${it.securitySummary}"
                }
            }
            "scan_lan" -> LanRecon.sweepHosts(context)
            "scan_ports" -> {
                val host = call.args["host"]?.takeIf { it.isNotBlank() }
                    ?: return "error: host is required for scan_ports"
                val ports = call.args["ports"]?.takeIf { it.isNotBlank() }
                    ?: LanRecon.TOP_PORTS.joinToString(",")
                LanRecon.scanPorts(host, ports)
            }
            "inspect_tls" -> {
                val host = call.args["host"]?.takeIf { it.isNotBlank() }
                    ?: return "error: host is required for inspect_tls"
                val port = call.args["port"]?.takeIf { it.isNotBlank() } ?: "443"
                LanRecon.scanPorts(host, port)
            }
            "dns_intel" -> {
                val domain = call.args["domain"]?.takeIf { it.isNotBlank() }
                    ?: return "error: domain is required for dns_intel"
                DnsIntel.inspect(context, domain)
            }
            "detect_evil_twin" -> EvilTwinDetector.formatCompact(EvilTwinDetector.analyze(nearbyAps))
            "explain_ap" -> {
                val target = call.args["ssid"]?.trim()
                val ap = if (target.isNullOrBlank()) nearbyAps.firstOrNull()
                else nearbyAps.firstOrNull { it.ssid.equals(target, ignoreCase = true) }
                if (ap == null) "unavailable: matching AP not found in current scan"
                else "AP ${ap.ssid} [${ap.bssid}] ${ap.bandLabel} ch${ap.channelNumber} ${ap.rssiDbm}dBm security=${ap.securitySummary} vendor=${EvilTwinDetector.vendorOf(ap.bssid)}"
            }
            "audit_pmkid" -> {
                val line = call.args["line"] ?: return "error: hc22000 line required"
                val pass = call.args["passphrase"] ?: return "error: passphrase required"
                if (WifiPmkidAuditor.isWpa3Sae(line)) {
                    "error: WPA3-SAE is unsupported for offline PBKDF2/EAPOL auditing"
                } else if (line.trim().startsWith("WPA*02*")) {
                    when (val p = WifiPmkidAuditor.parseWpa02Line(line)) {
                        is Wpa02Parse.Bad -> "error: ${p.reason} (${p.message})"
                        is Wpa02Parse.Ok -> {
                            val res = WifiPmkidAuditor.auditWpa02(p.record, sequenceOf(pass), maxCandidates = 1)
                            "WPA*02 ${res.status} ssid=${p.record.ssidText}"
                        }
                    }
                } else {
                    val cap = WifiPmkidAuditor.parseCaptureLine(line)
                        ?: return "error: invalid WPA*01 capture line"
                    val res = WifiPmkidAuditor.auditAsync(cap, sequenceOf(pass), maxCandidates = 1)
                    "WPA*01 ${res.status} ssid=${cap.ssidText}"
                }
            }
            "capture_pcap" -> {
                val iface = resolveSafeIface(call.args["iface"], activeIface)
                    ?: return "error: interface '${call.args["iface"] ?: "none"}' does not match active interface '${activeIface ?: "unavailable"}'"
                val sec = (call.args["seconds"]?.toLongOrNull() ?: 15L).coerceIn(1L, 120L)
                val out = File(context.filesDir, "captures/cap-${System.currentTimeMillis()}.pcap")
                when (val res = RootCapabilityProbe.capturePcap(iface, out, sec * 1_000L, status = rootStatus)) {
                    is RootExecResult.Ok -> res.output
                    is RootExecResult.MissingBinary -> "unavailable: ${res.hint}"
                    is RootExecResult.FallbackToUnrooted -> "fallback: ${res.reason}"
                    is RootExecResult.Unimplemented -> "${res.tier}: ${res.reason}"
                }
            }
            "get_last_evidence" -> lastEvidence
            else -> "error: unknown tool '${call.name}'"
        }
        if (call.name != "get_last_evidence") lastEvidence = result
        return result
    }

    fun routeFallback(prompt: String): ToolCall? {
        val p = prompt.trim()
        val lower = p.lowercase()
        return when {
            "scan lan" in lower || "sweep" in lower -> ToolCall("scan_lan", emptyMap())
            "scan port" in lower -> {
                val host = Regex("""\b\d{1,3}(?:\.\d{1,3}){3}\b""").find(p)?.value ?: return null
                ToolCall("scan_ports", mapOf("host" to host))
            }
            "dns" in lower -> {
                val domain = Regex("""\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b""").find(p)?.value ?: return null
                ToolCall("dns_intel", mapOf("domain" to domain))
            }
            "evil twin" in lower || "rogue" in lower -> ToolCall("detect_evil_twin", emptyMap())
            "scan wifi" in lower || "audit ap" in lower -> ToolCall("scan_wifi", emptyMap())
            "explain" in lower -> ToolCall("explain_ap", emptyMap())
            "evidence" in lower || "last" in lower -> ToolCall("get_last_evidence", emptyMap())
            else -> null
        }
    }
}

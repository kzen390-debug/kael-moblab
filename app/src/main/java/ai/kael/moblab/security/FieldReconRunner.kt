package ai.kael.moblab.security

import ai.kael.moblab.model.WifiApItem
import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File

enum class FieldReconAction {
    LAN_SWEEP,
    PORT_SCAN,
    DNS_INTEL,
    EVIL_TWIN,
    EXPORT_REPORT
}

sealed interface FieldReconOutcome {
    data class Ok(
        val action: FieldReconAction,
        val rawOutput: String,
        val finding: SecurityFinding
    ) : FieldReconOutcome

    data class Unavailable(
        val action: FieldReconAction,
        val uiMessage: String
    ) : FieldReconOutcome

    data class ReportWritten(
        val report: WrittenReport
    ) : FieldReconOutcome
}

object FieldReconRunner {
    const val LAN_SWEEP_TIMEOUT_MS: Long = 60_000L
    const val PORT_SCAN_TIMEOUT_MS: Long = 180_000L
    const val DNS_INTEL_TIMEOUT_MS: Long = 12_000L
    const val REPORT_WRITE_TIMEOUT_MS: Long = 5_000L
    const val MAX_ACTIVE_JOBS: Int = 1
    const val MAX_SWEEP_HOSTS: Int = 254
    const val MAX_PORTS: Int = LanRecon.MAX_PORTS
    const val MAX_FINDINGS_BUFFER: Int = 50
    const val MAX_OUTPUT_CHARS: Int = 16_384

    private val IPV4_RE = Regex("""^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$""")

    suspend fun runLanSweep(
        context: Context,
        limit: Int = MAX_SWEEP_HOSTS,
        timeoutMs: Long = LAN_SWEEP_TIMEOUT_MS,
        sweepFn: suspend (Context, Int) -> String = LanRecon::sweepHosts,
        nowMs: () -> Long = System::currentTimeMillis
    ): FieldReconOutcome = withContext(Dispatchers.IO) {
        val raw = withTimeoutOrNull(timeoutMs) {
            sweepFn(context, limit.coerceIn(1, MAX_SWEEP_HOSTS))
        } ?: return@withContext FieldReconOutcome.Unavailable(
            FieldReconAction.LAN_SWEEP,
            "Unavailable: LAN sweep timed out after ${timeoutMs}ms."
        )

        when {
            raw.startsWith("TIMEOUT") -> FieldReconOutcome.Unavailable(
                FieldReconAction.LAN_SWEEP,
                "Unavailable: LAN sweep timed out after ${timeoutMs}ms."
            )
            raw.startsWith("no hosts;") -> FieldReconOutcome.Unavailable(
                FieldReconAction.LAN_SWEEP,
                "Unavailable: neighbour table empty and no active gateway."
            )
            raw.startsWith("neighbour table populated") -> FieldReconOutcome.Unavailable(
                FieldReconAction.LAN_SWEEP,
                "Unavailable: no LAN host answered (AP client isolation may be enabled)."
            )
            else -> {
                val capped = raw.take(MAX_OUTPUT_CHARS)
                val count = capped.lines().count { it.isNotBlank() }
                val ts = nowMs()
                val finding = SecurityFinding(
                    id = "LAN-$ts",
                    title = "LAN Host Sweep",
                    severity = "INFO",
                    category = "LAN_SWEEP",
                    summary = "$count host(s) responded",
                    rawOutput = capped,
                    timestampMs = ts
                )
                FieldReconOutcome.Ok(FieldReconAction.LAN_SWEEP, capped, finding)
            }
        }
    }

    suspend fun runPortScan(
        host: String,
        ports: String = LanRecon.TOP_PORTS.joinToString(","),
        timeoutMs: Long = PORT_SCAN_TIMEOUT_MS,
        scanFn: suspend (String, String, Long) -> String = LanRecon::scanPorts,
        nowMs: () -> Long = System::currentTimeMillis
    ): FieldReconOutcome = withContext(Dispatchers.IO) {
        val cleanHost = host.trim()
        if (!IPV4_RE.matches(cleanHost)) {
            return@withContext FieldReconOutcome.Unavailable(
                FieldReconAction.PORT_SCAN,
                "Unavailable: enter a valid IPv4 host."
            )
        }
        val raw = withTimeoutOrNull(timeoutMs) {
            scanFn(cleanHost, ports, timeoutMs)
        } ?: return@withContext FieldReconOutcome.Unavailable(
            FieldReconAction.PORT_SCAN,
            "Unavailable: port scan timed out after ${timeoutMs}ms."
        )

        when {
            raw.startsWith("TIMEOUT") -> FieldReconOutcome.Unavailable(
                FieldReconAction.PORT_SCAN,
                "Unavailable: port scan timed out after ${timeoutMs}ms."
            )
            raw == "no valid ports in spec" -> FieldReconOutcome.Unavailable(
                FieldReconAction.PORT_SCAN,
                "Unavailable: no valid ports in specification."
            )
            else -> {
                val capped = raw.take(MAX_OUTPUT_CHARS)
                val openCount = if (capped == "no open ports") 0 else capped.lines().count { " open " in it }
                val ts = nowMs()
                val finding = SecurityFinding(
                    id = "PORT-$ts",
                    title = "TCP Port Scan ($cleanHost)",
                    severity = if (openCount > 0) "MEDIUM" else "INFO",
                    category = "PORT_SCAN",
                    summary = "$openCount open port(s) on $cleanHost",
                    rawOutput = capped,
                    timestampMs = ts
                )
                FieldReconOutcome.Ok(FieldReconAction.PORT_SCAN, capped, finding)
            }
        }
    }

    suspend fun runDnsIntel(
        context: Context,
        domain: String,
        resolverOverride: String? = null,
        timeoutMs: Long = DNS_INTEL_TIMEOUT_MS,
        inspectFn: suspend (Context, String, String?) -> String = DnsIntel::inspect,
        nowMs: () -> Long = System::currentTimeMillis
    ): FieldReconOutcome = withContext(Dispatchers.IO) {
        val cleanDomain = domain.trim().trimEnd('.')
        val raw = withTimeoutOrNull(timeoutMs) {
            inspectFn(context, cleanDomain, resolverOverride)
        } ?: return@withContext FieldReconOutcome.Unavailable(
            FieldReconAction.DNS_INTEL,
            "Unavailable: DNS query timed out after ${timeoutMs}ms."
        )

        when {
            raw.startsWith("TIMEOUT") -> FieldReconOutcome.Unavailable(
                FieldReconAction.DNS_INTEL,
                "Unavailable: DNS query timed out after ${timeoutMs}ms."
            )
            raw.startsWith("unavailable:") || raw.startsWith("error:") -> FieldReconOutcome.Unavailable(
                FieldReconAction.DNS_INTEL,
                "Unavailable: $raw"
            )
            else -> {
                val capped = raw.take(MAX_OUTPUT_CHARS)
                val ts = nowMs()
                val finding = SecurityFinding(
                    id = "DNS-$ts",
                    title = "DNS Intel ($cleanDomain)",
                    severity = if ("wildcard=true" in capped) "MEDIUM" else "INFO",
                    category = "DNS_INTEL",
                    summary = "DNS intel for $cleanDomain",
                    rawOutput = capped,
                    timestampMs = ts
                )
                FieldReconOutcome.Ok(FieldReconAction.DNS_INTEL, capped, finding)
            }
        }
    }

    suspend fun runEvilTwin(
        nearbyAps: List<WifiApItem>,
        baselines: Map<String, ApBaseline> = emptyMap(),
        analyzeFn: (List<WifiApItem>, Map<String, ApBaseline>) -> List<EvilTwinAlert> = EvilTwinDetector::analyze,
        nowMs: () -> Long = System::currentTimeMillis
    ): FieldReconOutcome = withContext(Dispatchers.Default) {
        if (nearbyAps.isEmpty()) {
            return@withContext FieldReconOutcome.Unavailable(
                FieldReconAction.EVIL_TWIN,
                "Unavailable: no nearby Wi-Fi scan results available. Run Scan nearby Wi-Fi first."
            )
        }
        val alerts = analyzeFn(nearbyAps, baselines)
        val raw = EvilTwinDetector.formatCompact(alerts).take(MAX_OUTPUT_CHARS)
        val topSeverity = alerts.maxByOrNull { it.score }?.severity?.name ?: "INFO"
        val ts = nowMs()
        val finding = SecurityFinding(
            id = "ET-$ts",
            title = "Evil-Twin Analysis",
            severity = topSeverity,
            category = "EVIL_TWIN",
            summary = "${alerts.size} evil-twin alert(s)",
            rawOutput = raw,
            timestampMs = ts
        )
        FieldReconOutcome.Ok(FieldReconAction.EVIL_TWIN, raw, finding)
    }

    suspend fun exportReport(
        filesDir: File,
        title: String,
        findings: List<SecurityFinding>,
        timeoutMs: Long = REPORT_WRITE_TIMEOUT_MS,
        writeFn: (File, String, List<SecurityFinding>, Long) -> WrittenReport = ReportWriter::writeReport,
        nowMs: () -> Long = System::currentTimeMillis
    ): FieldReconOutcome = withContext(Dispatchers.IO) {
        if (findings.isEmpty()) {
            return@withContext FieldReconOutcome.Unavailable(
                FieldReconAction.EXPORT_REPORT,
                "Unavailable: run at least one recon check before exporting a report."
            )
        }
        try {
            val written = withTimeoutOrNull(timeoutMs) {
                writeFn(filesDir, title, findings.takeLast(MAX_FINDINGS_BUFFER), nowMs())
            } ?: return@withContext FieldReconOutcome.Unavailable(
                FieldReconAction.EXPORT_REPORT,
                "Unavailable: failed to write report (timeout after ${timeoutMs}ms)."
            )
            FieldReconOutcome.ReportWritten(written)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            FieldReconOutcome.Unavailable(
                FieldReconAction.EXPORT_REPORT,
                "Unavailable: failed to write report (${t.message ?: "io error"})."
            )
        }
    }
}

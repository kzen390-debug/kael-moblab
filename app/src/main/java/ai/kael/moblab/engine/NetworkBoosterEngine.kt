package ai.kael.moblab.engine

import ai.kael.moblab.model.CellularSnapshot
import ai.kael.moblab.model.WifiSnapshot
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

data class DnsBenchmarkResult(
    val providerName: String,
    val ipAddress: String,
    val privateDnsHostname: String,
    val latencyMs: Long?,
    val reachable: Boolean
)

data class NetworkBoostReport(
    val beforePingMs: Double?,
    val afterPingMs: Double?,
    val dnsResults: List<DnsBenchmarkResult>,
    val fastestDns: DnsBenchmarkResult?,
    val simComparisonSummary: String,
    val wifiRefreshSummary: String,
    val recommendations: List<String>,
    val timestampMs: Long
)

class NetworkBoosterEngine {

    private val dnsTargets = listOf(
        Triple("Cloudflare", "1.1.1.1", "one.one.one.one"),
        Triple("Google DNS", "8.8.8.8", "dns.google"),
        Triple("Quad9", "9.9.9.9", "dns.quad9.net"),
        Triple("AdGuard DNS", "94.140.14.14", "dns.adguard-dns.com")
    )

    private fun probeTcpLatencyMs(ip: String, port: Int = 53, timeoutMs: Int = 1800): Long? {
        return try {
            val t0 = System.nanoTime()
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), timeoutMs)
            }
            ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
        } catch (_: Exception) {
            try {
                val t0 = System.nanoTime()
                Socket().use { sock ->
                    sock.connect(InetSocketAddress(ip, 443), timeoutMs)
                }
                ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            } catch (_: Exception) {
                null
            }
        }
    }

    suspend fun runOptimizeAndBoost(
        cellularCollector: CellularSignalCollector,
        wifiCollector: WifiScannerCollector,
        networkEngine: NetworkDiagnosticsEngine
    ): Triple<NetworkBoostReport, CellularSnapshot, WifiSnapshot> = withContext(Dispatchers.IO) {
        // 1. Measure baseline latency
        val beforePerf = networkEngine.runDiagnostics(runThroughputTest = false)

        // 2. Refresh all active SIM modems & trigger fresh Wi-Fi AP scan
        cellularCollector.requestLiveModemRefresh()
        val refreshedWifi = wifiCollector.collectSnapshot(triggerActiveScan = true)
        delay(350)
        val refreshedCell = cellularCollector.collectSnapshot()

        // 3. Benchmark public DNS resolvers in parallel
        val dnsResults = coroutineScope {
            dnsTargets.map { (name, ip, host) ->
                async(Dispatchers.IO) {
                    val rtt1 = probeTcpLatencyMs(ip, 53)
                    val rtt2 = probeTcpLatencyMs(ip, 53)
                    val valid = listOfNotNull(rtt1, rtt2)
                    val avg = if (valid.isNotEmpty()) valid.average().toLong() else null
                    DnsBenchmarkResult(
                        providerName = name,
                        ipAddress = ip,
                        privateDnsHostname = host,
                        latencyMs = avg,
                        reachable = avg != null
                    )
                }
            }.awaitAll().sortedBy { it.latencyMs ?: Long.MAX_VALUE }
        }

        // 4. Measure after-refresh latency
        val afterPerf = networkEngine.runDiagnostics(runThroughputTest = false)
        val fastestDns = dnsResults.firstOrNull { it.reachable }

        // 5. Compare all discovered SIMs
        val sims = refreshedCell.simReadings
        val dataSim = sims.firstOrNull { it.isActiveDataSim } ?: sims.firstOrNull()
        val bestSim = sims.filter { it.rsrpDbm != null }.maxByOrNull { it.rsrpDbm ?: -999 }
        val simSummary = when {
            sims.size >= 2 && bestSim != null && dataSim != null &&
                bestSim.slotIndex != dataSim.slotIndex &&
                (bestSim.rsrpDbm ?: -999) > (dataSim.rsrpDbm ?: -999) + 5 -> {
                "SIM ${bestSim.slotIndex} (${bestSim.carrierName}, ${bestSim.rsrpDbm} dBm) is stronger than active Data SIM ${dataSim.slotIndex} (${dataSim.carrierName}, ${dataSim.rsrpDbm ?: "?"} dBm). Switch Data SIM for better speed."
            }
            sims.size >= 2 -> {
                sims.joinToString(" vs ") { "SIM ${it.slotIndex} ${it.carrierName}: ${it.rsrpDbm?.let { d -> "$d dBm" } ?: "${it.signalBars}/4 bars"}" }
            }
            dataSim != null -> {
                "SIM ${dataSim.slotIndex} (${dataSim.carrierName} ${dataSim.networkTech}): ${dataSim.rsrpDbm?.let { "$it dBm" } ?: "${dataSim.signalBars}/4 bars"}"
            }
            else -> "No active SIM reading detected."
        }

        val wifiSummary = if (refreshedWifi.isConnected) {
            "Connected to ${refreshedWifi.currentSsid} (${refreshedWifi.bandLabel}, ${refreshedWifi.rssiDbm ?: "?"} dBm) • ${refreshedWifi.nearbyAps.size} APs scanned."
        } else {
            "Wi-Fi not connected • ${refreshedWifi.nearbyAps.size} nearby APs scanned."
        }

        val recs = mutableListOf<String>()
        if (fastestDns != null) {
            recs.add("Fastest DNS on your network: ${fastestDns.providerName} (${fastestDns.latencyMs} ms). Set Private DNS to '${fastestDns.privateDnsHostname}' in Android Network Settings.")
        }
        if (sims.size >= 2 && bestSim != null && dataSim != null &&
            bestSim.slotIndex != dataSim.slotIndex &&
            (bestSim.rsrpDbm ?: -999) > (dataSim.rsrpDbm ?: -999) + 5
        ) {
            recs.add("Switch Mobile Data to SIM ${bestSim.slotIndex} (${bestSim.carrierName}) for a stronger signal.")
        }
        if ((dataSim?.rsrpDbm ?: 0) in -140..-105) {
            recs.add("Cellular signal is weak (${dataSim?.rsrpDbm} dBm). Use the Live Signal Oscilloscope above to move closer to a window or higher spot.")
        }
        if (recs.isEmpty()) {
            recs.add("Modem and Wi-Fi scans refreshed. Your current connection path is healthy.")
        }

        val report = NetworkBoostReport(
            beforePingMs = beforePerf.latencyMs,
            afterPingMs = afterPerf.latencyMs,
            dnsResults = dnsResults,
            fastestDns = fastestDns,
            simComparisonSummary = simSummary,
            wifiRefreshSummary = wifiSummary,
            recommendations = recs,
            timestampMs = System.currentTimeMillis()
        )
        Triple(report, refreshedCell, refreshedWifi)
    }
}

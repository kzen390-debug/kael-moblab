package ai.kael.moblab.engine

import ai.kael.moblab.model.*
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.URL
import java.util.Collections
import javax.net.ssl.HttpsURLConnection
import kotlin.math.abs
import kotlin.math.roundToInt

enum class SpeedTestPhase {
    IDLE,
    PING,
    DOWNLOAD,
    UPLOAD,
    DONE,
    ERROR
}

data class SpeedTestSnapshot(
    val phase: SpeedTestPhase = SpeedTestPhase.IDLE,
    val progress: Float = 0f,
    val pingMs: Double? = null,
    val jitterMs: Double? = null,
    val downloadMbps: Double? = null,
    val uploadMbps: Double? = null,
    val liveMbps: Double? = null,
    val transportLabel: String = "",
    val dataUsedMb: Double = 0.0,
    val errorMessage: String? = null,
    val timestampMs: Long = 0L
)

class NetworkDiagnosticsEngine(private val context: Context) {

    companion object {
        private const val SPEED_HOST = "speed.cloudflare.com"
        private const val DOWN_PATH = "/__down"
        private const val UP_PATH = "/__up"
    }

    suspend fun runDiagnostics(
        targetHost: String = "1.1.1.1",
        dnsTestDomain: String = "one.one.one.one",
        runThroughputTest: Boolean = false
    ): NetworkPerfResult = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNet = cm?.activeNetwork
        val caps = activeNet?.let { cm.getNetworkCapabilities(it) }
        val linkProps = activeNet?.let { cm.getLinkProperties(it) }

        val transportLabel = when {
            caps == null -> "NONE"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN + " + when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "CELLULAR"
                else -> "OTHER"
            }
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "CELLULAR"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETHERNET"
            else -> "ACTIVE"
        }

        val dnsServers = linkProps?.dnsServers?.mapNotNull { it.hostAddress } ?: emptyList()
        val localIps = collectLocalInterfaceIps()

        // 1. Multi-sample TCP 443 RTT latency, jitter & packet loss (5 samples)
        val rtts = mutableListOf<Double>()
        val totalProbes = 5
        var failedProbes = 0
        for (i in 0 until totalProbes) {
            val startNs = System.nanoTime()
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(targetHost, 443), 1500)
                }
                val elapsedMs = (System.nanoTime() - startNs) / 1_000_000.0
                rtts.add(elapsedMs)
            } catch (_: Exception) {
                failedProbes++
            }
        }

        val avgLatency = if (rtts.isNotEmpty()) rtts.average() else null
        val jitter = if (rtts.size >= 2) {
            var diffSum = 0.0
            for (i in 1 until rtts.size) {
                diffSum += abs(rtts[i] - rtts[i - 1])
            }
            diffSum / (rtts.size - 1)
        } else if (rtts.size == 1) {
            0.0
        } else null

        val lossPct = (failedProbes.toDouble() / totalProbes.toDouble()) * 100.0

        // 2. DNS resolution benchmark
        val dnsMs = try {
            val t0 = System.nanoTime()
            InetAddress.getAllByName(dnsTestDomain)
            (System.nanoTime() - t0) / 1_000_000.0
        } catch (_: Exception) {
            null
        }

        // 3. HTTPS Reachability timing
        var httpsMs: Double? = null
        try {
            val t0 = System.nanoTime()
            val conn = (URL("https://connectivitycheck.gstatic.com/generate_204").openConnection() as HttpsURLConnection).apply {
                connectTimeout = 2500
                readTimeout = 2500
                requestMethod = "HEAD"
            }
            conn.responseCode
            conn.disconnect()
            httpsMs = (System.nanoTime() - t0) / 1_000_000.0
        } catch (_: Exception) {}

        // 4. Optional bounded download + upload test
        var dlMbps: Double? = null
        var ulMbps: Double? = null
        var dataUsedKb = 4
        if (runThroughputTest) {
            try {
                val t0 = System.nanoTime()
                val dlUrl = URL("https", SPEED_HOST, "$DOWN_PATH?bytes=524288")
                val conn = (dlUrl.openConnection() as HttpsURLConnection).apply {
                    connectTimeout = 5000
                    readTimeout = 5000
                }
                var bytesRead = 0L
                conn.inputStream.use { input ->
                    val buf = ByteArray(16384)
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        bytesRead += n
                    }
                }
                conn.disconnect()
                val seconds = (System.nanoTime() - t0) / 1_000_000_000.0
                if (seconds > 0 && bytesRead > 0) {
                    dlMbps = ((bytesRead * 8.0) / 1_000_000.0) / seconds
                    dataUsedKb += (bytesRead / 1024).toInt()
                }
            } catch (_: Exception) {}

            try {
                val uploadBytes = 262_144
                val payload = ByteArray(16384) { 0x4B }
                val t0 = System.nanoTime()
                val ulUrl = URL("https", SPEED_HOST, UP_PATH)
                val conn = (ulUrl.openConnection() as HttpsURLConnection).apply {
                    connectTimeout = 5000
                    readTimeout = 6000
                    requestMethod = "POST"
                    doOutput = true
                    setRequestProperty("Content-Type", "application/octet-stream")
                    setFixedLengthStreamingMode(uploadBytes)
                }
                var bytesSent = 0L
                conn.outputStream.use { output ->
                    while (bytesSent < uploadBytes) {
                        val chunk = minOf(payload.size.toLong(), uploadBytes - bytesSent).toInt()
                        output.write(payload, 0, chunk)
                        bytesSent += chunk
                    }
                    output.flush()
                }
                conn.responseCode
                conn.disconnect()
                val seconds = (System.nanoTime() - t0) / 1_000_000_000.0
                if (seconds > 0 && bytesSent > 0) {
                    ulMbps = ((bytesSent * 8.0) / 1_000_000.0) / seconds
                    dataUsedKb += (bytesSent / 1024).toInt()
                }
            } catch (_: Exception) {}
        }

        NetworkPerfResult(
            activeTransport = transportLabel,
            targetEndpoint = "$targetHost:443",
            latencyMs = avgLatency,
            jitterMs = jitter,
            packetLossPercent = lossPct,
            dnsLookupMs = dnsMs,
            httpsHandshakeMs = httpsMs,
            downloadMbps = dlMbps,
            uploadMbps = ulMbps,
            estimatedDataUsedKb = dataUsedKb,
            dnsServers = dnsServers,
            localInterfaceIps = localIps,
            timestampMs = now
        )
    }

    suspend fun runSpeedTest(
        targetHost: String = "1.1.1.1",
        onUpdate: (SpeedTestSnapshot) -> Unit = {}
    ): SpeedTestSnapshot = withContext(Dispatchers.IO) {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNet = cm?.activeNetwork
        val caps = activeNet?.let { cm.getNetworkCapabilities(it) }
        val transportLabel = when {
            caps == null -> "OFFLINE"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Mobile Data"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            else -> "Active"
        }

        var snap = SpeedTestSnapshot(
            phase = SpeedTestPhase.PING,
            progress = 0.05f,
            transportLabel = transportLabel,
            timestampMs = System.currentTimeMillis()
        )
        onUpdate(snap)

        if (caps == null) {
            snap = snap.copy(
                phase = SpeedTestPhase.ERROR,
                progress = 0f,
                errorMessage = "No active internet connection detected.",
                timestampMs = System.currentTimeMillis()
            )
            onUpdate(snap)
            return@withContext snap
        }

        // Phase 1: Ping & Jitter (5 TCP-443 probes)
        val rtts = mutableListOf<Double>()
        for (i in 0 until 5) {
            val startNs = System.nanoTime()
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(targetHost, 443), 1800)
                }
                rtts.add((System.nanoTime() - startNs) / 1_000_000.0)
            } catch (_: Exception) {}
            val curPing = if (rtts.isNotEmpty()) rtts.average() else null
            val curJitter = if (rtts.size >= 2) {
                var sum = 0.0
                for (j in 1 until rtts.size) sum += abs(rtts[j] - rtts[j - 1])
                sum / (rtts.size - 1)
            } else if (rtts.size == 1) 0.0 else null
            snap = snap.copy(
                progress = 0.05f + ((i + 1) / 5f) * 0.15f,
                pingMs = curPing,
                jitterMs = curJitter
            )
            onUpdate(snap)
        }

        // Phase 2: Download Speed (up to 5 MB or 6.5s max)
        snap = snap.copy(phase = SpeedTestPhase.DOWNLOAD, progress = 0.22f, liveMbps = 0.0)
        onUpdate(snap)

        var totalBytesUsed = 0L
        var dlMbps: Double? = null
        var dlError: String? = null
        try {
            val targetBytes = 5_242_880L
            val maxDurationMs = 6_500L
            val dlUrl = URL("https", SPEED_HOST, "$DOWN_PATH?bytes=$targetBytes")
            val conn = (dlUrl.openConnection() as HttpsURLConnection).apply {
                connectTimeout = 5000
                readTimeout = 6000
                setRequestProperty("Cache-Control", "no-cache")
            }
            val startNs = System.nanoTime()
            var bytesRead = 0L
            var lastEmitMs = 0L
            conn.inputStream.use { input ->
                val buf = ByteArray(16_384)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    bytesRead += n
                    val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                    if (elapsedMs - lastEmitMs >= 150L) {
                        lastEmitMs = elapsedMs
                        val sec = elapsedMs.coerceAtLeast(1L) / 1000.0
                        val mbps = ((bytesRead * 8.0) / 1_000_000.0) / sec
                        val frac = maxOf(
                            bytesRead.toFloat() / targetBytes.toFloat(),
                            elapsedMs.toFloat() / maxDurationMs.toFloat()
                        ).coerceIn(0f, 1f)
                        snap = snap.copy(
                            progress = 0.22f + frac * 0.38f,
                            downloadMbps = mbps,
                            liveMbps = mbps,
                            dataUsedMb = (totalBytesUsed + bytesRead) / 1_048_576.0
                        )
                        onUpdate(snap)
                    }
                    if (elapsedMs >= maxDurationMs) break
                }
            }
            conn.disconnect()
            val totalSec = (System.nanoTime() - startNs) / 1_000_000_000.0
            if (bytesRead > 0 && totalSec > 0.0) {
                dlMbps = ((bytesRead * 8.0) / 1_000_000.0) / totalSec
                totalBytesUsed += bytesRead
            }
        } catch (e: Exception) {
            dlError = e.message ?: "Download test failed"
        }

        snap = snap.copy(
            phase = SpeedTestPhase.UPLOAD,
            progress = 0.62f,
            downloadMbps = dlMbps,
            liveMbps = 0.0,
            dataUsedMb = totalBytesUsed / 1_048_576.0
        )
        onUpdate(snap)

        // Phase 3: Upload Speed (up to 2 MB or 6.5s max)
        var ulMbps: Double? = null
        var ulError: String? = null
        try {
            val targetBytes = 2_097_152L
            val maxDurationMs = 6_500L
            val chunk = ByteArray(16_384) { 0x4B }
            val ulUrl = URL("https", SPEED_HOST, UP_PATH)
            val conn = (ulUrl.openConnection() as HttpsURLConnection).apply {
                connectTimeout = 5000
                readTimeout = 8000
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", "application/octet-stream")
                setChunkedStreamingMode(16_384)
            }
            val startNs = System.nanoTime()
            var bytesSent = 0L
            var lastEmitMs = 0L
            conn.outputStream.use { output ->
                while (bytesSent < targetBytes) {
                    val toWrite = minOf(chunk.size.toLong(), targetBytes - bytesSent).toInt()
                    output.write(chunk, 0, toWrite)
                    bytesSent += toWrite
                    val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                    if (elapsedMs - lastEmitMs >= 150L) {
                        lastEmitMs = elapsedMs
                        val sec = elapsedMs.coerceAtLeast(1L) / 1000.0
                        val mbps = ((bytesSent * 8.0) / 1_000_000.0) / sec
                        val frac = maxOf(
                            bytesSent.toFloat() / targetBytes.toFloat(),
                            elapsedMs.toFloat() / maxDurationMs.toFloat()
                        ).coerceIn(0f, 1f)
                        snap = snap.copy(
                            progress = 0.62f + frac * 0.36f,
                            uploadMbps = mbps,
                            liveMbps = mbps,
                            dataUsedMb = (totalBytesUsed + bytesSent) / 1_048_576.0
                        )
                        onUpdate(snap)
                    }
                    if (elapsedMs >= maxDurationMs) break
                }
                output.flush()
            }
            try { conn.responseCode } catch (_: Exception) {}
            conn.disconnect()
            val totalSec = (System.nanoTime() - startNs) / 1_000_000_000.0
            if (bytesSent > 0 && totalSec > 0.0) {
                ulMbps = ((bytesSent * 8.0) / 1_000_000.0) / totalSec
                totalBytesUsed += bytesSent
            }
        } catch (e: Exception) {
            ulError = e.message ?: "Upload test failed"
        }

        val finalPhase = if (dlMbps == null && ulMbps == null) SpeedTestPhase.ERROR else SpeedTestPhase.DONE
        val finalErr = if (finalPhase == SpeedTestPhase.ERROR) (dlError ?: ulError ?: "Speed test unreachable") else null
        snap = snap.copy(
            phase = finalPhase,
            progress = if (finalPhase == SpeedTestPhase.DONE) 1f else 0f,
            downloadMbps = dlMbps,
            uploadMbps = ulMbps,
            liveMbps = null,
            dataUsedMb = totalBytesUsed / 1_048_576.0,
            errorMessage = finalErr,
            timestampMs = System.currentTimeMillis()
        )
        onUpdate(snap)
        snap
    }

    private fun collectLocalInterfaceIps(): List<String> {
        val result = mutableListOf<String>()
        try {
            val interfaces = Collections.list(NetworkInterface.getNetworkInterfaces())
            for (nif in interfaces) {
                if (!nif.isUp || nif.isLoopback) continue
                val addrs = Collections.list(nif.inetAddresses)
                for (addr in addrs) {
                    val host = addr.hostAddress ?: continue
                    if (!host.contains("%")) {
                        result.add("${nif.name}: $host")
                    }
                }
            }
        } catch (_: Exception) {}
        return result
    }
}

class KaelIntelligenceEngine {

    fun scoreCellular(
        cell: CellularSnapshot,
        perf: NetworkPerfResult?,
        recentSamplesCount: Int
    ): PillarScores {
        val rsrp = cell.primaryRsrpDbm
        val sinr = cell.primarySinrDb
        val radioScore = when {
            rsrp == null -> 30
            rsrp >= -85 -> 95
            rsrp >= -95 -> 82
            rsrp >= -105 -> 65
            rsrp >= -115 -> 42
            else -> 20
        }.let { base ->
            if (sinr != null && sinr < 0) (base - 15).coerceAtLeast(10)
            else if (sinr != null && sinr >= 15) (base + 5).coerceAtMost(100)
            else base
        }

        val perfScore = computePerfScore(perf)
        val stabilityScore = computeStabilityScore(perf)
        val confidenceScore = computeConfidenceScore(
            hasRadioMetric = rsrp != null,
            hasPerfMetric = perf?.latencyMs != null,
            sampleCount = recentSamplesCount
        )
        val composite = ((radioScore * 0.30) + (perfScore * 0.40) + (stabilityScore * 0.20) + (confidenceScore * 0.10)).roundToInt()

        return PillarScores(
            radioQualityScore = radioScore,
            internetPerformanceScore = perfScore,
            stabilityScore = stabilityScore,
            confidenceScore = confidenceScore,
            compositeScore = composite
        )
    }

    fun scoreWifi(
        wifi: WifiSnapshot,
        perf: NetworkPerfResult?,
        recentSamplesCount: Int
    ): PillarScores {
        if (!wifi.isConnected || wifi.rssiDbm == null) {
            return PillarScores(0, 0, 0, 50, 0)
        }
        val rssi = wifi.rssiDbm
        val radioScore = when {
            rssi >= -55 -> 96
            rssi >= -67 -> 84
            rssi >= -75 -> 64
            rssi >= -82 -> 38
            else -> 18
        }
        val perfScore = computePerfScore(perf)
        val stabilityScore = computeStabilityScore(perf)
        val confidenceScore = computeConfidenceScore(
            hasRadioMetric = true,
            hasPerfMetric = perf?.latencyMs != null,
            sampleCount = recentSamplesCount
        )
        val composite = ((radioScore * 0.30) + (perfScore * 0.40) + (stabilityScore * 0.20) + (confidenceScore * 0.10)).roundToInt()

        return PillarScores(
            radioQualityScore = radioScore,
            internetPerformanceScore = perfScore,
            stabilityScore = stabilityScore,
            confidenceScore = confidenceScore,
            compositeScore = composite
        )
    }

    fun generateRecommendation(
        cell: CellularSnapshot,
        wifi: WifiSnapshot,
        perf: NetworkPerfResult?,
        surveyPoints: List<SurveyPoint>
    ): RecommendationReport {
        val sampleCount = (surveyPoints.size + 1).coerceAtLeast(1)
        val cellPillar = scoreCellular(cell, perf, sampleCount)
        val wifiPillar = scoreWifi(wifi, perf, sampleCount)

        val bestConn = when {
            !wifi.isConnected && cell.primaryRsrpDbm != null ->
                "CELLULAR (${cell.activeOperator} ${cell.networkTypeLabel})"
            wifi.isConnected && perf != null && perf.packetLossPercent >= 10.0 && (cell.primaryRsrpDbm ?: -120) >= -105 ->
                "CELLULAR (${cell.activeOperator} ${cell.networkTypeLabel}) — Recommended over Wi-Fi due to packet loss"
            wifiPillar.compositeScore >= cellPillar.compositeScore && wifi.isConnected ->
                "WI-FI (${wifi.currentSsid} • ${wifi.bandLabel})"
            else ->
                "CELLULAR (${cell.activeOperator} ${cell.networkTypeLabel})"
        }

        val bestSpot = surveyPoints.maxByOrNull {
            maxOf(it.cellularScores.compositeScore, it.wifiScores.compositeScore)
        }
        val mostStableLocation = bestSpot?.let {
            "${it.label} (Score ${maxOf(it.cellularScores.compositeScore, it.wifiScores.compositeScore)}/100)"
        } ?: "Current Position (Record 2+ survey spots to compare locations)"

        val lowestLatPoint = surveyPoints.filter { it.latencyMs != null }.minByOrNull { it.latencyMs!! }
        val lowestLatencySummary = lowestLatPoint?.let {
            "${it.latencyMs?.roundToInt()} ms at ${it.label}"
        } ?: perf?.latencyMs?.let { "${it.roundToInt()} ms (${perf.activeTransport})" } ?: "Run survey to measure"

        val bestTpPoint = surveyPoints.filter { it.throughputMbps != null }.maxByOrNull { it.throughputMbps!! }
        val bestThroughputSummary = bestTpPoint?.let {
            "${"%.1f".format(it.throughputMbps)} Mbps at ${it.label}"
        } ?: perf?.downloadMbps?.let { "${"%.1f".format(it)} Mbps (${perf.activeTransport})" } ?: "Opt-in throughput test ready"

        val reasoning = buildString {
            val rsrpText = cell.primaryRsrpDbm?.let { "$it dBm RSRP" } ?: "RSRP unavailable"
            val rssiText = wifi.rssiDbm?.let { "$it dBm RSSI (${wifi.bandLabel})" } ?: "Wi-Fi disconnected"
            val latText = perf?.latencyMs?.let { "${it.roundToInt()} ms RTT" } ?: "untested RTT"
            val lossText = perf?.let { "${it.packetLossPercent.roundToInt()}% loss" } ?: "untested loss"
            append("Radio: Cellular [$rsrpText] vs Wi-Fi [$rssiText]. ")
            append("Active path (${perf?.activeTransport ?: "NONE"}) measured $latText with $lossText. ")
            if (wifi.isConnected && (perf?.latencyMs ?: 0.0) > 100.0 && (cell.primaryRsrpDbm ?: -120) >= -102) {
                append("Even though Wi-Fi RSSI is strong, high latency/backhaul delay makes Cellular the more responsive choice.")
            } else if (wifi.isConnected && wifi.bandLabel == "2.4 GHz" && wifi.nearbyAps.any { it.bandLabel == "5 GHz" }) {
                append("Current connection uses 2.4 GHz; switching to a 5 GHz BSSID will reduce co-channel interference.")
            } else {
                append("Ranking weights Internet Performance (40%), Radio Quality (30%), Stability (20%), and Sample Confidence (10%).")
            }
        }

        val actions = buildList {
            if (!cell.permissionGranted) {
                add("Grant Phone & Fine Location permissions to unlock hardware RSRP/RSRQ/SINR readings.")
            }
            if (wifi.isConnected && (wifi.rssiDbm ?: -100) < -72) {
                add("Wi-Fi RSSI is ${wifi.rssiDbm} dBm: move closer to the AP or test another spot with [Start Location Survey].")
            }
            if ((perf?.packetLossPercent ?: 0.0) > 0.0) {
                add("Packet loss detected (${perf?.packetLossPercent?.roundToInt()}%): compare SIM mobile data against Wi-Fi before starting latency-sensitive work.")
            }
            if (surveyPoints.size < 2) {
                add("Log at least 2 physical locations in Find Better Signal to map and rank your room or field coverage.")
            }
        }

        return RecommendationReport(
            bestMeasuredConnection = bestConn,
            mostStableLocation = mostStableLocation,
            lowestLatencySummary = lowestLatencySummary,
            bestThroughputSummary = bestThroughputSummary,
            primaryReasoning = reasoning,
            actionableSteps = actions,
            cellularPillar = cellPillar,
            wifiPillar = wifiPillar,
            timestampMs = System.currentTimeMillis()
        )
    }

    private fun computePerfScore(perf: NetworkPerfResult?): Int {
        if (perf == null || perf.latencyMs == null) return 40
        val lat = perf.latencyMs
        val latScore = when {
            lat <= 25.0 -> 96
            lat <= 50.0 -> 85
            lat <= 90.0 -> 68
            lat <= 160.0 -> 45
            else -> 22
        }
        val lossPenalty = (perf.packetLossPercent * 1.8).roundToInt()
        return (latScore - lossPenalty).coerceIn(5, 100)
    }

    private fun computeStabilityScore(perf: NetworkPerfResult?): Int {
        if (perf == null || perf.jitterMs == null) return 50
        val j = perf.jitterMs
        val base = when {
            j <= 5.0 -> 95
            j <= 15.0 -> 82
            j <= 35.0 -> 62
            else -> 35
        }
        val lossPenalty = (perf.packetLossPercent * 1.5).roundToInt()
        return (base - lossPenalty).coerceIn(10, 100)
    }

    private fun computeConfidenceScore(
        hasRadioMetric: Boolean,
        hasPerfMetric: Boolean,
        sampleCount: Int
    ): Int {
        var score = 30
        if (hasRadioMetric) score += 25
        if (hasPerfMetric) score += 25
        score += (sampleCount * 5).coerceAtMost(20)
        return score.coerceIn(10, 100)
    }
}

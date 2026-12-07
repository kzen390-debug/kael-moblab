package ai.kael.moblab.ui

import ai.kael.moblab.engine.NetworkBoostReport
import ai.kael.moblab.model.CellularSnapshot
import ai.kael.moblab.model.SimSlotReading
import ai.kael.moblab.model.WifiSnapshot
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.Pause
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.SimCard
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.roundToInt

private val OscBg = Color(0xFF041016)
private val OscGridMajor = Color(0x3334D399)
private val OscGridMinor = Color(0x1634D399)
private val GlassCardFillTop = Color(0x24FFFFFF)
private val GlassCardFillBottom = Color(0x0AFFFFFF)
private val GlassCardBorderTop = Color(0x42FFFFFF)
private val GlassCardBorderBottom = Color(0x0DFFFFFF)
private val GlassSubFill = Color(0x14FFFFFF)

private val AccentEmerald = Color(0xFF34D399)
private val AccentCyan = Color(0xFF38BDF8)
private val AccentAmber = Color(0xFFFBBF24)
private val AccentCoral = Color(0xFFF87171)
private val AccentDeep = Color(0xFF060913)
private val LabelBright = Color(0xFFF8FAFC)
private val LabelSoft = Color(0xFFCBD5E1)
private val LabelDim = Color(0xFF94A3B8)

@Composable
fun SignalOscilloscopeCard(
    cellSnap: CellularSnapshot,
    wifiSnap: WifiSnapshot,
    sim1History: List<Int>,
    sim2History: List<Int>,
    wifiHistory: List<Int>,
    isRunning: Boolean,
    intervalMs: Long,
    onToggleRunning: () -> Unit,
    onSelectInterval: (Long) -> Unit,
    onClearTrace: () -> Unit
) {
    val sim1 = cellSnap.simReadings.getOrNull(0)
    val sim2 = cellSnap.simReadings.getOrNull(1)
    val primarySeries = when {
        wifiSnap.isConnected && wifiHistory.isNotEmpty() -> wifiHistory
        sim1History.isNotEmpty() -> sim1History
        else -> sim2History
    }
    val curVal = primarySeries.lastOrNull()
    val peakVal = primarySeries.maxOrNull()
    val minVal = primarySeries.minOrNull()
    val avgVal = if (primarySeries.isNotEmpty()) primarySeries.average().roundToInt() else null
    val deltaVal = if (primarySeries.size >= 2) primarySeries.last() - primarySeries.first() else null

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(Brush.linearGradient(listOf(GlassCardFillTop, GlassCardFillBottom)))
            .border(
                1.dp,
                Brush.linearGradient(listOf(GlassCardBorderTop, GlassCardBorderBottom)),
                RoundedCornerShape(24.dp)
            )
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Header Row
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Live Signal Oscilloscope",
                    color = LabelBright,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Continuous real-time RF trace across all active SIMs & Wi-Fi",
                    color = LabelSoft,
                    fontSize = 11.sp
                )
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .background((if (isRunning) AccentEmerald else AccentAmber).copy(alpha = 0.16f))
                    .border(1.dp, (if (isRunning) AccentEmerald else AccentAmber).copy(alpha = 0.5f), RoundedCornerShape(50))
                    .padding(horizontal = 10.dp, vertical = 4.dp)
            ) {
                Text(
                    text = if (isRunning) "LIVE ${intervalMs / 1000.0}s" else "PAUSED",
                    color = if (isRunning) AccentEmerald else AccentAmber,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }

        // CRT Oscilloscope Screen
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(148.dp)
                .clip(RoundedCornerShape(16.dp))
                .background(OscBg)
                .border(1.dp, AccentEmerald.copy(alpha = 0.35f), RoundedCornerShape(16.dp))
                .padding(horizontal = 8.dp, vertical = 8.dp)
        ) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val minDbm = -125f
                val maxDbm = -45f
                val span = (maxDbm - minDbm).coerceAtLeast(1f)
                val leftPad = 36.dp.toPx()
                val plotW = (size.width - leftPad).coerceAtLeast(1f)

                // Horizontal graticule lines (minor + major)
                for (i in 0..8) {
                    val y = size.height * (i / 8f)
                    drawLine(
                        color = if (i % 2 == 0) OscGridMajor else OscGridMinor,
                        start = Offset(leftPad, y),
                        end = Offset(size.width, y),
                        strokeWidth = if (i % 2 == 0) 1.5f else 1f
                    )
                }
                // Vertical time-division lines
                for (i in 0..10) {
                    val x = leftPad + plotW * (i / 10f)
                    drawLine(
                        color = if (i % 2 == 0) OscGridMajor else OscGridMinor,
                        start = Offset(x, 0f),
                        end = Offset(x, size.height),
                        strokeWidth = if (i % 2 == 0) 1.5f else 1f
                    )
                }

                fun drawOscTrace(values: List<Int>, traceColor: Color) {
                    if (values.isEmpty()) return
                    val maxPoints = 60
                    val stepX = plotW / (maxPoints - 1).coerceAtLeast(1)
                    val offsetIdx = (maxPoints - values.size).coerceAtLeast(0)
                    val path = Path()
                    var headX = leftPad
                    var headY = size.height / 2f

                    values.forEachIndexed { idx, dbm ->
                        val norm = ((dbm.toFloat() - minDbm) / span).coerceIn(0f, 1f)
                        val x = leftPad + (offsetIdx + idx) * stepX
                        val y = size.height * (1f - norm)
                        if (idx == 0) path.moveTo(x, y) else path.lineTo(x, y)
                        headX = x
                        headY = y
                    }

                    if (values.size >= 2) {
                        // Soft phosphor glow behind trace
                        drawPath(
                            path = path,
                            color = traceColor.copy(alpha = 0.28f),
                            style = Stroke(width = 10f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                        )
                        // Sharp oscilloscope beam
                        drawPath(
                            path = path,
                            color = traceColor,
                            style = Stroke(width = 3.5f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                        )
                    }
                    // Leading beam dot
                    drawCircle(
                        color = traceColor.copy(alpha = 0.35f),
                        radius = 12f,
                        center = Offset(headX, headY)
                    )
                    drawCircle(
                        color = Color.White,
                        radius = 4.5f,
                        center = Offset(headX, headY)
                    )
                }

                drawOscTrace(sim1History, AccentAmber)
                drawOscTrace(sim2History, AccentCyan)
                drawOscTrace(wifiHistory, AccentEmerald)
            }

            // Y-axis dBm scale labels
            Column(
                modifier = Modifier
                    .fillMaxHeight()
                    .width(34.dp),
                verticalArrangement = Arrangement.SpaceBetween
            ) {
                Text("-45", color = AccentEmerald.copy(alpha = 0.7f), fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                Text("-72", color = AccentEmerald.copy(alpha = 0.6f), fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                Text("-98", color = AccentEmerald.copy(alpha = 0.6f), fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                Text("-125", color = AccentEmerald.copy(alpha = 0.7f), fontSize = 9.sp, fontFamily = FontFamily.Monospace)
            }
        }

        // Live Channel Legend Row (SIM 1, SIM 2, Wi-Fi)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (sim1 != null) {
                OscLegendChip(
                    label = "SIM${sim1.slotIndex} ${sim1.carrierName.take(8)}: ${sim1.rsrpDbm?.let { "${it}dBm" } ?: "${sim1.signalBars}b"}",
                    color = AccentAmber,
                    modifier = Modifier.weight(1f)
                )
            }
            if (sim2 != null) {
                OscLegendChip(
                    label = "SIM${sim2.slotIndex} ${sim2.carrierName.take(8)}: ${sim2.rsrpDbm?.let { "${it}dBm" } ?: "${sim2.signalBars}b"}",
                    color = AccentCyan,
                    modifier = Modifier.weight(1f)
                )
            }
            if (wifiSnap.isConnected) {
                OscLegendChip(
                    label = "Wi-Fi: ${wifiSnap.rssiDbm?.let { "${it}dBm" } ?: "ON"}",
                    color = AccentEmerald,
                    modifier = Modifier.weight(1f)
                )
            }
        }

        // Real-Time Stats Row (Current, Peak, Min, Avg, Delta)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(GlassSubFill)
                .padding(horizontal = 10.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            OscStatCell("NOW", curVal?.let { "$it" } ?: "—", LabelBright)
            OscStatCell("PEAK", peakVal?.let { "$it" } ?: "—", AccentEmerald)
            OscStatCell("MIN", minVal?.let { "$it" } ?: "—", AccentCoral)
            OscStatCell("AVG", avgVal?.let { "$it" } ?: "—", AccentCyan)
            val dStr = when {
                deltaVal == null -> "—"
                deltaVal > 0 -> "+$deltaVal"
                else -> "$deltaVal"
            }
            OscStatCell("Δ dB", dStr, if ((deltaVal ?: 0) >= 0) AccentEmerald else AccentCoral)
        }

        // Controls Row (Play/Pause, Sampling Speed, Clear)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Button(
                onClick = onToggleRunning,
                shape = RoundedCornerShape(12.dp),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (isRunning) AccentEmerald else AccentAmber,
                    contentColor = AccentDeep
                ),
                modifier = Modifier.height(36.dp)
            ) {
                Icon(
                    imageVector = if (isRunning) Icons.Outlined.Pause else Icons.Outlined.PlayArrow,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text(
                    text = if (isRunning) "Pause" else "Start",
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    softWrap = false
                )
            }

            listOf(500L to "0.5s", 1000L to "1s", 2000L to "2s").forEach { (ms, lbl) ->
                val selected = intervalMs == ms
                Box(
                    modifier = Modifier
                        .height(36.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(if (selected) AccentCyan.copy(alpha = 0.22f) else GlassSubFill)
                        .border(1.dp, if (selected) AccentCyan else GlassCardBorderBottom, RoundedCornerShape(10.dp))
                        .clickable { onSelectInterval(ms) }
                        .padding(horizontal = 10.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = lbl,
                        color = if (selected) AccentCyan else LabelSoft,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }

            Spacer(modifier = Modifier.weight(1f))

            OutlinedButton(
                onClick = onClearTrace,
                shape = RoundedCornerShape(12.dp),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                modifier = Modifier.height(36.dp)
            ) {
                Text("Clear", color = LabelSoft, fontSize = 11.sp, maxLines = 1, softWrap = false)
            }
        }
    }
}

@Composable
private fun OscLegendChip(label: String, color: Color, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(color.copy(alpha = 0.12f))
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(10.dp))
            .padding(horizontal = 8.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        Box(
            modifier = Modifier
                .size(7.dp)
                .clip(RoundedCornerShape(50))
                .background(color)
        )
        Text(
            text = label,
            color = LabelBright,
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun OscStatCell(title: String, value: String, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(title, color = LabelDim, fontSize = 9.sp, fontWeight = FontWeight.SemiBold)
        Text(value, color = color, fontSize = 12.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
    }
}

@Composable
fun MultiSimNetworksCard(
    simReadings: List<SimSlotReading>,
    onOpenSimSettings: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(Brush.linearGradient(listOf(GlassCardFillTop, GlassCardFillBottom)))
            .border(
                1.dp,
                Brush.linearGradient(listOf(GlassCardBorderTop, GlassCardBorderBottom)),
                RoundedCornerShape(24.dp)
            )
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "All Detected SIM Networks",
                    color = LabelBright,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "${simReadings.size} active SIM slot(s) monitored simultaneously",
                    color = LabelSoft,
                    fontSize = 11.sp
                )
            }
            TextButton(onClick = onOpenSimSettings) {
                Text("SIM Settings", color = AccentCyan, fontSize = 11.sp, maxLines = 1, softWrap = false)
            }
        }

        if (simReadings.isEmpty()) {
            Text(
                text = "No active SIM cards reported yet. Grant Phone & Location permissions and tap Sync.",
                color = LabelSoft,
                fontSize = 12.sp
            )
        } else {
            simReadings.forEach { sim ->
                val accent = if (sim.slotIndex == 1) AccentAmber else AccentCyan
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(GlassSubFill)
                        .border(1.dp, accent.copy(alpha = 0.35f), RoundedCornerShape(14.dp))
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Outlined.SimCard, contentDescription = null, tint = accent, modifier = Modifier.size(16.dp))
                            Text(
                                text = "SIM ${sim.slotIndex} • ${sim.carrierName}",
                                color = LabelBright,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (sim.isActiveDataSim) {
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(50))
                                        .background(AccentEmerald.copy(alpha = 0.18f))
                                        .padding(horizontal = 8.dp, vertical = 2.dp)
                                ) {
                                    Text("DATA", color = AccentEmerald, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(50))
                                    .background(accent.copy(alpha = 0.18f))
                                    .padding(horizontal = 8.dp, vertical = 2.dp)
                            ) {
                                Text(sim.networkTech, color = accent, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                    Text(
                        text = "Signal: ${sim.rsrpDbm?.let { "$it dBm" } ?: "—"} • Bars: ${sim.signalBars}/4" +
                            (sim.sinrDb?.let { " • SINR: $it dB" } ?: "") +
                            (sim.rsrqDb?.let { " • RSRQ: $it dB" } ?: ""),
                        color = LabelSoft,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        text = sim.cellIdentitySummary,
                        color = LabelDim,
                        fontSize = 10.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
fun NetworkBoosterCard(
    report: NetworkBoostReport?,
    isBoosting: Boolean,
    onRunBoost: () -> Unit,
    onOpenDnsSettings: () -> Unit,
    onOpenSimSettings: () -> Unit,
    onOpenWifiSettings: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(Brush.linearGradient(listOf(GlassCardFillTop, GlassCardFillBottom)))
            .border(
                1.dp,
                Brush.linearGradient(listOf(GlassCardBorderTop, GlassCardBorderBottom)),
                RoundedCornerShape(24.dp)
            )
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Network Booster & DNS Optimizer",
                    color = LabelBright,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Refreshes all SIM modems, benchmarks fastest DNS & ranks best network path",
                    color = LabelSoft,
                    fontSize = 11.sp
                )
            }
        }

        Button(
            onClick = onRunBoost,
            enabled = !isBoosting,
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = AccentEmerald,
                contentColor = AccentDeep
            ),
            modifier = Modifier
                .fillMaxWidth()
                .height(44.dp)
        ) {
            Icon(
                imageVector = if (isBoosting) Icons.Outlined.Refresh else Icons.Outlined.Bolt,
                contentDescription = null,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(6.dp))
            Text(
                text = if (isBoosting) "Refreshing Radios & Benchmarking DNS..." else "Boost & Optimize Connection",
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp,
                maxLines = 1,
                softWrap = false
            )
        }

        if (report != null) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(GlassSubFill)
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                val beforeStr = report.beforePingMs?.let { "${it.roundToInt()} ms" } ?: "—"
                val afterStr = report.afterPingMs?.let { "${it.roundToInt()} ms" } ?: "—"
                Text(
                    text = "Latency Check: Before $beforeStr → After $afterStr",
                    color = AccentEmerald,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = report.simComparisonSummary,
                    color = LabelBright,
                    fontSize = 11.sp
                )
                Text(
                    text = report.wifiRefreshSummary,
                    color = LabelSoft,
                    fontSize = 11.sp
                )

                if (report.dnsResults.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "Live DNS Speed Benchmark",
                        color = AccentCyan,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    report.dnsResults.forEachIndexed { idx, dns ->
                        val isBest = idx == 0 && dns.reachable
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "${if (isBest) "★ " else "• "}${dns.providerName} (${dns.privateDnsHostname})",
                                color = if (isBest) AccentEmerald else LabelSoft,
                                fontSize = 11.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                text = dns.latencyMs?.let { "${it} ms" } ?: "Timeout",
                                color = if (isBest) AccentEmerald else LabelDim,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = if (isBest) FontWeight.Bold else FontWeight.Normal
                            )
                        }
                    }
                }

                report.recommendations.forEach { rec ->
                    Text("• $rec", color = LabelSoft, fontSize = 11.sp)
                }
            }
        }

        // 1-Tap Android System Optimization Shortcuts
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = onOpenDnsSettings,
                shape = RoundedCornerShape(12.dp),
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(36.dp)
            ) {
                Text("Private DNS", color = AccentCyan, fontSize = 11.sp, maxLines = 1, softWrap = false)
            }
            OutlinedButton(
                onClick = onOpenSimSettings,
                shape = RoundedCornerShape(12.dp),
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(36.dp)
            ) {
                Text("SIM / 4G-5G", color = AccentAmber, fontSize = 11.sp, maxLines = 1, softWrap = false)
            }
            OutlinedButton(
                onClick = onOpenWifiSettings,
                shape = RoundedCornerShape(12.dp),
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(36.dp)
            ) {
                Text("Wi-Fi", color = AccentEmerald, fontSize = 11.sp, maxLines = 1, softWrap = false)
            }
        }
    }
}

package ai.kael.moblab.ui

import ai.kael.moblab.engine.SpeedTestPhase
import ai.kael.moblab.engine.SpeedTestSnapshot
import ai.kael.moblab.model.CellularSnapshot
import ai.kael.moblab.model.WifiSnapshot
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ArrowDownward
import androidx.compose.material.icons.outlined.ArrowUpward
import androidx.compose.material.icons.outlined.Speed
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale
import kotlin.math.roundToInt

private val SpeedCardFillTop = Color(0x24FFFFFF)
private val SpeedCardFillBottom = Color(0x0AFFFFFF)
private val SpeedCardBorderTop = Color(0x42FFFFFF)
private val SpeedCardBorderBottom = Color(0x0DFFFFFF)
private val SpeedSubFill = Color(0x14FFFFFF)

private val SpeedEmerald = Color(0xFF34D399)
private val SpeedCyan = Color(0xFF38BDF8)
private val SpeedAmber = Color(0xFFFBBF24)
private val SpeedCoral = Color(0xFFF87171)
private val SpeedDeep = Color(0xFF060913)
private val SpeedTextBright = Color(0xFFF8FAFC)
private val SpeedTextSoft = Color(0xFFCBD5E1)
private val SpeedTextDim = Color(0xFF94A3B8)

@Composable
fun NetworkSpeedTestCard(
    snapshot: SpeedTestSnapshot,
    isRunning: Boolean,
    cellSnap: CellularSnapshot,
    wifiSnap: WifiSnapshot,
    onRunSpeedTest: () -> Unit
) {
    val animatedProgress by animateFloatAsState(
        targetValue = snapshot.progress.coerceIn(0f, 1f),
        animationSpec = tween(durationMillis = 220),
        label = "SpeedTestProgress"
    )

    val phaseLabel = when (snapshot.phase) {
        SpeedTestPhase.IDLE -> "Ready"
        SpeedTestPhase.PING -> "Ping..."
        SpeedTestPhase.DOWNLOAD -> "Downloading..."
        SpeedTestPhase.UPLOAD -> "Uploading..."
        SpeedTestPhase.DONE -> "Complete"
        SpeedTestPhase.ERROR -> "Error"
    }

    val phaseColor = when (snapshot.phase) {
        SpeedTestPhase.IDLE -> SpeedTextSoft
        SpeedTestPhase.PING -> SpeedAmber
        SpeedTestPhase.DOWNLOAD -> SpeedEmerald
        SpeedTestPhase.UPLOAD -> SpeedCyan
        SpeedTestPhase.DONE -> SpeedEmerald
        SpeedTestPhase.ERROR -> SpeedCoral
    }

    val activeSignalLabel = if (wifiSnap.isConnected && wifiSnap.rssiDbm != null) {
        "Wi-Fi ${wifiSnap.rssiDbm} dBm"
    } else if (cellSnap.primaryRsrpDbm != null) {
        "${cellSnap.networkTypeLabel} ${cellSnap.primaryRsrpDbm} dBm"
    } else {
        "No Signal"
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(Brush.linearGradient(listOf(SpeedCardFillTop, SpeedCardFillBottom)))
            .border(
                1.dp,
                Brush.linearGradient(listOf(SpeedCardBorderTop, SpeedCardBorderBottom)),
                RoundedCornerShape(24.dp)
            )
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Header Row
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Network Speed Test",
                    color = SpeedTextBright,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Live Download & Upload throughput in Mbps",
                    color = SpeedTextDim,
                    fontSize = 12.sp
                )
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .background(phaseColor.copy(alpha = 0.16f))
                    .border(1.dp, phaseColor.copy(alpha = 0.45f), RoundedCornerShape(50))
                    .padding(horizontal = 10.dp, vertical = 4.dp)
            ) {
                Text(
                    text = phaseLabel,
                    color = phaseColor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }

        // Dual Download / Upload Mbps Tiles
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            SpeedMetricBox(
                modifier = Modifier.weight(1f),
                title = "DOWNLOAD",
                valueMbps = snapshot.downloadMbps,
                accentColor = SpeedEmerald,
                isActive = snapshot.phase == SpeedTestPhase.DOWNLOAD,
                isUpload = false
            )
            SpeedMetricBox(
                modifier = Modifier.weight(1f),
                title = "UPLOAD",
                valueMbps = snapshot.uploadMbps,
                accentColor = SpeedCyan,
                isActive = snapshot.phase == SpeedTestPhase.UPLOAD,
                isUpload = true
            )
        }

        // Progress Bar while testing
        if (isRunning) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    val liveText = when (snapshot.phase) {
                        SpeedTestPhase.PING -> "Measuring latency & jitter..."
                        SpeedTestPhase.DOWNLOAD -> "Live DL: ${formatMbps(snapshot.liveMbps)} Mbps"
                        SpeedTestPhase.UPLOAD -> "Live UL: ${formatMbps(snapshot.liveMbps)} Mbps"
                        else -> "Running speed test..."
                    }
                    Text(
                        text = liveText,
                        color = phaseColor,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "${(animatedProgress * 100f).roundToInt()}%",
                        color = SpeedTextDim,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
                LinearProgressIndicator(
                    progress = { animatedProgress },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(6.dp)
                        .clip(RoundedCornerShape(50)),
                    color = phaseColor,
                    trackColor = Color(0x26FFFFFF)
                )
            }
        }

        // Secondary Telemetry Strip (Ping, Jitter, Live Signal)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(SpeedSubFill)
                .padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            SpeedMiniStat(
                label = "Ping",
                value = snapshot.pingMs?.let { "${it.roundToInt()} ms" } ?: "--"
            )
            SpeedMiniStat(
                label = "Jitter",
                value = snapshot.jitterMs?.let { "${it.roundToInt()} ms" } ?: "--"
            )
            SpeedMiniStat(
                label = "Live Signal",
                value = activeSignalLabel
            )
        }

        if (!snapshot.errorMessage.isNullOrBlank()) {
            Text(
                text = snapshot.errorMessage,
                color = SpeedCoral,
                fontSize = 12.sp
            )
        }

        // Action Button
        Button(
            onClick = onRunSpeedTest,
            enabled = !isRunning,
            modifier = Modifier
                .fillMaxWidth()
                .height(44.dp),
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = SpeedEmerald,
                contentColor = SpeedDeep,
                disabledContainerColor = SpeedEmerald.copy(alpha = 0.35f),
                disabledContentColor = SpeedTextBright
            )
        ) {
            if (isRunning) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                    color = SpeedTextBright
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Testing Network Speed...",
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp
                )
            } else {
                Icon(
                    imageVector = Icons.Outlined.Speed,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = if (snapshot.phase == SpeedTestPhase.DONE) "Run Speed Test Again" else "Check Speed (Download & Upload)",
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp
                )
            }
        }
    }
}

@Composable
private fun SpeedMetricBox(
    modifier: Modifier = Modifier,
    title: String,
    valueMbps: Double?,
    accentColor: Color,
    isActive: Boolean,
    isUpload: Boolean
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(16.dp))
            .background(if (isActive) accentColor.copy(alpha = 0.14f) else SpeedSubFill)
            .border(
                1.dp,
                if (isActive) accentColor.copy(alpha = 0.6f) else Color(0x22FFFFFF),
                RoundedCornerShape(16.dp)
            )
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Icon(
                imageVector = if (isUpload) Icons.Outlined.ArrowUpward else Icons.Outlined.ArrowDownward,
                contentDescription = null,
                tint = accentColor,
                modifier = Modifier.size(14.dp)
            )
            Text(
                text = title,
                color = SpeedTextDim,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.6.sp
            )
        }
        Row(
            verticalAlignment = Alignment.Bottom,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                text = formatMbps(valueMbps),
                color = if (valueMbps != null) accentColor else SpeedTextSoft,
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace
            )
            Text(
                text = "Mbps",
                color = SpeedTextDim,
                fontSize = 11.sp,
                modifier = Modifier.padding(bottom = 3.dp)
            )
        }
    }
}

@Composable
private fun SpeedMiniStat(label: String, value: String) {
    Column(horizontalAlignment = Alignment.Start) {
        Text(
            text = label,
            color = SpeedTextDim,
            fontSize = 10.sp
        )
        Text(
            text = value,
            color = SpeedTextBright,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            fontFamily = FontFamily.Monospace
        )
    }
}

private fun formatMbps(value: Double?): String {
    if (value == null || value.isNaN() || value.isInfinite()) return "--"
    return when {
        value >= 100.0 -> String.format(Locale.US, "%.1f", value)
        else -> String.format(Locale.US, "%.2f", value)
    }
}

package ai.kael.moblab.ui

import ai.kael.moblab.model.WifiApItem
import ai.kael.moblab.model.WifiSnapshot
import ai.kael.moblab.security.CapabilityTier
import ai.kael.moblab.security.RootCapabilityProbe
import ai.kael.moblab.security.UsbRadioProbe
import ai.kael.moblab.security.UsbRadioState
import ai.kael.moblab.security.capture.MonitorPaneState
import android.content.Context
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.sample

data class MonitorUiState(
    val tier: CapabilityTier = CapabilityTier.T0,
    val usbState: UsbRadioState = UsbRadioState.T4NoDevice,
    val aps: List<WifiApItem> = emptyList(),
    val paneState: MonitorPaneState = MonitorPaneState.PostureOnly(),
    val rssiRing: FloatArray = FloatArray(64) { -90f }
)

@OptIn(FlowPreview::class)
fun Flow<MonitorUiState>.throttleForUi(): Flow<MonitorUiState> = conflate().sample(250L)

@Composable
fun MonitorScreen(stateFlow: Flow<MonitorUiState>) {
    val state by remember(stateFlow) { stateFlow.throttleForUi() }
        .collectAsState(initial = MonitorUiState())

    val highRiskCount by remember(state.aps) {
        derivedStateOf {
            state.aps.count {
                val u = it.securitySummary.uppercase()
                "OPEN" in u || "WEP" in u
            }
        }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF111B2C))
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(
                    "LIVE RF MONITOR",
                    color = MaterialTheme.colorScheme.primary,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    state.tier.label,
                    color = Color(0xFF34D399),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold
                )
            }

            val usbLabel = when (val u = state.usbState) {
                UsbRadioState.T4NoDevice -> "USB Radio: None detected"
                is UsbRadioState.T4Present -> "USB Radio: ${u.chipset} attached (driver unverified)"
                is UsbRadioState.T4Bound -> "USB Radio: ${u.chipset} bound on ${u.iface}"
            }
            Text(
                "$usbLabel  |  APs: ${state.aps.size}  |  Open/WEP: $highRiskCount",
                color = Color(0xFF9AAAC0),
                fontSize = 12.sp
            )

            // Hot RSSI samples drawn directly on Canvas; no per-sample Compose nodes.
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(64.dp)
            ) {
                val samples = state.rssiRing
                val stepX = size.width / (samples.size - 1).coerceAtLeast(1)
                for (i in 1 until samples.size) {
                    val y0 = size.height * (1f - ((samples[i - 1] + 100f) / 70f).coerceIn(0f, 1f))
                    val y1 = size.height * (1f - ((samples[i] + 100f) / 70f).coerceIn(0f, 1f))
                    drawLine(
                        color = Color(0xFF34D399),
                        start = Offset((i - 1) * stepX, y0),
                        end = Offset(i * stepX, y1),
                        strokeWidth = 2f
                    )
                }
            }

            when (val pane = state.paneState) {
                is MonitorPaneState.PostureOnly -> Text(
                    pane.reason,
                    color = Color(0xFF9AAAC0),
                    fontSize = 11.sp
                )
                is MonitorPaneState.ActiveStream -> Text(
                    "Live stream on ${pane.iface} (ch ${pane.channel})",
                    color = Color(0xFF34D399),
                    fontSize = 11.sp
                )
            }

            if (state.aps.isNotEmpty()) {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 180.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    items(items = state.aps.take(15), key = { it.bssid }) { ap ->
                        Text(
                            "${ap.ssid} (${ap.bssid}) ${ap.rssiDbm} dBm - ${ap.securitySummary}",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontSize = 11.sp
                        )
                    }
                }
            }
        }
    }
}

@Composable
internal fun LiveMonitorSection(
    context: Context,
    wifiSnapshot: WifiSnapshot
) {
    val stateFlow = remember { MutableStateFlow(MonitorUiState()) }
    var ring by remember { mutableStateOf(FloatArray(64) { -90f }) }

    LaunchedEffect(context) {
        val rootStatus = RootCapabilityProbe.probeCached()
        val usbState = UsbRadioProbe.probe(context)
        val tier = CapabilityTier.resolve(rootStatus, usbState)
        stateFlow.value = stateFlow.value.copy(
            tier = tier,
            usbState = usbState,
            paneState = MonitorPaneState.PostureOnly()
        )
    }

    LaunchedEffect(wifiSnapshot) {
        val latestRssi = (wifiSnapshot.rssiDbm ?: wifiSnapshot.nearbyAps.firstOrNull()?.rssiDbm ?: -90).toFloat()
        val shifted = FloatArray(ring.size)
        System.arraycopy(ring, 1, shifted, 0, ring.size - 1)
        shifted[shifted.lastIndex] = latestRssi
        ring = shifted
        stateFlow.value = stateFlow.value.copy(
            aps = wifiSnapshot.nearbyAps,
            rssiRing = shifted
        )
    }

    MonitorScreen(stateFlow = stateFlow)
}

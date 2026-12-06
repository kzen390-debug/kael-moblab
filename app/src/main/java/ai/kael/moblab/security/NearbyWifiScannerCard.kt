package ai.kael.moblab.security

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import android.os.SystemClock
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.weight
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import java.text.DateFormat
import java.util.Date

private val WifiScannerCardColor = Color(0xFF111B2C)
private val WifiScannerMuted = Color(0xFF9AAAC0)

@Composable
internal fun NearbyWifiScannerCard(context: Context) {
    val appContext = context.applicationContext
    val wifiManager = remember(appContext) {
        appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
    }
    var networks by remember { mutableStateOf<List<NearbyWifiNetwork>>(emptyList()) }
    var lastUpdatedMs by remember { mutableStateOf<Long?>(null) }
    var isScanning by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("Tap scan to discover nearby access points.") }

    fun readCachedResults() {
        try {
            val scanResults = wifiManager.scanResults
            networks = scanResults
                .map(::toNearbyWifiNetwork)
                .distinctBy { it.bssid }
                .sortedByDescending { it.rssiDbm }
            val newestScanTimestampUs = scanResults.maxOfOrNull { it.timestamp } ?: 0L
            lastUpdatedMs = if (newestScanTimestampUs > 0L) {
                val ageMs = (SystemClock.elapsedRealtime() - newestScanTimestampUs / 1_000L).coerceAtLeast(0L)
                System.currentTimeMillis() - ageMs
            } else null
        } catch (_: SecurityException) {
            message = "Wi-Fi scan permission is required to read nearby networks."
        } catch (_: RuntimeException) {
            message = "Android could not provide Wi-Fi scan results on this device."
        }
    }

    fun requestScan() {
        val locationManager = appContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && locationManager?.isLocationEnabled != true) {
            message = "Turn on Android Location services, then scan again. Android requires it for Wi-Fi scan results."
            return
        }
        try {
            @Suppress("DEPRECATION")
            val accepted = wifiManager.startScan()
            if (accepted) {
                isScanning = true
                message = "Scan requested. Waiting for Android's Wi-Fi scan result broadcast…"
            } else {
                isScanning = false
                readCachedResults()
                message = "Android declined the scan request (often scan throttling). Showing the latest cached results, if available."
            }
        } catch (_: SecurityException) {
            isScanning = false
            message = "Permission was not granted. Allow precise location access to read nearby Wi-Fi scan results."
        } catch (_: RuntimeException) {
            isScanning = false
            message = "The device Wi-Fi service could not start a scan."
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) requestScan() else message = "Permission denied. Nearby Wi-Fi scan results remain unavailable."
    }

    DisposableEffect(appContext, wifiManager) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(receiverContext: Context?, intent: Intent?) {
                if (intent?.action != WifiManager.SCAN_RESULTS_AVAILABLE_ACTION) return
                val updated = intent.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false)
                readCachedResults()
                isScanning = false
                message = if (updated) {
                    "Scan complete. Results are sorted by strongest RSSI."
                } else {
                    "Android did not refresh the scan. These are the most recently cached results, not guaranteed live readings."
                }
            }
        }
        val filter = IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION)
        ContextCompat.registerReceiver(appContext, receiver, filter, ContextCompat.RECEIVER_EXPORTED)
        onDispose { runCatching { appContext.unregisterReceiver(receiver) } }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = WifiScannerCardColor)
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("NEARBY WI-FI SIGNAL SCANNER", color = MaterialTheme.colorScheme.primary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            Text("Discover visible access points and compare their measured signal strength.", color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.SemiBold)
            Button(
                onClick = {
                    if (ContextCompat.checkSelfPermission(appContext, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED) {
                        requestScan()
                    } else {
                        permissionLauncher.launch(Manifest.permission.ACCESS_FINE_LOCATION)
                    }
                },
                enabled = !isScanning,
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (isScanning) "Scanning…" else "Scan nearby Wi-Fi") }
            Text(message, color = WifiScannerMuted, fontSize = 12.sp)
            lastUpdatedMs?.let {
                Text("Last result update: ${DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(it))}", color = WifiScannerMuted, fontSize = 11.sp)
            }
            if (networks.isEmpty()) {
                Text("No access points available. Check Wi-Fi, Location services and app permission, then scan again.", color = WifiScannerMuted, fontSize = 12.sp)
            } else {
                Text("${networks.size} visible access point(s)", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                networks.forEach { ap ->
                    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(ap.ssid.ifBlank { "Hidden network" }, color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                            Text("${ap.rssiDbm} dBm", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        }
                        LinearProgressIndicator(
                            progress = { wifiStrengthProgress(ap.rssiDbm) },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Text(
                            "${wifiStrengthLabel(ap.rssiDbm)} • ${ap.bandLabel} • Ch ${ap.channelNumber?.toString() ?: "—"} • ${ap.securityLabel}",
                            color = WifiScannerMuted,
                            fontSize = 11.sp
                        )
                        Text("BSSID ${ap.bssid} • ${ap.frequencyMhz} MHz", color = WifiScannerMuted, fontSize = 10.sp)
                    }
                }
            }
            Text(
                "Passive discovery only. RSSI is a relative signal indicator, not internet speed or a precise distance. Android may throttle scans and return cached results. No password attempts or network connections are made.",
                color = WifiScannerMuted,
                fontSize = 11.sp
            )
        }
    }
}

private fun toNearbyWifiNetwork(result: ScanResult): NearbyWifiNetwork {
    val capabilities = result.capabilities.orEmpty().uppercase()
    val security = when {
        "SAE" in capabilities || "WPA3" in capabilities -> "WPA3"
        "WPA2" in capabilities -> "WPA2"
        "WPA" in capabilities -> "WPA"
        "WEP" in capabilities -> "WEP"
        "OWE" in capabilities -> "Enhanced Open"
        else -> "Open / unknown"
    }
    return NearbyWifiNetwork(
        ssid = result.SSID.orEmpty(),
        bssid = result.BSSID.orEmpty(),
        rssiDbm = result.level,
        frequencyMhz = result.frequency,
        bandLabel = wifiBandForFrequency(result.frequency),
        channelNumber = wifiChannelForFrequency(result.frequency),
        securityLabel = security
    )
}

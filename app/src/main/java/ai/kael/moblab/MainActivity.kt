package ai.kael.moblab

import ai.kael.moblab.engine.*
import ai.kael.moblab.model.*
import ai.kael.moblab.security.HotspotAndLanSecurityMonitor
import ai.kael.moblab.security.KaelVpnPacketService
import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.File
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.roundToInt

private val BgDark = Color(0xFF080C14)
private val CardBg = Color(0xFF0F172A)
private val CardBorder = Color(0xFF1E293B)
private val KaelGold = Color(0xFFF59E0B)
private val SignalEmerald = Color(0xFF10B981)
private val CyberCyan = Color(0xFF06B6D4)
private val AlertRed = Color(0xFFEF4444)
private val TextPrimary = Color(0xFFF8FAFC)
private val TextSecondary = Color(0xFF94A3B8)

enum class KaelTab(val title: String) {
    FIND_SIGNAL("FIND SIGNAL"),
    SIGNAL_WIFI("SIGNAL & WI-FI"),
    PACKET_HOTSPOT("PACKET & HOTSPOT"),
    CAPABILITIES("CAPABILITIES"),
    LAB_TOOLS("HARDWARE & TOOLS")
}

class MainActivity : ComponentActivity() {

    private lateinit var capabilityEngine: DeviceCapabilityEngine
    private lateinit var cellularCollector: CellularSignalCollector
    private lateinit var wifiCollector: WifiScannerCollector
    private lateinit var bleCollector: BluetoothLabCollector
    private lateinit var sensorCollector: SensorAndHardwareCollector
    private lateinit var networkEngine: NetworkDiagnosticsEngine
    private lateinit var intelligenceEngine: KaelIntelligenceEngine
    private lateinit var hotspotMonitor: HotspotAndLanSecurityMonitor

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        capabilityEngine = DeviceCapabilityEngine(this)
        cellularCollector = CellularSignalCollector(this)
        wifiCollector = WifiScannerCollector(this)
        bleCollector = BluetoothLabCollector(this)
        sensorCollector = SensorAndHardwareCollector(this)
        networkEngine = NetworkDiagnosticsEngine(this)
        intelligenceEngine = KaelIntelligenceEngine()
        hotspotMonitor = HotspotAndLanSecurityMonitor()

        sensorCollector.startListening()

        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    background = BgDark,
                    surface = CardBg,
                    primary = KaelGold,
                    secondary = SignalEmerald,
                    onBackground = TextPrimary,
                    onSurface = TextPrimary
                )
            ) {
                KaelMobLabApp(
                    capabilityEngine = capabilityEngine,
                    cellularCollector = cellularCollector,
                    wifiCollector = wifiCollector,
                    bleCollector = bleCollector,
                    sensorCollector = sensorCollector,
                    networkEngine = networkEngine,
                    intelligenceEngine = intelligenceEngine,
                    hotspotMonitor = hotspotMonitor
                )
            }
        }
    }

    override fun onDestroy() {
        sensorCollector.stopListening()
        bleCollector.stopBleScan()
        super.onDestroy()
    }
}

@Composable
fun KaelMobLabApp(
    capabilityEngine: DeviceCapabilityEngine,
    cellularCollector: CellularSignalCollector,
    wifiCollector: WifiScannerCollector,
    bleCollector: BluetoothLabCollector,
    sensorCollector: SensorAndHardwareCollector,
    networkEngine: NetworkDiagnosticsEngine,
    intelligenceEngine: KaelIntelligenceEngine,
    hotspotMonitor: HotspotAndLanSecurityMonitor
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var currentTab by remember { mutableStateOf(KaelTab.FIND_SIGNAL) }
    var capabilities by remember { mutableStateOf(capabilityEngine.inspectAllCapabilities()) }
    var cellSnap by remember { mutableStateOf(cellularCollector.collectSnapshot()) }
    var wifiSnap by remember { mutableStateOf(wifiCollector.collectSnapshot(false)) }
    var bleDevices by remember { mutableStateOf<List<BleDeviceItem>>(emptyList()) }
    var sensorSnap by remember { mutableStateOf(sensorCollector.captureSnapshot()) }
    var usbDevices by remember { mutableStateOf(sensorCollector.inspectUsbOtgDevices()) }
    var netPerf by remember { mutableStateOf<NetworkPerfResult?>(null) }
    var surveyPoints by remember { mutableStateOf<List<SurveyPoint>>(emptyList()) }
    var recommendation by remember {
        mutableStateOf(
            intelligenceEngine.generateRecommendation(cellSnap, wifiSnap, netPerf, surveyPoints)
        )
    }
    var isRunningSurvey by remember { mutableStateOf(false) }
    var showSignalMapModal by remember { mutableStateOf(false) }
    var statusBanner by remember { mutableStateOf<String?>(null) }
    var spotLabelInput by remember { mutableStateOf("Spot #1") }

    // Hotspot & Packet Lab states
    val packetFlows by KaelVpnPacketService.flows.collectAsState()
    var vpnActive by remember { mutableStateOf(KaelVpnPacketService.isRunning.get()) }
    var hotspotClients by remember { mutableStateOf<List<HotspotClientRecord>>(emptyList()) }
    var ifaceStats by remember { mutableStateOf<List<InterfaceTrafficStat>>(emptyList()) }

    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) {
        capabilities = capabilityEngine.inspectAllCapabilities()
        cellSnap = cellularCollector.collectSnapshot()
        wifiSnap = wifiCollector.collectSnapshot(true)
        bleCollector.startBleScan()
        bleDevices = bleCollector.getDiscoveredDevices()
        recommendation = intelligenceEngine.generateRecommendation(cellSnap, wifiSnap, netPerf, surveyPoints)
    }

    val vpnLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            val intent = Intent(context, KaelVpnPacketService::class.java).apply {
                action = KaelVpnPacketService.ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
            vpnActive = true
        }
    }

    // Request core runtime permissions on first load & run initial latency check
    LaunchedEffect(Unit) {
        val perms = mutableListOf(
            Manifest.permission.READ_PHONE_STATE,
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.ACCESS_COARSE_LOCATION
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            perms.add(Manifest.permission.BLUETOOTH_SCAN)
            perms.add(Manifest.permission.BLUETOOTH_CONNECT)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms.add(Manifest.permission.NEARBY_WIFI_DEVICES)
            perms.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        permLauncher.launch(perms.toTypedArray())

        netPerf = networkEngine.runDiagnostics(runThroughputTest = false)
        hotspotClients = hotspotMonitor.scanHotspotAndSubnetClients()
        ifaceStats = hotspotMonitor.readInterfaceTrafficStats()
        recommendation = intelligenceEngine.generateRecommendation(cellSnap, wifiSnap, netPerf, surveyPoints)
    }

    // Periodic live telemetry loop (every 3 seconds)
    LaunchedEffect(Unit) {
        while (true) {
            delay(3000)
            cellSnap = cellularCollector.collectSnapshot()
            wifiSnap = wifiCollector.collectSnapshot(false)
            bleDevices = bleCollector.getDiscoveredDevices()
            sensorSnap = sensorCollector.captureSnapshot()
            usbDevices = sensorCollector.inspectUsbOtgDevices()
            vpnActive = KaelVpnPacketService.isRunning.get()
            recommendation = intelligenceEngine.generateRecommendation(cellSnap, wifiSnap, netPerf, surveyPoints)
        }
    }

    Scaffold(
        containerColor = BgDark,
        topBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(CardBg)
                    .padding(horizontal = 14.dp, vertical = 10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text(
                            text = "KAEL MOBLAB",
                            color = KaelGold,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace
                        )
                        Text(
                            text = "Understand Your Signal. Master Your Network.",
                            color = TextSecondary,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    TextButton(
                        onClick = {
                            val perms = mutableListOf(
                                Manifest.permission.READ_PHONE_STATE,
                                Manifest.permission.ACCESS_FINE_LOCATION
                            )
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                                perms.add(Manifest.permission.BLUETOOTH_SCAN)
                                perms.add(Manifest.permission.BLUETOOTH_CONNECT)
                            }
                            permLauncher.launch(perms.toTypedArray())
                        }
                    ) {
                        Text("PERMS / SYNC", color = CyberCyan, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    KaelTab.entries.forEach { tab ->
                        val selected = tab == currentTab
                        Box(
                            modifier = Modifier
                                .background(
                                    if (selected) KaelGold.copy(alpha = 0.18f) else BgDark,
                                    RoundedCornerShape(4.dp)
                                )
                                .border(
                                    1.dp,
                                    if (selected) KaelGold else CardBorder,
                                    RoundedCornerShape(4.dp)
                                )
                                .clickable { currentTab = tab }
                                .padding(horizontal = 10.dp, vertical = 6.dp)
                        ) {
                            Text(
                                text = tab.title,
                                color = if (selected) KaelGold else TextSecondary,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            when (currentTab) {
                KaelTab.FIND_SIGNAL -> FindBetterSignalScreen(
                    cellSnap = cellSnap,
                    wifiSnap = wifiSnap,
                    bleDevices = bleDevices,
                    sensorSnap = sensorSnap,
                    netPerf = netPerf,
                    recommendation = recommendation,
                    surveyPoints = surveyPoints,
                    spotLabelInput = spotLabelInput,
                    onSpotLabelChange = { spotLabelInput = it },
                    isRunningSurvey = isRunningSurvey,
                    statusBanner = statusBanner,
                    onStartSurvey = { includeSpeedTest ->
                        scope.launch {
                            isRunningSurvey = true
                            statusBanner = "Sampling radios, GPS & internet RTT..."
                            cellSnap = cellularCollector.collectSnapshot()
                            wifiSnap = wifiCollector.collectSnapshot(true)
                            bleCollector.startBleScan()
                            val perf = networkEngine.runDiagnostics(runThroughputTest = includeSpeedTest)
                            netPerf = perf
                            bleDevices = bleCollector.getDiscoveredDevices()
                            val sSnap = sensorCollector.captureSnapshot()
                            sensorSnap = sSnap

                            val cScore = intelligenceEngine.scoreCellular(cellSnap, perf, surveyPoints.size + 1)
                            val wScore = intelligenceEngine.scoreWifi(wifiSnap, perf, surveyPoints.size + 1)
                            val recPath = if (wScore.compositeScore >= cScore.compositeScore && wifiSnap.isConnected) "WI-FI" else "CELLULAR"

                            val newPoint = SurveyPoint(
                                id = "SP-${System.currentTimeMillis()}",
                                label = spotLabelInput.ifBlank { "Spot #${surveyPoints.size + 1}" },
                                latitude = sSnap.latitude,
                                longitude = sSnap.longitude,
                                accuracyMeters = sSnap.gpsAccuracyM,
                                cellularTech = cellSnap.networkTypeLabel,
                                cellularRsrpDbm = cellSnap.primaryRsrpDbm,
                                cellularSinrDb = cellSnap.primarySinrDb,
                                wifiSsid = wifiSnap.currentSsid,
                                wifiBand = wifiSnap.bandLabel,
                                wifiRssiDbm = wifiSnap.rssiDbm,
                                bleDevicesCount = bleDevices.size,
                                strongestBleRssiDbm = bleDevices.maxOfOrNull { it.rssiDbm },
                                latencyMs = perf.latencyMs,
                                jitterMs = perf.jitterMs,
                                packetLossPercent = perf.packetLossPercent,
                                throughputMbps = perf.downloadMbps,
                                cellularScores = cScore,
                                wifiScores = wScore,
                                recommendedPath = recPath,
                                timestampMs = System.currentTimeMillis()
                            )
                            val updated = surveyPoints + newPoint
                            surveyPoints = updated
                            spotLabelInput = "Spot #${updated.size + 1}"
                            recommendation = intelligenceEngine.generateRecommendation(cellSnap, wifiSnap, perf, updated)
                            statusBanner = "Recorded ${newPoint.label} (${perf.activeTransport} • RTT ${perf.latencyMs?.roundToInt() ?: -1} ms)"
                            isRunningSurvey = false
                        }
                    },
                    onViewSignalMap = { showSignalMapModal = true },
                    onSaveSurvey = {
                        val file = saveSurveyReportToFile(context, cellSnap, wifiSnap, netPerf, recommendation, surveyPoints)
                        statusBanner = "Saved JSON report: ${file.absolutePath}"
                    }
                )

                KaelTab.SIGNAL_WIFI -> SignalAndWifiDetailScreen(
                    cellSnap = cellSnap,
                    wifiSnap = wifiSnap,
                    bleDevices = bleDevices,
                    onRefreshScan = {
                        cellSnap = cellularCollector.collectSnapshot()
                        wifiSnap = wifiCollector.collectSnapshot(true)
                        bleCollector.startBleScan()
                        bleDevices = bleCollector.getDiscoveredDevices()
                    },
                    onOpenCellularSettings = {
                        try {
                            context.startActivity(Intent(Settings.ACTION_NETWORK_OPERATOR_SETTINGS))
                        } catch (_: Exception) {
                            context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
                        }
                    }
                )

                KaelTab.PACKET_HOTSPOT -> PacketAndHotspotScreen(
                    vpnActive = vpnActive,
                    packetFlows = packetFlows,
                    hotspotClients = hotspotClients,
                    ifaceStats = ifaceStats,
                    onToggleVpn = {
                        if (vpnActive) {
                            val stopIntent = Intent(context, KaelVpnPacketService::class.java).apply {
                                action = KaelVpnPacketService.ACTION_STOP
                            }
                            context.startService(stopIntent)
                            vpnActive = false
                        } else {
                            val prep = VpnService.prepare(context)
                            if (prep != null) {
                                vpnLauncher.launch(prep)
                            } else {
                                val startIntent = Intent(context, KaelVpnPacketService::class.java).apply {
                                    action = KaelVpnPacketService.ACTION_START
                                }
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                    context.startForegroundService(startIntent)
                                } else {
                                    context.startService(startIntent)
                                }
                                vpnActive = true
                            }
                        }
                    },
                    onClearFlows = { KaelVpnPacketService.clearFlows() },
                    onRefreshHotspot = {
                        scope.launch {
                            hotspotClients = hotspotMonitor.scanHotspotAndSubnetClients()
                            ifaceStats = hotspotMonitor.readInterfaceTrafficStats()
                        }
                    }
                )

                KaelTab.CAPABILITIES -> DeviceCapabilitiesScreen(
                    capabilities = capabilities,
                    onReinspect = { capabilities = capabilityEngine.inspectAllCapabilities() }
                )

                KaelTab.LAB_TOOLS -> SensorsUsbAndToolkitScreen(
                    sensorSnap = sensorSnap,
                    usbDevices = usbDevices,
                    netPerf = netPerf
                )
            }

            if (showSignalMapModal) {
                SignalMapDialog(
                    surveyPoints = surveyPoints,
                    onDismiss = { showSignalMapModal = false }
                )
            }
        }
    }
}

@Composable
fun FindBetterSignalScreen(
    cellSnap: CellularSnapshot,
    wifiSnap: WifiSnapshot,
    bleDevices: List<BleDeviceItem>,
    sensorSnap: SensorLiveSnapshot,
    netPerf: NetworkPerfResult?,
    recommendation: RecommendationReport,
    surveyPoints: List<SurveyPoint>,
    spotLabelInput: String,
    onSpotLabelChange: (String) -> Unit,
    isRunningSurvey: Boolean,
    statusBanner: String?,
    onStartSurvey: (Boolean) -> Unit,
    onViewSignalMap: () -> Unit,
    onSaveSurvey: () -> Unit
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            TerminalCard(title = "KAEL SIGNAL INTELLIGENCE // CONNECTION STATUS") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    // SIM 1 Column
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .background(BgDark, RoundedCornerShape(4.dp))
                            .border(1.dp, CardBorder, RoundedCornerShape(4.dp))
                            .padding(10.dp)
                    ) {
                        Text("SIM 1 (${cellSnap.activeOperator})", color = KaelGold, fontSize = 12.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                        Spacer(modifier = Modifier.height(4.dp))
                        MetricRow("Tech", cellSnap.networkTypeLabel)
                        MetricRow("RSRP", cellSnap.primaryRsrpDbm?.let { "$it dBm" } ?: "N/A")
                        MetricRow("RSRQ", cellSnap.primaryRsrqDb?.let { "$it dB" } ?: "N/A")
                        MetricRow("SINR", cellSnap.primarySinrDb?.let { "$it dB" } ?: "N/A")
                        MetricRow("Score", "${recommendation.cellularPillar.compositeScore}/100")
                    }

                    // WIFI Column
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .background(BgDark, RoundedCornerShape(4.dp))
                            .border(1.dp, CardBorder, RoundedCornerShape(4.dp))
                            .padding(10.dp)
                    ) {
                        Text("WIFI (${wifiSnap.currentSsid})", color = SignalEmerald, fontSize = 12.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                        Spacer(modifier = Modifier.height(4.dp))
                        MetricRow("Band", wifiSnap.bandLabel)
                        MetricRow("RSSI", wifiSnap.rssiDbm?.let { "$it dBm" } ?: "N/A")
                        MetricRow("Link", wifiSnap.linkSpeedMbps?.let { "$it Mbps" } ?: "N/A")
                        MetricRow("APs Seen", "${wifiSnap.nearbyAps.size}")
                        MetricRow("Score", "${recommendation.wifiPillar.compositeScore}/100")
                    }
                }
            }
        }

        item {
            TerminalCard(title = "SIGNAL SURVEY") {
                OutlinedTextField(
                    value = spotLabelInput,
                    onValueChange = onSpotLabelChange,
                    label = { Text("Location / Room Tag", fontFamily = FontFamily.Monospace, fontSize = 11.sp) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = { onStartSurvey(false) },
                        enabled = !isRunningSurvey,
                        colors = ButtonDefaults.buttonColors(containerColor = KaelGold, contentColor = BgDark),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(
                            text = if (isRunningSurvey) "SAMPLING..." else "[ Start Location Survey ]",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                    }
                    OutlinedButton(
                        onClick = { onStartSurvey(true) },
                        enabled = !isRunningSurvey
                    ) {
                        Text("+256KB SPEED", color = CyberCyan, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                }

                if (statusBanner != null) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(statusBanner, color = CyberCyan, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                }

                Spacer(modifier = Modifier.height(8.dp))
                MetricRow("Cellular measurements", "${cellSnap.networkTypeLabel} | RSRP: ${cellSnap.primaryRsrpDbm ?: "N/A"} dBm")
                MetricRow("Wi-Fi measurements", "${wifiSnap.bandLabel} | RSSI: ${wifiSnap.rssiDbm ?: "N/A"} dBm | ${wifiSnap.nearbyAps.size} APs")
                MetricRow("Bluetooth measurements", "${bleDevices.size} BLE peripheral(s) in range")
                MetricRow("GPS Coordinates", if (sensorSnap.latitude != null) "${"%.5f".format(sensorSnap.latitude)}, ${"%.5f".format(sensorSnap.longitude)} (±${sensorSnap.gpsAccuracyM?.roundToInt()}m)" else "Indoor / Manual Tag")
                MetricRow(
                    "Latency / Jitter / Loss",
                    "${netPerf?.latencyMs?.roundToInt() ?: "N/A"} ms / ${netPerf?.jitterMs?.roundToInt() ?: "N/A"} ms / ${netPerf?.packetLossPercent?.roundToInt() ?: 0}%"
                )
                MetricRow(
                    "DNS / HTTPS / Throughput",
                    "DNS ${netPerf?.dnsLookupMs?.roundToInt() ?: "N/A"} ms | HTTPS ${netPerf?.httpsHandshakeMs?.roundToInt() ?: "N/A"} ms | ${netPerf?.downloadMbps?.let { "%.1f Mbps".format(it) } ?: "Untested"}"
                )
            }
        }

        item {
            TerminalCard(title = "RECOMMENDATIONS (4-PILLAR INTELLIGENCE ENGINE)") {
                MetricRow("Best measured connection", recommendation.bestMeasuredConnection)
                MetricRow("Most stable location", recommendation.mostStableLocation)
                MetricRow("Lowest latency", recommendation.lowestLatencySummary)
                MetricRow("Best measured throughput", recommendation.bestThroughputSummary)

                Spacer(modifier = Modifier.height(8.dp))
                Text("4-PILLAR BREAKDOWN (CELLULAR vs WI-FI):", color = KaelGold, fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                MetricRow("1. Radio Quality (30%)", "Cell ${recommendation.cellularPillar.radioQualityScore}/100 | Wi-Fi ${recommendation.wifiPillar.radioQualityScore}/100")
                MetricRow("2. Internet Perf (40%)", "Cell ${recommendation.cellularPillar.internetPerformanceScore}/100 | Wi-Fi ${recommendation.wifiPillar.internetPerformanceScore}/100")
                MetricRow("3. Stability (20%)", "Cell ${recommendation.cellularPillar.stabilityScore}/100 | Wi-Fi ${recommendation.wifiPillar.stabilityScore}/100")
                MetricRow("4. Confidence (10%)", "Cell ${recommendation.cellularPillar.confidenceScore}/100 | Wi-Fi ${recommendation.wifiPillar.confidenceScore}/100")

                Spacer(modifier = Modifier.height(8.dp))
                Text("REASONING:", color = SignalEmerald, fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                Text(recommendation.primaryReasoning, color = TextPrimary, fontSize = 12.sp, fontFamily = FontFamily.Monospace)

                if (recommendation.actionableSteps.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    recommendation.actionableSteps.forEach { step ->
                        Text("• $step", color = TextSecondary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = onViewSignalMap,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("[ View Signal Map (${surveyPoints.size}) ]", color = SignalEmerald, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                    OutlinedButton(
                        onClick = onSaveSurvey,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("[ Save Survey ]", color = KaelGold, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                }
            }
        }
    }
}

@Composable
fun SignalAndWifiDetailScreen(
    cellSnap: CellularSnapshot,
    wifiSnap: WifiSnapshot,
    bleDevices: List<BleDeviceItem>,
    onRefreshScan: () -> Unit,
    onOpenCellularSettings: () -> Unit
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            TerminalCard(title = "KAEL SIGNAL // CELLULAR & SIM TELEMETRY") {
                cellSnap.simReadings.forEach { sim ->
                    Text(
                        "SLOT ${sim.slotIndex}: ${sim.carrierName} [${sim.networkTech}]",
                        color = KaelGold,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace
                    )
                    MetricRow("RSRP / RSRQ", "${sim.rsrpDbm ?: "N/A"} dBm / ${sim.rsrqDb ?: "N/A"} dB")
                    MetricRow("SINR / RSSI", "${sim.sinrDb ?: "N/A"} dB / ${sim.rssiDbm ?: "N/A"} dBm")
                    MetricRow("Serving Cell", sim.cellIdentitySummary)
                    Spacer(modifier = Modifier.height(6.dp))
                }
                Text(cellSnap.limitationNote, color = TextSecondary, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                Spacer(modifier = Modifier.height(6.dp))
                OutlinedButton(onClick = onOpenCellularSettings) {
                    Text("OPEN ANDROID CELLULAR NETWORK SETTINGS", color = CyberCyan, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                }
            }
        }

        item {
            TerminalCard(title = "KAEL WI-FI // CHANNEL & COVERAGE ANALYZER") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(wifiSnap.channelCongestionEstimate, color = SignalEmerald, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    TextButton(onClick = onRefreshScan) {
                        Text("RESCAN", color = KaelGold, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                }
                MetricRow("Connected SSID / BSSID", "${wifiSnap.currentSsid} (${wifiSnap.currentBssid})")
                MetricRow("Local IP / Gateway", "${wifiSnap.ipAddress} / GW ${wifiSnap.gatewayIp}")
                MetricRow("Security Posture", wifiSnap.securityPosture)
                Text(wifiSnap.scanThrottledNote, color = TextSecondary, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                Spacer(modifier = Modifier.height(8.dp))

                wifiSnap.nearbyAps.take(15).forEach { ap ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 3.dp),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("${ap.ssid} (CH ${ap.channelNumber} • ${ap.bandLabel})", color = TextPrimary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                            Text("${ap.bssid} • ${ap.securitySummary}", color = TextSecondary, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                        }
                        Text("${ap.rssiDbm} dBm", color = if (ap.rssiDbm >= -67) SignalEmerald else KaelGold, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                }
            }
        }

        item {
            TerminalCard(title = "KAEL LINK // BLUETOOTH & BLE PERIPHERALS (${bleDevices.size})") {
                if (bleDevices.isEmpty()) {
                    Text("No BLE advertisements captured yet. Tap RESCAN to poll BLE.", color = TextSecondary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                } else {
                    bleDevices.take(12).forEach { dev ->
                        MetricRow("${dev.name} [${dev.address}]", "${dev.rssiDbm} dBm")
                    }
                }
            }
        }
    }
}

@Composable
fun PacketAndHotspotScreen(
    vpnActive: Boolean,
    packetFlows: List<PacketFlowRecord>,
    hotspotClients: List<HotspotClientRecord>,
    ifaceStats: List<InterfaceTrafficStat>,
    onToggleVpn: () -> Unit,
    onClearFlows: () -> Unit,
    onRefreshHotspot: () -> Unit
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            TerminalCard(title = "KAEL PACKET LAB // LOCAL PHONE TRAFFIC (VpnService)") {
                Text(
                    "Captures IPv4 packet headers, UDP/53 DNS queries, and TCP/443 TLS ClientHello SNI hostnames generated by this phone on Wi-Fi or Cellular. Does not decrypt HTTPS payloads.",
                    color = TextSecondary,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onToggleVpn,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (vpnActive) AlertRed else SignalEmerald,
                            contentColor = BgDark
                        )
                    ) {
                        Text(
                            if (vpnActive) "[ STOP VPN CAPTURE ]" else "[ START LOCAL VPN CAPTURE ]",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.sp
                        )
                    }
                    OutlinedButton(onClick = onClearFlows) {
                        Text("CLEAR (${packetFlows.size})", color = TextSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                if (packetFlows.isEmpty()) {
                    Text("No packets captured in current session.", color = TextSecondary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                } else {
                    packetFlows.take(25).forEach { flow ->
                        val meta = flow.dnsQueryDomain?.let { "DNS: $it" }
                            ?: flow.tlsSniHostname?.let { "SNI: $it" }
                            ?: "${flow.packetBytes} B"
                        Text(
                            "[${flow.protocol}] ${flow.sourceIp}:${flow.sourcePort} -> ${flow.destIp}:${flow.destPort} | $meta",
                            color = CyberCyan,
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            }
        }

        item {
            TerminalCard(title = "HOTSPOT & SUBNET CLIENT MONITOR (ARP / NEIGHBORS)") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Connected Hotspot Clients & Subnet Peers", color = KaelGold, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    TextButton(onClick = onRefreshHotspot) {
                        Text("REFRESH", color = CyberCyan, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                }
                Text(
                    "Android OS Note: Unrooted Android routes tethered hotspot client traffic in kernel ip_forward outside VpnService. KAEL inspects connected hotspot client IPs/states via ip neigh & /proc/net/arp and tracks tethered interface RX/TX volume below.",
                    color = TextSecondary,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace
                )
                Spacer(modifier = Modifier.height(6.dp))
                if (hotspotClients.isEmpty()) {
                    Text("No active hotspot or LAN neighbor entries returned by kernel.", color = TextSecondary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                } else {
                    hotspotClients.forEach { client ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp)
                                .background(BgDark, RoundedCornerShape(4.dp))
                                .padding(8.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text("${client.ipAddress} (${client.interfaceName})", color = SignalEmerald, fontSize = 12.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                Text("${client.reachabilityState} ${client.rttMs?.let { "• ${it}ms" } ?: ""}", color = KaelGold, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                            }
                            Text("MAC: ${client.macAddress} | ${client.observedTrafficNote}", color = TextSecondary, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                        }
                    }
                }
            }
        }

        item {
            TerminalCard(title = "INTERFACE TRAFFIC COUNTERS (/proc/net/dev)") {
                if (ifaceStats.isEmpty()) {
                    Text("Interface counters restricted by OS SELinux policy on this Android build.", color = TextSecondary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                } else {
                    ifaceStats.forEach { stat ->
                        MetricRow(
                            "${stat.interfaceName} (${stat.roleLabel})",
                            "RX ${formatBytes(stat.rxBytes)} / TX ${formatBytes(stat.txBytes)}"
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun DeviceCapabilitiesScreen(
    capabilities: List<HardwareCapabilityItem>,
    onReinspect: () -> Unit
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "DEVICE CAPABILITY ENGINE (${capabilities.count { it.status == CapabilityStatus.SUPPORTED }}/${capabilities.size} READY)",
                    color = KaelGold,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
                TextButton(onClick = onReinspect) {
                    Text("RE-PROBE", color = CyberCyan, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                }
            }
        }

        items(capabilities) { item ->
            val statusColor = when (item.status) {
                CapabilityStatus.SUPPORTED -> SignalEmerald
                CapabilityStatus.PERMISSION_NEEDED -> KaelGold
                CapabilityStatus.UNSUPPORTED -> AlertRed
            }
            TerminalCard(title = "${item.hardwareName} // ${item.status.name}") {
                Text("KAEL Role: ${item.kaelApplication}", color = TextPrimary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                Text("Probe: ${item.detail}", color = statusColor, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                Text(item.apiLevelNotes, color = TextSecondary, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
            }
        }
    }
}

@Composable
fun SensorsUsbAndToolkitScreen(
    sensorSnap: SensorLiveSnapshot,
    usbDevices: List<UsbHardwareItem>,
    netPerf: NetworkPerfResult?
) {
    var hashInput by remember { mutableStateOf("kael-moblab-test") }
    val sha256Out = remember(hashInput) {
        MessageDigest.getInstance("SHA-256")
            .digest(hashInput.toByteArray())
            .joinToString("") { "%02x".format(it) }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            TerminalCard(title = "KAEL SENSORS // FIELD CONTEXT & THERMAL TELEMETRY") {
                MetricRow("GPS Coordinates", if (sensorSnap.latitude != null) "${"%.5f".format(sensorSnap.latitude)}, ${"%.5f".format(sensorSnap.longitude)}" else "No fix / Indoor")
                MetricRow("Compass Azimuth", sensorSnap.compassAzimuthDeg?.let { "${it.roundToInt()}°" } ?: "N/A")
                MetricRow("Magnetic Field", sensorSnap.magneticFieldUt?.let { "${"%.1f".format(it)} µT" } ?: "N/A")
                MetricRow(
                    "Accelerometer (X/Y/Z)",
                    if (sensorSnap.accelX != null) "${"%.1f".format(sensorSnap.accelX)} / ${"%.1f".format(sensorSnap.accelY)} / ${"%.1f".format(sensorSnap.accelZ)} m/s²" else "N/A"
                )
                MetricRow("Gyroscope", sensorSnap.gyroMagnitudeRad?.let { "${"%.2f".format(it)} rad/s" } ?: "N/A")
                MetricRow("Barometer", sensorSnap.pressureHpa?.let { "${"%.1f".format(it)} hPa" } ?: "Not present")
                MetricRow("Battery & Thermal", "${sensorSnap.batteryPercent}% • ${sensorSnap.batteryTempCelsius}°C • ${sensorSnap.batteryVoltageMv} mV")
                MetricRow("NFC / IR Hardware", "NFC: ${if (sensorSnap.nfcSupported) (if (sensorSnap.nfcEnabled) "ON" else "OFF") else "None"} | IR Blaster: ${if (sensorSnap.irEmitterPresent) "YES" else "None"}")
            }
        }

        item {
            TerminalCard(title = "KAEL USB LAB // USB-C OTG & ESP32 HARDWARE (${usbDevices.size})") {
                if (usbDevices.isEmpty()) {
                    Text("No USB-C OTG peripheral attached. Connect an ESP32, CP210x/CH340 UART, or supported RF dongle.", color = TextSecondary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                } else {
                    usbDevices.forEach { usb ->
                        MetricRow(
                            "${usb.productName} (VID:0x${usb.vendorId.toString(16)} PID:0x${usb.productId.toString(16)})",
                            usb.kaelDriverCategory
                        )
                    }
                }
            }
        }

        item {
            TerminalCard(title = "KAEL TOOLKIT // INTERFACE IPs, DNS & SHA-256") {
                MetricRow("Active Transport", netPerf?.activeTransport ?: "N/A")
                MetricRow("System DNS Servers", netPerf?.dnsServers?.joinToString(", ")?.ifBlank { "N/A" } ?: "N/A")
                netPerf?.localInterfaceIps?.forEach { ipLine ->
                    MetricRow("Interface Address", ipLine)
                }
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = hashInput,
                    onValueChange = { hashInput = it },
                    label = { Text("SHA-256 Input Payload", fontFamily = FontFamily.Monospace, fontSize = 11.sp) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text("SHA-256: $sha256Out", color = CyberCyan, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
            }
        }
    }
}

@Composable
fun SignalMapDialog(
    surveyPoints: List<SurveyPoint>,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = CardBg,
        title = {
            Text("SIGNAL SURVEY MAP (${surveyPoints.size} LOCATIONS)", color = KaelGold, fontSize = 14.sp, fontFamily = FontFamily.Monospace)
        },
        text = {
            if (surveyPoints.isEmpty()) {
                Text("No survey locations recorded yet. Tap [Start Location Survey] at 2 or more spots to compare.", color = TextSecondary, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    surveyPoints.forEachIndexed { idx, pt ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(BgDark, RoundedCornerShape(4.dp))
                                .border(1.dp, CardBorder, RoundedCornerShape(4.dp))
                                .padding(8.dp)
                        ) {
                            Text(
                                "#${idx + 1} ${pt.label} -> WIN: ${pt.recommendedPath}",
                                color = SignalEmerald,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                "Cell: ${pt.cellularTech} (${pt.cellularRsrpDbm ?: "N/A"} dBm) [${pt.cellularScores.compositeScore}/100] | Wi-Fi: ${pt.wifiBand} (${pt.wifiRssiDbm ?: "N/A"} dBm) [${pt.wifiScores.compositeScore}/100]",
                                color = TextPrimary,
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                "RTT: ${pt.latencyMs?.roundToInt() ?: "N/A"} ms | Loss: ${pt.packetLossPercent.roundToInt()}% | GPS: ${if (pt.latitude != null) "${"%.4f".format(pt.latitude)},${"%.4f".format(pt.longitude)}" else "Indoor"}",
                                color = TextSecondary,
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("CLOSE", color = KaelGold, fontFamily = FontFamily.Monospace)
            }
        }
    )
}

@Composable
fun TerminalCard(
    title: String,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(CardBg, RoundedCornerShape(6.dp))
            .border(1.dp, CardBorder, RoundedCornerShape(6.dp))
            .padding(12.dp)
    ) {
        Text(
            text = title,
            color = KaelGold,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace
        )
        HorizontalDivider(
            modifier = Modifier.padding(vertical = 6.dp),
            thickness = 1.dp,
            color = CardBorder
        )
        content()
    }
}

@Composable
fun MetricRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            color = TextSecondary,
            fontSize = 11.sp,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.weight(0.45f)
        )
        Text(
            text = value,
            color = TextPrimary,
            fontSize = 11.sp,
            fontWeight = FontWeight.Medium,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.weight(0.55f)
        )
    }
}

private fun formatBytes(bytes: Long): String = when {
    bytes >= 1_073_741_824L -> "${"%.2f".format(bytes / 1_073_741_824.0)} GB"
    bytes >= 1_048_576L -> "${"%.2f".format(bytes / 1_048_576.0)} MB"
    bytes >= 1024L -> "${"%.1f".format(bytes / 1024.0)} KB"
    else -> "$bytes B"
}

private fun saveSurveyReportToFile(
    context: android.content.Context,
    cell: CellularSnapshot,
    wifi: WifiSnapshot,
    perf: NetworkPerfResult?,
    rec: RecommendationReport,
    points: List<SurveyPoint>
): File {
    val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
    val file = File(context.getExternalFilesDir(null) ?: context.filesDir, "kael_survey_$ts.json")
    val json = buildString {
        append("{
")
        append("  "product": "KAEL MobLab",
")
        append("  "timestampMs": ${System.currentTimeMillis()},
")
        append("  "bestMeasuredConnection": "${rec.bestMeasuredConnection}",
")
        append("  "mostStableLocation": "${rec.mostStableLocation}",
")
        append("  "reasoning": "${rec.primaryReasoning.replace(""", "'")}",
")
        append("  "cellularOperator": "${cell.activeOperator}",
")
        append("  "cellularTech": "${cell.networkTypeLabel}",
")
        append("  "cellularRsrpDbm": ${cell.primaryRsrpDbm ?: "null"},
")
        append("  "wifiSsid": "${wifi.currentSsid}",
")
        append("  "wifiRssiDbm": ${wifi.rssiDbm ?: "null"},
")
        append("  "latencyMs": ${perf?.latencyMs ?: "null"},
")
        append("  "packetLossPercent": ${perf?.packetLossPercent ?: 0.0},
")
        append("  "surveyPointsCount": ${points.size}
")
        append("}
")
    }
    file.writeText(json)
    return file
}

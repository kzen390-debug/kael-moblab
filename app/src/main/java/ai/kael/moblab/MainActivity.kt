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
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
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

private val BgCanvas = Color(0xFF090D16)
private val SurfaceCard = Color(0xFF111827)
private val SurfaceElevated = Color(0xFF1E293B)
private val StrokeSubtle = Color(0xFF263248)
private val AccentAmber = Color(0xFFF59E0B)
private val AccentEmerald = Color(0xFF10B981)
private val AccentCyan = Color(0xFF06B6D4)
private val AccentRed = Color(0xFFEF4444)
private val TextHigh = Color(0xFFF8FAFC)
private val TextMuted = Color(0xFF94A3B8)

enum class KaelNavTab(val label: String, val icon: ImageVector) {
    SURVEY("Find Signal", Icons.Outlined.Radar),
    RADIOS("Radios", Icons.Outlined.NetworkCell),
    TRAFFIC("Traffic", Icons.Outlined.Security),
    HARDWARE("Hardware", Icons.Outlined.Memory),
    TOOLS("Tools", Icons.Outlined.Build)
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
                    background = BgCanvas,
                    surface = SurfaceCard,
                    primary = AccentEmerald,
                    secondary = AccentAmber,
                    tertiary = AccentCyan,
                    onBackground = TextHigh,
                    onSurface = TextHigh
                )
            ) {
                KaelMobLabRoot(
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KaelMobLabRoot(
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

    var currentTab by remember { mutableStateOf(KaelNavTab.SURVEY) }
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
        containerColor = BgCanvas,
        topBar = {
            Surface(
                color = SurfaceCard,
                tonalElevation = 2.dp
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(10.dp)
                                .clip(CircleShape)
                                .background(if (vpnActive) AccentCyan else AccentEmerald)
                        )
                        Column {
                            Text(
                                text = "KAEL MobLab",
                                color = TextHigh,
                                fontSize = 17.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "${netPerf?.activeTransport ?: "PROBING"} • ${cellSnap.activeOperator}",
                                color = TextMuted,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }

                    FilledTonalButton(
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
                        },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = SurfaceElevated,
                            contentColor = AccentCyan
                        )
                    ) {
                        Icon(Icons.Outlined.Refresh, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Sync", fontSize = 12.sp)
                    }
                }
            }
        },
        bottomBar = {
            NavigationBar(
                containerColor = SurfaceCard,
                tonalElevation = 4.dp
            ) {
                KaelNavTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = currentTab == tab,
                        onClick = { currentTab = tab },
                        icon = { Icon(tab.icon, contentDescription = tab.label, modifier = Modifier.size(20.dp)) },
                        label = { Text(tab.label, fontSize = 11.sp, maxLines = 1) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = AccentEmerald,
                            selectedTextColor = AccentEmerald,
                            indicatorColor = AccentEmerald.copy(alpha = 0.14f),
                            unselectedIconColor = TextMuted,
                            unselectedTextColor = TextMuted
                        )
                    )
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
                KaelNavTab.SURVEY -> FindBetterSignalView(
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
                            statusBanner = "Measuring radios, GPS & TCP/443 RTT..."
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
                            statusBanner = "Logged ${newPoint.label} • RTT ${perf.latencyMs?.roundToInt() ?: -1} ms"
                            isRunningSurvey = false
                        }
                    },
                    onViewSignalMap = { showSignalMapModal = true },
                    onSaveSurvey = {
                        val file = saveSurveyReportToFile(context, cellSnap, wifiSnap, netPerf, recommendation, surveyPoints)
                        statusBanner = "Exported: ${file.name}"
                    }
                )

                KaelNavTab.RADIOS -> RadiosDetailView(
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

                KaelNavTab.TRAFFIC -> PacketAndHotspotView(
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

                KaelNavTab.HARDWARE -> DeviceCapabilitiesView(
                    capabilities = capabilities,
                    onReinspect = { capabilities = capabilityEngine.inspectAllCapabilities() }
                )

                KaelNavTab.TOOLS -> SensorsUsbAndToolkitView(
                    sensorSnap = sensorSnap,
                    usbDevices = usbDevices,
                    netPerf = netPerf
                )
            }

            if (showSignalMapModal) {
                SignalMapModal(
                    surveyPoints = surveyPoints,
                    onDismiss = { showSignalMapModal = false }
                )
            }
        }
    }
}

@Composable
fun FindBetterSignalView(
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
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SectionCard(title = "CONNECTION STATUS", badge = netPerf?.activeTransport ?: "IDLE") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    // SIM 1 Card
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(BgCanvas)
                            .border(1.dp, StrokeSubtle, RoundedCornerShape(10.dp))
                            .padding(12.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("SIM 1", color = AccentAmber, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            PillBadge(text = cellSnap.networkTypeLabel, color = AccentAmber)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = cellSnap.primaryRsrpDbm?.let { "$it dBm" } ?: "N/A",
                            color = TextHigh,
                            fontSize = 20.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace
                        )
                        Text("RSRP • ${cellSnap.activeOperator}", color = TextMuted, fontSize = 11.sp)
                        Spacer(modifier = Modifier.height(8.dp))
                        SignalProgressBar(
                            score = recommendation.cellularPillar.radioQualityScore,
                            color = AccentAmber
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        KVRow("RSRQ", cellSnap.primaryRsrqDb?.let { "$it dB" } ?: "N/A")
                        KVRow("SINR", cellSnap.primarySinrDb?.let { "$it dB" } ?: "N/A")
                        KVRow("Index", "${recommendation.cellularPillar.compositeScore}/100")
                    }

                    // Wi-Fi Card
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(BgCanvas)
                            .border(1.dp, StrokeSubtle, RoundedCornerShape(10.dp))
                            .padding(12.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("WI-FI", color = AccentEmerald, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            PillBadge(text = wifiSnap.bandLabel, color = AccentEmerald)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = wifiSnap.rssiDbm?.let { "$it dBm" } ?: "N/A",
                            color = TextHigh,
                            fontSize = 20.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace
                        )
                        Text(
                            text = "RSSI • ${wifiSnap.currentSsid}",
                            color = TextMuted,
                            fontSize = 11.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        SignalProgressBar(
                            score = recommendation.wifiPillar.radioQualityScore,
                            color = AccentEmerald
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        KVRow("Link", wifiSnap.linkSpeedMbps?.let { "$it Mbps" } ?: "N/A")
                        KVRow("APs", "${wifiSnap.nearbyAps.size}")
                        KVRow("Index", "${recommendation.wifiPillar.compositeScore}/100")
                    }
                }
            }
        }

        item {
            SectionCard(title = "SIGNAL SURVEY", badge = "${surveyPoints.size} SPOTS") {
                OutlinedTextField(
                    value = spotLabelInput,
                    onValueChange = onSpotLabelChange,
                    label = { Text("Location / Room Label", fontSize = 12.sp) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = { onStartSurvey(false) },
                        enabled = !isRunningSurvey,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = AccentEmerald,
                            contentColor = BgCanvas
                        ),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(
                            text = if (isRunningSurvey) "Sampling..." else "Start Location Survey",
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 13.sp
                        )
                    }
                    OutlinedButton(
                        onClick = { onStartSurvey(true) },
                        enabled = !isRunningSurvey,
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Text("+ Throughput", color = AccentCyan, fontSize = 12.sp)
                    }
                }

                if (statusBanner != null) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = statusBanner,
                        color = AccentCyan,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))
                KVRow("Cellular reading", "${cellSnap.networkTypeLabel} (${cellSnap.primaryRsrpDbm ?: "N/A"} dBm)")
                KVRow("Wi-Fi reading", "${wifiSnap.bandLabel} (${wifiSnap.rssiDbm ?: "N/A"} dBm • ${wifiSnap.nearbyAps.size} APs)")
                KVRow("Bluetooth BLE", "${bleDevices.size} peripheral(s) detected")
                KVRow(
                    "GPS Coordinates",
                    if (sensorSnap.latitude != null) "${"%.5f".format(sensorSnap.latitude)}, ${"%.5f".format(sensorSnap.longitude)} (±${sensorSnap.gpsAccuracyM?.roundToInt()}m)" else "Indoor / Manual Label"
                )
                KVRow(
                    "Latency / Jitter / Loss",
                    "${netPerf?.latencyMs?.roundToInt() ?: "N/A"} ms / ${netPerf?.jitterMs?.roundToInt() ?: "N/A"} ms / ${netPerf?.packetLossPercent?.roundToInt() ?: 0}%"
                )
                KVRow(
                    "DNS / HTTPS / Speed",
                    "DNS ${netPerf?.dnsLookupMs?.roundToInt() ?: "N/A"} ms • HTTPS ${netPerf?.httpsHandshakeMs?.roundToInt() ?: "N/A"} ms • ${netPerf?.downloadMbps?.let { "%.1f Mbps".format(it) } ?: "Not run"}"
                )
            }
        }

        item {
            SectionCard(title = "RECOMMENDATIONS", badge = "4-PILLAR ENGINE") {
                KVRow("Best measured connection", recommendation.bestMeasuredConnection)
                KVRow("Most stable location", recommendation.mostStableLocation)
                KVRow("Lowest latency", recommendation.lowestLatencySummary)
                KVRow("Best measured throughput", recommendation.bestThroughputSummary)

                Spacer(modifier = Modifier.height(10.dp))
                HorizontalDivider(color = StrokeSubtle)
                Spacer(modifier = Modifier.height(10.dp))

                Text("4-Pillar Comparison (Cellular vs Wi-Fi)", color = AccentAmber, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                Spacer(modifier = Modifier.height(4.dp))
                KVRow("Radio Quality (30%)", "Cell ${recommendation.cellularPillar.radioQualityScore} vs Wi-Fi ${recommendation.wifiPillar.radioQualityScore}")
                KVRow("Internet Performance (40%)", "Cell ${recommendation.cellularPillar.internetPerformanceScore} vs Wi-Fi ${recommendation.wifiPillar.internetPerformanceScore}")
                KVRow("Stability (20%)", "Cell ${recommendation.cellularPillar.stabilityScore} vs Wi-Fi ${recommendation.wifiPillar.stabilityScore}")
                KVRow("Confidence (10%)", "Cell ${recommendation.cellularPillar.confidenceScore} vs Wi-Fi ${recommendation.wifiPillar.confidenceScore}")

                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = recommendation.primaryReasoning,
                    color = TextHigh,
                    fontSize = 12.sp,
                    lineHeight = 17.sp
                )

                if (recommendation.actionableSteps.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    recommendation.actionableSteps.forEach { step ->
                        Text("• $step", color = TextMuted, fontSize = 11.sp)
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = onViewSignalMap,
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("View Signal Map (${surveyPoints.size})", color = AccentEmerald, fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = onSaveSurvey,
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Save Survey", color = AccentAmber, fontSize = 12.sp)
                    }
                }
            }
        }
    }
}

@Composable
fun RadiosDetailView(
    cellSnap: CellularSnapshot,
    wifiSnap: WifiSnapshot,
    bleDevices: List<BleDeviceItem>,
    onRefreshScan: () -> Unit,
    onOpenCellularSettings: () -> Unit
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SectionCard(title = "CELLULAR & SIM TELEMETRY", badge = cellSnap.networkTypeLabel) {
                cellSnap.simReadings.forEach { sim ->
                    Text(
                        "SIM Slot ${sim.slotIndex} • ${sim.carrierName} (${sim.networkTech})",
                        color = AccentAmber,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    KVRow("RSRP / RSRQ", "${sim.rsrpDbm ?: "N/A"} dBm / ${sim.rsrqDb ?: "N/A"} dB")
                    KVRow("SINR / RSSI", "${sim.sinrDb ?: "N/A"} dB / ${sim.rssiDbm ?: "N/A"} dBm")
                    KVRow("Cell Identity", sim.cellIdentitySummary)
                    Spacer(modifier = Modifier.height(8.dp))
                }
                Text(cellSnap.limitationNote, color = TextMuted, fontSize = 11.sp)
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onOpenCellularSettings,
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Text("Open Android Cellular Settings", color = AccentCyan, fontSize = 12.sp)
                }
            }
        }

        item {
            SectionCard(title = "WI-FI SPECTRUM & ACCESS POINTS", badge = "${wifiSnap.nearbyAps.size} APs") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(wifiSnap.channelCongestionEstimate, color = AccentEmerald, fontSize = 12.sp)
                    TextButton(onClick = onRefreshScan) {
                        Text("Rescan", color = AccentAmber, fontSize = 12.sp)
                    }
                }
                KVRow("Connected SSID / BSSID", "${wifiSnap.currentSsid} (${wifiSnap.currentBssid})")
                KVRow("IP / Gateway", "${wifiSnap.ipAddress} / ${wifiSnap.gatewayIp}")
                KVRow("Encryption", wifiSnap.securityPosture)
                Text(wifiSnap.scanThrottledNote, color = TextMuted, fontSize = 11.sp)
                Spacer(modifier = Modifier.height(8.dp))

                wifiSnap.nearbyAps.take(15).forEach { ap ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("${ap.ssid} • CH ${ap.channelNumber} (${ap.bandLabel})", color = TextHigh, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                            Text("${ap.bssid} • ${ap.securitySummary}", color = TextMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                        }
                        Text(
                            "${ap.rssiDbm} dBm",
                            color = if (ap.rssiDbm >= -67) AccentEmerald else AccentAmber,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
        }

        item {
            SectionCard(title = "BLUETOOTH LOW ENERGY (BLE)", badge = "${bleDevices.size} SEEN") {
                if (bleDevices.isEmpty()) {
                    Text("No BLE advertisements captured yet. Tap Rescan above to poll BLE.", color = TextMuted, fontSize = 12.sp)
                } else {
                    bleDevices.take(15).forEach { dev ->
                        KVRow("${dev.name} (${dev.address})", "${dev.rssiDbm} dBm")
                    }
                }
            }
        }
    }
}

@Composable
fun PacketAndHotspotView(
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
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SectionCard(
                title = "LOCAL PHONE TRAFFIC INSPECTOR (VpnService)",
                badge = if (vpnActive) "CAPTURING" else "STANDBY"
            ) {
                Text(
                    "Inspects IPv4 packet headers, UDP/53 DNS domain queries, and TCP/443 TLS ClientHello SNI hostnames generated by this phone on Wi-Fi or Cellular.",
                    color = TextMuted,
                    fontSize = 12.sp
                )
                Spacer(modifier = Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onToggleVpn,
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (vpnActive) AccentRed else AccentEmerald,
                            contentColor = BgCanvas
                        )
                    ) {
                        Text(
                            if (vpnActive) "Stop VPN Capture" else "Start Local VPN Capture",
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.sp
                        )
                    }
                    OutlinedButton(
                        onClick = onClearFlows,
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Text("Clear (${packetFlows.size})", color = TextMuted, fontSize = 12.sp)
                    }
                }
                Spacer(modifier = Modifier.height(10.dp))
                if (packetFlows.isEmpty()) {
                    Text("No packets captured in current session.", color = TextMuted, fontSize = 12.sp)
                } else {
                    packetFlows.take(25).forEach { flow ->
                        val meta = flow.dnsQueryDomain?.let { "DNS: $it" }
                            ?: flow.tlsSniHostname?.let { "SNI: $it" }
                            ?: "${flow.packetBytes} B"
                        Text(
                            "[${flow.protocol}] ${flow.sourceIp}:${flow.sourcePort} → ${flow.destIp}:${flow.destPort} • $meta",
                            color = AccentCyan,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(vertical = 2.dp)
                        )
                    }
                }
            }
        }

        item {
            SectionCard(
                title = "HOTSPOT & SUBNET CLIENTS",
                badge = "${hotspotClients.size} PEERS"
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Connected Hotspot Devices & Subnet Neighbors", color = AccentAmber, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    TextButton(onClick = onRefreshHotspot) {
                        Text("Refresh", color = AccentCyan, fontSize = 12.sp)
                    }
                }
                Text(
                    "Unrooted Android forwards tethered hotspot client packets in kernel ip_forward outside VpnService. KAEL enumerates connected hotspot clients via ip neigh & /proc/net/arp and tracks tethered interface RX/TX bytes below.",
                    color = TextMuted,
                    fontSize = 11.sp
                )
                Spacer(modifier = Modifier.height(8.dp))
                if (hotspotClients.isEmpty()) {
                    Text("No active hotspot or LAN neighbor entries returned by kernel.", color = TextMuted, fontSize = 12.sp)
                } else {
                    hotspotClients.forEach { client ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .background(BgCanvas)
                                .border(1.dp, StrokeSubtle, RoundedCornerShape(8.dp))
                                .padding(10.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    "${client.ipAddress} (${client.interfaceName})",
                                    color = AccentEmerald,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    fontFamily = FontFamily.Monospace
                                )
                                Text(
                                    "${client.reachabilityState}${client.rttMs?.let { " • ${it}ms" } ?: ""}",
                                    color = AccentAmber,
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                            Text(
                                "MAC: ${client.macAddress} • ${client.observedTrafficNote}",
                                color = TextMuted,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            }
        }

        item {
            SectionCard(title = "INTERFACE TRAFFIC COUNTERS", badge = "/proc/net/dev") {
                if (ifaceStats.isEmpty()) {
                    Text("Interface counters restricted by SELinux on this Android build.", color = TextMuted, fontSize = 12.sp)
                } else {
                    ifaceStats.forEach { stat ->
                        KVRow(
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
fun DeviceCapabilitiesView(
    capabilities: List<HardwareCapabilityItem>,
    onReinspect: () -> Unit
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "Device Capability Engine (${capabilities.count { it.status == CapabilityStatus.SUPPORTED }}/${capabilities.size} Ready)",
                    color = TextHigh,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold
                )
                TextButton(onClick = onReinspect) {
                    Text("Re-probe", color = AccentCyan, fontSize = 12.sp)
                }
            }
        }

        items(capabilities) { item ->
            val statusColor = when (item.status) {
                CapabilityStatus.SUPPORTED -> AccentEmerald
                CapabilityStatus.PERMISSION_NEEDED -> AccentAmber
                CapabilityStatus.UNSUPPORTED -> AccentRed
            }
            SectionCard(title = item.hardwareName, badge = item.status.name, badgeColor = statusColor) {
                Text(item.kaelApplication, color = TextHigh, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                Spacer(modifier = Modifier.height(2.dp))
                Text(item.detail, color = statusColor, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                Text(item.apiLevelNotes, color = TextMuted, fontSize = 11.sp)
            }
        }
    }
}

@Composable
fun SensorsUsbAndToolkitView(
    sensorSnap: SensorLiveSnapshot,
    usbDevices: List<UsbHardwareItem>,
    netPerf: NetworkPerfResult?
) {
    var hashInput by remember { mutableStateOf("kael-moblab") }
    val sha256Out = remember(hashInput) {
        MessageDigest.getInstance("SHA-256")
            .digest(hashInput.toByteArray())
            .joinToString("") { "%02x".format(it) }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SectionCard(title = "SENSORS & FIELD TELEMETRY", badge = "${sensorSnap.batteryTempCelsius}°C") {
                KVRow("GPS Position", if (sensorSnap.latitude != null) "${"%.5f".format(sensorSnap.latitude)}, ${"%.5f".format(sensorSnap.longitude)}" else "No fix / Indoor")
                KVRow("Compass Heading", sensorSnap.compassAzimuthDeg?.let { "${it.roundToInt()}°" } ?: "N/A")
                KVRow("Magnetic Field", sensorSnap.magneticFieldUt?.let { "${"%.1f".format(it)} µT" } ?: "N/A")
                KVRow(
                    "Accelerometer (X/Y/Z)",
                    if (sensorSnap.accelX != null) "${"%.1f".format(sensorSnap.accelX)} / ${"%.1f".format(sensorSnap.accelY)} / ${"%.1f".format(sensorSnap.accelZ)} m/s²" else "N/A"
                )
                KVRow("Gyroscope", sensorSnap.gyroMagnitudeRad?.let { "${"%.2f".format(it)} rad/s" } ?: "N/A")
                KVRow("Barometer", sensorSnap.pressureHpa?.let { "${"%.1f".format(it)} hPa" } ?: "Not present")
                KVRow("Battery & Voltage", "${sensorSnap.batteryPercent}% • ${sensorSnap.batteryTempCelsius}°C • ${sensorSnap.batteryVoltageMv} mV")
                KVRow("NFC / IR Hardware", "NFC: ${if (sensorSnap.nfcSupported) (if (sensorSnap.nfcEnabled) "ON" else "OFF") else "None"} • IR: ${if (sensorSnap.irEmitterPresent) "YES" else "None"}")
            }
        }

        item {
            SectionCard(title = "USB-C OTG & ESP32 HARDWARE LAB", badge = "${usbDevices.size} ATTACHED") {
                if (usbDevices.isEmpty()) {
                    Text("No USB-C OTG peripheral attached. Connect an ESP32, CP210x/CH340 UART, or supported RF peripheral.", color = TextMuted, fontSize = 12.sp)
                } else {
                    usbDevices.forEach { usb ->
                        KVRow(
                            "${usb.productName} (0x${usb.vendorId.toString(16)}:0x${usb.productId.toString(16)})",
                            usb.kaelDriverCategory
                        )
                    }
                }
            }
        }

        item {
            SectionCard(title = "NETWORK & CRYPTO TOOLKIT", badge = "SHA-256") {
                KVRow("Active Transport", netPerf?.activeTransport ?: "N/A")
                KVRow("DNS Servers", netPerf?.dnsServers?.joinToString(", ")?.ifBlank { "N/A" } ?: "N/A")
                netPerf?.localInterfaceIps?.forEach { ipLine ->
                    KVRow("Interface IP", ipLine)
                }
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = hashInput,
                    onValueChange = { hashInput = it },
                    label = { Text("SHA-256 Input", fontSize = 12.sp) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = sha256Out,
                    color = AccentCyan,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }
}

@Composable
fun SignalMapModal(
    surveyPoints: List<SurveyPoint>,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SurfaceCard,
        title = {
            Text("Signal Survey Map (${surveyPoints.size} Spots)", color = TextHigh, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        },
        text = {
            if (surveyPoints.isEmpty()) {
                Text("No survey spots logged yet. Run Start Location Survey at 2+ positions to compare.", color = TextMuted, fontSize = 13.sp)
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    surveyPoints.forEachIndexed { idx, pt ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(BgCanvas)
                                .border(1.dp, StrokeSubtle, RoundedCornerShape(8.dp))
                                .padding(10.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text("#${idx + 1} ${pt.label}", color = TextHigh, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                PillBadge(text = "BEST: ${pt.recommendedPath}", color = AccentEmerald)
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                "Cell: ${pt.cellularTech} (${pt.cellularRsrpDbm ?: "N/A"} dBm) [${pt.cellularScores.compositeScore}] • Wi-Fi: ${pt.wifiBand} (${pt.wifiRssiDbm ?: "N/A"} dBm) [${pt.wifiScores.compositeScore}]",
                                color = TextMuted,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                "RTT: ${pt.latencyMs?.roundToInt() ?: "N/A"} ms • Loss: ${pt.packetLossPercent.roundToInt()}% • ${if (pt.latitude != null) "${"%.4f".format(pt.latitude)}, ${"%.4f".format(pt.longitude)}" else "Indoor"}",
                                color = AccentCyan,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close", color = AccentEmerald)
            }
        }
    )
}

@Composable
fun SectionCard(
    title: String,
    badge: String? = null,
    badgeColor: Color = AccentCyan,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(SurfaceCard)
            .border(1.dp, StrokeSubtle, RoundedCornerShape(12.dp))
            .padding(14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = title,
                color = TextHigh,
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.6.sp
            )
            if (badge != null) {
                PillBadge(text = badge, color = badgeColor)
            }
        }
        HorizontalDivider(
            modifier = Modifier.padding(vertical = 10.dp),
            thickness = 1.dp,
            color = StrokeSubtle
        )
        content()
    }
}

@Composable
fun PillBadge(text: String, color: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.14f))
            .border(1.dp, color.copy(alpha = 0.4f), RoundedCornerShape(6.dp))
            .padding(horizontal = 8.dp, vertical = 2.dp)
    ) {
        Text(
            text = text,
            color = color,
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            fontFamily = FontFamily.Monospace
        )
    }
}

@Composable
fun SignalProgressBar(score: Int, color: Color) {
    val fraction = (score.coerceIn(0, 100)) / 100f
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(6.dp)
            .clip(RoundedCornerShape(3.dp))
            .background(SurfaceElevated)
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth(fraction)
                .fillMaxHeight()
                .clip(RoundedCornerShape(3.dp))
                .background(color)
        )
    }
}

@Composable
fun KVRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            color = TextMuted,
            fontSize = 12.sp,
            modifier = Modifier.weight(0.45f)
        )
        Text(
            text = value,
            color = TextHigh,
            fontSize = 12.sp,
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
        append("{\n")
        append("  \"product\": \"KAEL MobLab\",\n")
        append("  \"timestampMs\": ${System.currentTimeMillis()},\n")
        append("  \"bestMeasuredConnection\": \"${rec.bestMeasuredConnection}\",\n")
        append("  \"mostStableLocation\": \"${rec.mostStableLocation}\",\n")
        append("  \"reasoning\": \"${rec.primaryReasoning.replace("\"", "'")}\",\n")
        append("  \"cellularOperator\": \"${cell.activeOperator}\",\n")
        append("  \"cellularTech\": \"${cell.networkTypeLabel}\",\n")
        append("  \"cellularRsrpDbm\": ${cell.primaryRsrpDbm ?: "null"},\n")
        append("  \"wifiSsid\": \"${wifi.currentSsid}\",\n")
        append("  \"wifiRssiDbm\": ${wifi.rssiDbm ?: "null"},\n")
        append("  \"latencyMs\": ${perf?.latencyMs ?: "null"},\n")
        append("  \"packetLossPercent\": ${perf?.packetLossPercent ?: 0.0},\n")
        append("  \"surveyPointsCount\": ${points.size}\n")
        append("}\n")
    }
    file.writeText(json)
    return file
}

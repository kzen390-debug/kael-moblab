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
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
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

// Glassmorphism Palette
private val DeepBase = Color(0xFF060913)
private val GlassFillTop = Color(0x24FFFFFF)
private val GlassFillBottom = Color(0x0AFFFFFF)
private val GlassBorderTop = Color(0x42FFFFFF)
private val GlassBorderBottom = Color(0x0DFFFFFF)
private val GlassInnerFill = Color(0x14FFFFFF)

private val MintEmerald = Color(0xFF34D399)
private val SkyCyan = Color(0xFF38BDF8)
private val WarmAmber = Color(0xFFFBBF24)
private val SoftCoral = Color(0xFFF87171)
private val SoftIndigo = Color(0xFF818CF8)
private val TextBright = Color(0xFFF8FAFC)
private val TextSoft = Color(0xFFCBD5E1)
private val TextDim = Color(0xFF94A3B8)

enum class KaelNavTab(val label: String, val icon: ImageVector) {
    SURVEY("Find Signal", Icons.Outlined.Radar),
    RADIOS("Wi-Fi & SIM", Icons.Outlined.Wifi),
    TRAFFIC("Security", Icons.Outlined.Security),
    HARDWARE("My Phone", Icons.Outlined.PhoneAndroid),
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
                    background = DeepBase,
                    surface = Color(0xFF0F172A),
                    primary = MintEmerald,
                    secondary = SkyCyan,
                    tertiary = WarmAmber,
                    onBackground = TextBright,
                    onSurface = TextBright
                )
            ) {
                KaelGlassRoot(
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
fun KaelGlassRoot(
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
    var spotLabelInput by remember { mutableStateOf("Living Room") }

    val packetFlows by KaelVpnPacketService.flows.collectAsState()
    val vpnActive by KaelVpnPacketService.isRunningFlow.collectAsState()
    var hotspotStatus by remember { mutableStateOf<HotspotInterfaceStatus?>(null) }
    var isScanningHotspot by remember { mutableStateOf(false) }
    var hotspotClients by remember { mutableStateOf<List<HotspotClientRecord>>(emptyList()) }
    var ifaceStats by remember { mutableStateOf<List<InterfaceTrafficStat>>(emptyList()) }

    // Live Signal Finder rolling telemetry
    var liveHuntingMode by remember { mutableStateOf(true) }
    var cellHistory by remember { mutableStateOf<List<Int>>(emptyList()) }
    var wifiHistory by remember { mutableStateOf<List<Int>>(emptyList()) }
    var bestCellDbm by remember { mutableStateOf<Int?>(null) }
    var bestWifiDbm by remember { mutableStateOf<Int?>(null) }
    var baselineCellDbm by remember { mutableStateOf<Int?>(null) }
    var baselineWifiDbm by remember { mutableStateOf<Int?>(null) }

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
        hotspotStatus = hotspotMonitor.detectHotspotStatus()
        isScanningHotspot = true
        hotspotClients = hotspotMonitor.scanHotspotAndSubnetClients()
        isScanningHotspot = false
        ifaceStats = hotspotMonitor.readInterfaceTrafficStats()
        recommendation = intelligenceEngine.generateRecommendation(cellSnap, wifiSnap, netPerf, surveyPoints)
    }

    LaunchedEffect(liveHuntingMode) {
        while (true) {
            delay(if (liveHuntingMode) 1000L else 3000L)
            val newCell = cellularCollector.collectSnapshot()
            val newWifi = wifiCollector.collectSnapshot(false)
            cellSnap = newCell
            wifiSnap = newWifi
            bleDevices = bleCollector.getDiscoveredDevices()
            sensorSnap = sensorCollector.captureSnapshot()
            usbDevices = sensorCollector.inspectUsbOtgDevices()
            hotspotStatus = hotspotMonitor.detectHotspotStatus()

            newCell.primaryRsrpDbm?.let { rsrp ->
                cellHistory = (cellHistory + rsrp).takeLast(30)
                if (baselineCellDbm == null) baselineCellDbm = rsrp
                if (bestCellDbm == null || rsrp > bestCellDbm!!) bestCellDbm = rsrp
            }
            if (newWifi.isConnected) {
                newWifi.rssiDbm?.let { rssi ->
                    wifiHistory = (wifiHistory + rssi).takeLast(30)
                    if (baselineWifiDbm == null) baselineWifiDbm = rssi
                    if (bestWifiDbm == null || rssi > bestWifiDbm!!) bestWifiDbm = rssi
                }
            }
            recommendation = intelligenceEngine.generateRecommendation(newCell, newWifi, netPerf, surveyPoints)
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(DeepBase)
    ) {
        // Ambient Glassmorphism Mesh Orbs in Background
        Canvas(modifier = Modifier.fillMaxSize()) {
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(Color(0x3010B981), Color.Transparent),
                    center = Offset(size.width * 0.15f, size.height * 0.12f),
                    radius = size.width * 0.65f
                ),
                radius = size.width * 0.65f,
                center = Offset(size.width * 0.15f, size.height * 0.12f)
            )
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(Color(0x2E38BDF8), Color.Transparent),
                    center = Offset(size.width * 0.88f, size.height * 0.35f),
                    radius = size.width * 0.70f
                ),
                radius = size.width * 0.70f,
                center = Offset(size.width * 0.88f, size.height * 0.35f)
            )
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(Color(0x286366F1), Color.Transparent),
                    center = Offset(size.width * 0.30f, size.height * 0.82f),
                    radius = size.width * 0.75f
                ),
                radius = size.width * 0.75f,
                center = Offset(size.width * 0.30f, size.height * 0.82f)
            )
        }

        Scaffold(
            containerColor = Color.Transparent,
            topBar = {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp)
                ) {
                    GlassSurface(
                        shape = RoundedCornerShape(22.dp),
                        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(36.dp)
                                        .clip(CircleShape)
                                        .background(
                                            Brush.linearGradient(
                                                listOf(MintEmerald.copy(alpha = 0.3f), SkyCyan.copy(alpha = 0.2f))
                                            )
                                        )
                                        .border(1.dp, MintEmerald.copy(alpha = 0.5f), CircleShape),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(
                                        Icons.Outlined.Radar,
                                        contentDescription = null,
                                        tint = MintEmerald,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                                Column {
                                    Text(
                                        text = "KAEL MobLab",
                                        color = TextBright,
                                        fontSize = 17.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                    Text(
                                        text = friendlyConnectionSummary(netPerf, wifiSnap, cellSnap),
                                        color = TextSoft,
                                        fontSize = 12.sp
                                    )
                                }
                            }

                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(GlassInnerFill)
                                    .border(1.dp, GlassBorderTop, RoundedCornerShape(14.dp))
                                    .clickable {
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
                                    .padding(horizontal = 12.dp, vertical = 8.dp)
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Icon(
                                        Icons.Outlined.Refresh,
                                        contentDescription = "Refresh",
                                        tint = SkyCyan,
                                        modifier = Modifier.size(15.dp)
                                    )
                                    Text(
                                        text = "Refresh",
                                        color = TextBright,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.Medium
                                    )
                                }
                            }
                        }
                    }
                }
            },
            bottomBar = {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp)
                ) {
                    GlassSurface(
                        shape = RoundedCornerShape(26.dp),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceEvenly,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            KaelNavTab.entries.forEach { tab ->
                                val selected = currentTab == tab
                                val pillBrush = if (selected) {
                                    Brush.linearGradient(
                                        listOf(MintEmerald.copy(alpha = 0.28f), SkyCyan.copy(alpha = 0.16f))
                                    )
                                } else {
                                    Brush.linearGradient(listOf(Color.Transparent, Color.Transparent))
                                }
                                Column(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(20.dp))
                                        .background(pillBrush)
                                        .then(
                                            if (selected) Modifier.border(
                                                1.dp,
                                                MintEmerald.copy(alpha = 0.45f),
                                                RoundedCornerShape(20.dp)
                                            ) else Modifier
                                        )
                                        .clickable { currentTab = tab }
                                        .padding(horizontal = 12.dp, vertical = 8.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally
                                ) {
                                    Icon(
                                        imageVector = tab.icon,
                                        contentDescription = tab.label,
                                        tint = if (selected) MintEmerald else TextSoft,
                                        modifier = Modifier.size(20.dp)
                                    )
                                    Spacer(modifier = Modifier.height(3.dp))
                                    Text(
                                        text = tab.label,
                                        color = if (selected) TextBright else TextDim,
                                        fontSize = 11.sp,
                                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                                        maxLines = 1
                                    )
                                }
                            }
                        }
                    }
                }
            }
        ) { innerPadding ->
            AnimatedContent(
                targetState = currentTab,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
                label = "TabTransition"
            ) { targetTab ->
                when (targetTab) {
                    KaelNavTab.SURVEY -> FindBetterSignalGlassView(
                        liveHuntingMode = liveHuntingMode,
                        onToggleLiveHunting = { liveHuntingMode = !liveHuntingMode },
                        cellHistory = cellHistory,
                        wifiHistory = wifiHistory,
                        bestCellDbm = bestCellDbm,
                        bestWifiDbm = bestWifiDbm,
                        baselineCellDbm = baselineCellDbm,
                        baselineWifiDbm = baselineWifiDbm,
                        onResetPeak = {
                            cellHistory = cellSnap.primaryRsrpDbm?.let { listOf(it) } ?: emptyList()
                            wifiHistory = if (wifiSnap.isConnected) wifiSnap.rssiDbm?.let { listOf(it) } ?: emptyList() else emptyList()
                            bestCellDbm = cellSnap.primaryRsrpDbm
                            baselineCellDbm = cellSnap.primaryRsrpDbm
                            bestWifiDbm = if (wifiSnap.isConnected) wifiSnap.rssiDbm else null
                            baselineWifiDbm = if (wifiSnap.isConnected) wifiSnap.rssiDbm else null
                        },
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
                                statusBanner = "Checking signal quality, ping & stability..."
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
                                val recPath = if (wScore.compositeScore >= cScore.compositeScore && wifiSnap.isConnected) "Wi-Fi" else "Mobile Data"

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
                                recommendation = intelligenceEngine.generateRecommendation(cellSnap, wifiSnap, perf, updated)
                                statusBanner = "Saved ${newPoint.label} • Best here: $recPath (${perf.latencyMs?.roundToInt() ?: 0} ms ping)"
                                isRunningSurvey = false
                            }
                        },
                        onViewSignalMap = { showSignalMapModal = true },
                        onSaveSurvey = {
                            val file = saveSurveyReportToFile(context, cellSnap, wifiSnap, netPerf, recommendation, surveyPoints)
                            statusBanner = "Report saved to ${file.name}"
                        }
                    )

                    KaelNavTab.RADIOS -> RadiosGlassView(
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

                    KaelNavTab.TRAFFIC -> SecurityAndHotspotGlassView(
                        vpnActive = vpnActive,
                        packetFlows = packetFlows,
                        hotspotStatus = hotspotStatus,
                        isScanningHotspot = isScanningHotspot,
                        hotspotClients = hotspotClients,
                        ifaceStats = ifaceStats,
                        onToggleVpn = {
                            if (vpnActive) {
                                val stopIntent = Intent(context, KaelVpnPacketService::class.java).apply {
                                    action = KaelVpnPacketService.ACTION_STOP
                                }
                                context.startService(stopIntent)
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
                                                        }
                            }
                        },
                        onClearFlows = { KaelVpnPacketService.clearFlows() },
                        onRefreshHotspot = {
                            if (!isScanningHotspot) {
                                scope.launch {
                                    isScanningHotspot = true
                                    hotspotStatus = hotspotMonitor.detectHotspotStatus()
                                    hotspotClients = hotspotMonitor.scanHotspotAndSubnetClients()
                                    ifaceStats = hotspotMonitor.readInterfaceTrafficStats()
                                    isScanningHotspot = false
                                }
                            }
                        }
                    )

                    KaelNavTab.HARDWARE -> HardwareCapabilitiesGlassView(
                        capabilities = capabilities,
                        onReinspect = { capabilities = capabilityEngine.inspectAllCapabilities() }
                    )

                    KaelNavTab.TOOLS -> SensorsAndToolsGlassView(
                        sensorSnap = sensorSnap,
                        usbDevices = usbDevices,
                        netPerf = netPerf
                    )
                }
            }

            if (showSignalMapModal) {
                SignalMapGlassModal(
                    surveyPoints = surveyPoints,
                    onDismiss = { showSignalMapModal = false }
                )
            }
        }
    }
}

@Composable
fun FindBetterSignalGlassView(
    liveHuntingMode: Boolean,
    onToggleLiveHunting: () -> Unit,
    cellHistory: List<Int>,
    wifiHistory: List<Int>,
    bestCellDbm: Int?,
    bestWifiDbm: Int?,
    baselineCellDbm: Int?,
    baselineWifiDbm: Int?,
    onResetPeak: () -> Unit,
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
    var showTechDetails by remember { mutableStateOf(false) }
    val roomPresets = listOf("Living Room", "Bedroom", "Work Desk", "Near Window", "Kitchen", "Outside")

    val bestScore = maxOf(
        recommendation.cellularPillar.compositeScore,
        recommendation.wifiPillar.compositeScore
    )

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        // 0. Live Signal Finder (Real-Time Walk-Around Meter & Sparkline)
        item {
            val activeDbm = if (wifiSnap.isConnected && wifiSnap.rssiDbm != null) wifiSnap.rssiDbm else cellSnap.primaryRsrpDbm
            val activeBest = if (wifiSnap.isConnected && wifiSnap.rssiDbm != null) bestWifiDbm else bestCellDbm
            val activeBase = if (wifiSnap.isConnected && wifiSnap.rssiDbm != null) baselineWifiDbm else baselineCellDbm
            val activeLabel = if (wifiSnap.isConnected && wifiSnap.rssiDbm != null) "Wi-Fi RSSI" else "SIM RSRP"
            val deltaDb = if (activeDbm != null && activeBase != null) activeDbm - activeBase else null
            val headingLabel = sensorSnap.compassAzimuthDeg?.let { deg ->
                val dirs = listOf("N", "NE", "E", "SE", "S", "SW", "W", "NW")
                val idx = (((deg % 360f) + 360f) % 360f / 45f).roundToInt() % 8
                "${dirs[idx]} ${deg.roundToInt()}°"
            } ?: "—"

            GlassCard(
                title = "Live Signal Finder",
                subtitle = "Walk slowly around your room — watch the live graph rise to find your strongest spot",
                badgeText = if (liveHuntingMode) "LIVE 1s" else "3s Poll",
                badgeColor = if (liveHuntingMode) MintEmerald else SkyCyan
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = activeDbm?.let { "$it dBm" } ?: "Waiting...",
                            color = TextBright,
                            fontSize = 24.sp,
                            fontWeight = FontWeight.Bold
                        )
                        val deltaText = when {
                            deltaDb == null -> "$activeLabel • Compass: $headingLabel"
                            deltaDb > 0 -> "$activeLabel • ▲ +${deltaDb} dB stronger • $headingLabel"
                            deltaDb < 0 -> "$activeLabel • ▼ ${deltaDb} dB weaker • $headingLabel"
                            else -> "$activeLabel • Steady • $headingLabel"
                        }
                        Text(
                            text = deltaText,
                            color = when {
                                deltaDb != null && deltaDb > 0 -> MintEmerald
                                deltaDb != null && deltaDb < 0 -> SoftCoral
                                else -> TextSoft
                            },
                            fontSize = 11.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    activeBest?.let { peak ->
                        GlassPill(text = "Best: $peak dBm", color = WarmAmber)
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                LiveSignalSparkline(
                    cellHistory = cellHistory,
                    wifiHistory = wifiHistory,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(92.dp)
                )

                Spacer(modifier = Modifier.height(10.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Button(
                        onClick = onToggleLiveHunting,
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (liveHuntingMode) MintEmerald else SkyCyan,
                            contentColor = DeepBase
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .height(40.dp)
                    ) {
                        Text(
                            text = if (liveHuntingMode) "Live 1s Active" else "Enable Live 1s",
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                    OutlinedButton(
                        onClick = onResetPeak,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.height(40.dp)
                    ) {
                        Text(
                            text = "Reset Peak",
                            color = TextSoft,
                            fontSize = 12.sp,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
            }
        }

        // 1. Hero Smart Recommendation Glass Card
        item {
            GlassCard(
                title = "Best Connection Right Now",
                subtitle = "Based on signal strength, ping speed, and stability",
                badgeText = friendlyScoreWord(bestScore),
                badgeColor = scoreColor(bestScore)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(16.dp)
                ) {
                    ScoreRingGauge(score = bestScore, color = scoreColor(bestScore))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = recommendation.bestMeasuredConnection,
                            color = TextBright,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = recommendation.primaryReasoning,
                            color = TextSoft,
                            fontSize = 12.sp,
                            lineHeight = 17.sp
                        )
                    }
                }

                if (recommendation.actionableSteps.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(GlassInnerFill)
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = "Quick Tips to Improve Signal",
                            color = MintEmerald,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        recommendation.actionableSteps.forEach { tip ->
                            Text("• $tip", color = TextSoft, fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        // 2. Side-by-Side Live Comparison (Mobile Data vs Wi-Fi)
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                // SIM / Mobile Data Glass Tile
                Box(modifier = Modifier.weight(1f)) {
                    val cellScore = recommendation.cellularPillar.compositeScore
                    GlassSurface(
                        shape = RoundedCornerShape(22.dp),
                        contentPadding = PaddingValues(14.dp)
                    ) {
                        Column {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("Mobile Data", color = WarmAmber, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                                GlassPill(text = cellSnap.networkTypeLabel, color = WarmAmber)
                            }
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                text = friendlySignalQuality(cellSnap.primaryRsrpDbm, isWifi = false),
                                color = TextBright,
                                fontSize = 18.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "${cellSnap.activeOperator} • ${cellSnap.primaryRsrpDbm?.let { "$it dBm" } ?: "Waiting"}",
                                color = TextSoft,
                                fontSize = 11.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Spacer(modifier = Modifier.height(10.dp))
                            SmoothProgressBar(score = cellScore, color = WarmAmber)
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = "Quality Score: $cellScore/100",
                                color = TextDim,
                                fontSize = 11.sp
                            )
                        }
                    }
                }

                // Wi-Fi Glass Tile
                Box(modifier = Modifier.weight(1f)) {
                    val wifiScore = recommendation.wifiPillar.compositeScore
                    GlassSurface(
                        shape = RoundedCornerShape(22.dp),
                        contentPadding = PaddingValues(14.dp)
                    ) {
                        Column {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("Wi-Fi", color = MintEmerald, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                                GlassPill(text = wifiSnap.bandLabel, color = MintEmerald)
                            }
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                text = if (wifiSnap.isConnected) friendlySignalQuality(wifiSnap.rssiDbm, isWifi = true) else "Not Connected",
                                color = TextBright,
                                fontSize = 18.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "${wifiSnap.currentSsid} • ${wifiSnap.rssiDbm?.let { "$it dBm" } ?: "Off"}",
                                color = TextSoft,
                                fontSize = 11.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Spacer(modifier = Modifier.height(10.dp))
                            SmoothProgressBar(score = wifiScore, color = MintEmerald)
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = "Quality Score: $wifiScore/100",
                                color = TextDim,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            }
        }

        // 3. Beginner-Friendly Guided Room Survey
        item {
            GlassCard(
                title = "Find Your Best Spot (Room Survey)",
                subtitle = "Pick a room or spot below and tap Test This Spot as you walk around",
                badgeText = "${surveyPoints.size} Saved",
                badgeColor = SkyCyan
            ) {
                // Quick Room Preset Chips
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    roomPresets.forEach { preset ->
                        val active = spotLabelInput.equals(preset, ignoreCase = true)
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(14.dp))
                                .background(if (active) SkyCyan.copy(alpha = 0.25f) else GlassInnerFill)
                                .border(
                                    1.dp,
                                    if (active) SkyCyan else GlassBorderBottom,
                                    RoundedCornerShape(14.dp)
                                )
                                .clickable { onSpotLabelChange(preset) }
                                .padding(horizontal = 12.dp, vertical = 7.dp)
                        ) {
                            Text(
                                text = preset,
                                color = if (active) TextBright else TextSoft,
                                fontSize = 12.sp,
                                fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                OutlinedTextField(
                    value = spotLabelInput,
                    onValueChange = onSpotLabelChange,
                    label = { Text("Custom Spot Name", fontSize = 12.sp) },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(modifier = Modifier.height(12.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Button(
                        onClick = { onStartSurvey(false) },
                        enabled = !isRunningSurvey,
                        shape = RoundedCornerShape(16.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MintEmerald,
                            contentColor = DeepBase
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                    ) {
                        Icon(Icons.Outlined.LocationOn, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = if (isRunningSurvey) "Testing Spot..." else "Test This Spot",
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp
                        )
                    }

                    OutlinedButton(
                        onClick = { onStartSurvey(true) },
                        enabled = !isRunningSurvey,
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.height(48.dp)
                    ) {
                        Icon(Icons.Outlined.Speed, contentDescription = null, tint = SkyCyan, modifier = Modifier.size(17.dp))
                        Spacer(modifier = Modifier.width(5.dp))
                        Text("+ Speed", color = SkyCyan, fontSize = 12.sp)
                    }
                }

                if (statusBanner != null) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(SkyCyan.copy(alpha = 0.14f))
                            .border(1.dp, SkyCyan.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
                            .padding(10.dp)
                    ) {
                        Text(text = statusBanner, color = TextBright, fontSize = 12.sp)
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))

                // Friendly 3-column summary pills
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    MiniStatTile(
                        modifier = Modifier.weight(1f),
                        label = "Ping (Delay)",
                        value = netPerf?.latencyMs?.let { "${it.roundToInt()} ms" } ?: "--",
                        accent = SkyCyan
                    )
                    MiniStatTile(
                        modifier = Modifier.weight(1f),
                        label = "Packet Loss",
                        value = "${netPerf?.packetLossPercent?.roundToInt() ?: 0}%",
                        accent = if ((netPerf?.packetLossPercent ?: 0.0) == 0.0) MintEmerald else SoftCoral
                    )
                    MiniStatTile(
                        modifier = Modifier.weight(1f),
                        label = "Best Spot",
                        value = surveyPoints.maxByOrNull {
                            maxOf(it.cellularScores.compositeScore, it.wifiScores.compositeScore)
                        }?.label ?: "None yet",
                        accent = WarmAmber
                    )
                }

                Spacer(modifier = Modifier.height(12.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedButton(
                        onClick = onViewSignalMap,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Compare Spots (${surveyPoints.size})", color = MintEmerald, fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = onSaveSurvey,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Export Report", color = WarmAmber, fontSize = 12.sp)
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                // Expandable Technical Details for Advanced Users
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .clickable { showTechDetails = !showTechDetails }
                        .padding(vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (showTechDetails) "Hide Advanced Radio Numbers" else "Show Advanced Radio Numbers (RSRP, SINR, DNS)",
                        color = TextDim,
                        fontSize = 11.sp
                    )
                    Icon(
                        imageVector = if (showTechDetails) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                        contentDescription = null,
                        tint = TextDim,
                        modifier = Modifier.size(18.dp)
                    )
                }

                if (showTechDetails) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(GlassInnerFill)
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        GlassKVRow("Cellular RSRP / RSRQ / SINR", "${cellSnap.primaryRsrpDbm ?: "N/A"} dBm / ${cellSnap.primaryRsrqDb ?: "N/A"} dB / ${cellSnap.primarySinrDb ?: "N/A"} dB")
                        GlassKVRow("Wi-Fi RSSI / Link Speed", "${wifiSnap.rssiDbm ?: "N/A"} dBm / ${wifiSnap.linkSpeedMbps ?: "N/A"} Mbps")
                        GlassKVRow("Bluetooth BLE Devices", "${bleDevices.size} in range")
                        GlassKVRow("DNS Lookup / HTTPS Handshake", "${netPerf?.dnsLookupMs?.roundToInt() ?: "N/A"} ms / ${netPerf?.httpsHandshakeMs?.roundToInt() ?: "N/A"} ms")
                        GlassKVRow("GPS Location", if (sensorSnap.latitude != null) "${"%.5f".format(sensorSnap.latitude)}, ${"%.5f".format(sensorSnap.longitude)}" else "Indoor mode")
                    }
                }
            }
        }
    }
}

@Composable
fun RadiosGlassView(
    cellSnap: CellularSnapshot,
    wifiSnap: WifiSnapshot,
    bleDevices: List<BleDeviceItem>,
    onRefreshScan: () -> Unit,
    onOpenCellularSettings: () -> Unit
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        item {
            GlassCard(
                title = "SIM & Mobile Network",
                subtitle = "Live cellular signal from your phone's modem",
                badgeText = cellSnap.networkTypeLabel,
                badgeColor = WarmAmber
            ) {
                cellSnap.simReadings.forEach { sim ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .background(GlassInnerFill)
                            .padding(12.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "SIM ${sim.slotIndex} • ${sim.carrierName}",
                                color = TextBright,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold
                            )
                            GlassPill(
                                text = friendlySignalQuality(sim.rsrpDbm, isWifi = false),
                                color = WarmAmber
                            )
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        GlassKVRow("Signal Power (RSRP)", sim.rsrpDbm?.let { "$it dBm" } ?: "Not reported")
                        GlassKVRow("Signal Quality (RSRQ / SINR)", "${sim.rsrqDb ?: "--"} dB / ${sim.sinrDb ?: "--"} dB")
                        GlassKVRow("Tower Info", sim.cellIdentitySummary)
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                }

                OutlinedButton(
                    onClick = onOpenCellularSettings,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Outlined.Settings, contentDescription = null, tint = SkyCyan, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Open Android SIM & Network Settings", color = SkyCyan, fontSize = 12.sp)
                }
            }
        }

        item {
            GlassCard(
                title = "Wi-Fi Networks & Channels",
                subtitle = wifiSnap.channelCongestionEstimate,
                badgeText = "${wifiSnap.nearbyAps.size} Networks",
                badgeColor = MintEmerald
            ) {
                GlassKVRow("Connected Network", wifiSnap.currentSsid)
                GlassKVRow("Wi-Fi Security", wifiSnap.securityPosture)
                GlassKVRow("Phone IP / Router IP", "${wifiSnap.ipAddress} / ${wifiSnap.gatewayIp}")

                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Nearby Wi-Fi Access Points", color = TextSoft, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    TextButton(onClick = onRefreshScan) {
                        Text("Scan Again", color = MintEmerald, fontSize = 12.sp)
                    }
                }

                wifiSnap.nearbyAps.take(12).forEach { ap ->
                    val apScore = when {
                        ap.rssiDbm >= -55 -> 95
                        ap.rssiDbm >= -67 -> 80
                        ap.rssiDbm >= -76 -> 58
                        else -> 30
                    }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(GlassInnerFill)
                            .padding(10.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = ap.ssid,
                                color = TextBright,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            GlassPill(
                                text = "${ap.bandLabel} • Ch ${ap.channelNumber}",
                                color = if (ap.bandLabel == "5 GHz" || ap.bandLabel == "6 GHz") MintEmerald else WarmAmber
                            )
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "${friendlySignalQuality(ap.rssiDbm, true)} (${ap.rssiDbm} dBm) • ${ap.securitySummary}",
                            color = TextSoft,
                            fontSize = 11.sp
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        SmoothProgressBar(
                            score = apScore,
                            color = if (apScore >= 75) MintEmerald else WarmAmber
                        )
                    }
                }
            }
        }

        item {
            GlassCard(
                title = "Nearby Bluetooth (BLE) Devices",
                subtitle = "Wireless accessories and beacons around your phone",
                badgeText = "${bleDevices.size} Found",
                badgeColor = SoftIndigo
            ) {
                if (bleDevices.isEmpty()) {
                    Text(
                        text = "No Bluetooth Low Energy devices spotted yet. Tap Scan Again above to refresh.",
                        color = TextSoft,
                        fontSize = 12.sp
                    )
                } else {
                    bleDevices.take(12).forEach { dev ->
                        GlassKVRow("${dev.name} (${dev.address})", "${dev.rssiDbm} dBm")
                    }
                }
            }
        }
    }
}

@Composable
fun SecurityAndHotspotGlassView(
    vpnActive: Boolean,
    packetFlows: List<PacketFlowRecord>,
    hotspotStatus: HotspotInterfaceStatus?,
    isScanningHotspot: Boolean,
    hotspotClients: List<HotspotClientRecord>,
    ifaceStats: List<InterfaceTrafficStat>,
    onToggleVpn: () -> Unit,
    onClearFlows: () -> Unit,
    onRefreshHotspot: () -> Unit
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        // 1. Phone Wi-Fi & Cellular Traffic Inspector
        item {
            GlassCard(
                title = "My Phone Traffic Inspector",
                subtitle = "See which domains and servers apps on your phone are contacting over Wi-Fi or mobile data",
                badgeText = if (vpnActive) "Active" else "Paused",
                badgeColor = if (vpnActive) MintEmerald else TextDim
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Button(
                        onClick = onToggleVpn,
                        shape = RoundedCornerShape(16.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (vpnActive) SoftCoral else MintEmerald,
                            contentColor = DeepBase
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .height(46.dp)
                    ) {
                        Icon(
                            imageVector = if (vpnActive) Icons.Outlined.Warning else Icons.Outlined.Lock,
                            contentDescription = null,
                            modifier = Modifier.size(17.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = if (vpnActive) "Stop Traffic Monitor" else "Start Traffic Monitor",
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp
                        )
                    }
                    OutlinedButton(
                        onClick = onClearFlows,
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.height(46.dp)
                    ) {
                        Text("Clear (${packetFlows.size})", color = TextSoft, fontSize = 12.sp)
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                if (packetFlows.isEmpty()) {
                    Text(
                        text = "Tap Start Traffic Monitor above to inspect live DNS domain requests and server connections made by your phone.",
                        color = TextSoft,
                        fontSize = 12.sp
                    )
                } else {
                    packetFlows.take(20).forEach { flow ->
                        val titleText = flow.dnsQueryDomain?.let { "Domain Lookup: $it" }
                            ?: flow.tlsSniHostname?.let { "HTTPS Server: $it" }
                            ?: "${flow.protocol} Connection to ${flow.destIp}:${flow.destPort}"
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 3.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(GlassInnerFill)
                                .padding(10.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = titleText,
                                    color = TextBright,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                GlassPill(text = flow.protocol, color = SkyCyan)
                            }
                            Text(
                                text = "${flow.sourceIp}:${flow.sourcePort} → ${flow.destIp}:${flow.destPort} (${flow.packetBytes} bytes)",
                                color = TextDim,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }
            }
        }

        // 2. Who Is Connected to My Hotspot / Wi-Fi
        item {
            val isHotspotOn = hotspotStatus?.isHotspotActive == true
            GlassCard(
                title = "Devices on My Hotspot & Wi-Fi",
                subtitle = "Detects active hotspot interfaces and sweeps your local subnet for connected devices",
                badgeText = if (isHotspotOn) "Hotspot Active" else "${hotspotClients.size} Devices",
                badgeColor = if (isHotspotOn) MintEmerald else WarmAmber
            ) {
                // Hotspot interface status banner (Android 11-15 compatible)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(GlassInnerFill)
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        text = if (isHotspotOn) {
                            "Hotspot Active • Gateway: ${hotspotStatus?.hotspotGatewayIp ?: "Active"}"
                        } else {
                            "Hotspot Status: Not Active"
                        },
                        color = if (isHotspotOn) MintEmerald else TextBright,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = hotspotStatus?.detectionMethod ?: "Tap Scan Devices to inspect active interfaces",
                        color = TextSoft,
                        fontSize = 11.sp
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Connected Hotspot & Local Devices (${hotspotClients.size})",
                        color = TextSoft,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(
                        onClick = onRefreshHotspot,
                        enabled = !isScanningHotspot
                    ) {
                        Text(
                            text = if (isScanningHotspot) "Scanning..." else "Scan Devices",
                            color = if (isScanningHotspot) WarmAmber else SkyCyan,
                            fontSize = 12.sp,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }

                if (isScanningHotspot) {
                    Text(
                        text = "Sweeping your local hotspot / Wi-Fi subnet for reachable devices...",
                        color = SkyCyan,
                        fontSize = 12.sp
                    )
                } else if (hotspotClients.isEmpty()) {
                    Text(
                        text = "No reachable hotspot or local subnet devices detected right now. Make sure another device is connected and awake, then tap Scan Devices.",
                        color = TextSoft,
                        fontSize = 12.sp
                    )
                } else {
                    hotspotClients.forEach { client ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp)
                                .clip(RoundedCornerShape(14.dp))
                                .background(GlassInnerFill)
                                .padding(12.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Outlined.Devices, contentDescription = null, tint = MintEmerald, modifier = Modifier.size(18.dp))
                                    Column {
                                        Text(
                                            text = client.ipAddress,
                                            color = TextBright,
                                            fontSize = 14.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                        if (!client.hostname.isNullOrBlank()) {
                                            Text(
                                                text = client.hostname,
                                                color = SkyCyan,
                                                fontSize = 11.sp,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                }
                                GlassPill(
                                    text = "${client.reachabilityState}${client.rttMs?.let { " • ${it}ms" } ?: ""}",
                                    color = MintEmerald
                                )
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "${client.observedTrafficNote} • Interface: ${client.interfaceName}",
                                color = TextSoft,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            }
        }

        // 3. Hotspot & Network Data Volume
        item {
            GlassCard(
                title = "Hotspot & Network Data Usage",
                subtitle = "Total data downloaded and uploaded across your Hotspot, Wi-Fi, and SIM interfaces",
                badgeText = "Live Counters",
                badgeColor = SkyCyan
            ) {
                if (ifaceStats.isEmpty()) {
                    Text(
                        text = "Per-interface traffic counters are hidden by Android security policy on this device version.",
                        color = TextSoft,
                        fontSize = 12.sp
                    )
                } else {
                    ifaceStats.forEach { stat ->
                        GlassKVRow(
                            "${stat.roleLabel} (${stat.interfaceName})",
                            "↓ ${formatBytes(stat.rxBytes)} / ↑ ${formatBytes(stat.txBytes)}"
                        )
                    }
                }
            }
        }

        // 4. Built-in Quick Guide
        item {
            var showGuide by remember { mutableStateOf(false) }
            GlassCard(
                title = "How to Use KAEL MobLab",
                subtitle = "Step-by-step guide for Live Signal Finder, Traffic Inspector & Hotspot Scanner",
                badgeText = if (showGuide) "Open" else "Guide",
                badgeColor = SoftIndigo
            ) {
                TextButton(
                    onClick = { showGuide = !showGuide },
                    contentPadding = PaddingValues(0.dp)
                ) {
                    Text(
                        text = if (showGuide) "Hide Quick Guide" else "Read Quick Guide",
                        color = SkyCyan,
                        fontSize = 12.sp,
                        maxLines = 1,
                        softWrap = false
                    )
                }
                if (showGuide) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = "1. Live Signal Finder (Find Signal tab): Enable Live 1s mode, walk slowly around your room, and watch the sparkline rise to find your peak dBm spot. Tap Save Spot to compare rooms.",
                            color = TextSoft,
                            fontSize = 12.sp
                        )
                        Text(
                            text = "2. My Phone Traffic Inspector (Security tab): Tap Start Traffic Monitor and approve Android's local VPN prompt. Your internet stays online while KAEL logs your own phone's live DNS domain lookups.",
                            color = TextSoft,
                            fontSize = 12.sp
                        )
                        Text(
                            text = "3. Hotspot & Local Devices (Security tab): Turn on your Hotspot and tap Scan Devices. KAEL detects your hotspot interface and sweeps your local subnet for reachable devices and ping times.",
                            color = TextSoft,
                            fontSize = 12.sp
                        )
                        Text(
                            text = "4. Android 15 Boundaries: Standard Android apps cannot decrypt HTTPS payloads or capture traffic from other tethered devices without root; KAEL surfaces all lawful, OS-exposed telemetry.",
                            color = TextDim,
                            fontSize = 11.sp
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun HardwareCapabilitiesGlassView(
    capabilities: List<HardwareCapabilityItem>,
    onReinspect: () -> Unit
) {
    val readyCount = capabilities.count { it.status == CapabilityStatus.SUPPORTED }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        item {
            GlassCard(
                title = "Your Phone's Hardware Capabilities",
                subtitle = "KAEL automatically checks which radios and sensors are built into your phone",
                badgeText = "$readyCount/${capabilities.size} Ready",
                badgeColor = MintEmerald
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "$readyCount hardware modules active on this phone",
                        color = TextBright,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = onReinspect) {
                        Text(
                            text = "Re-check",
                            color = SkyCyan,
                            fontSize = 12.sp,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
            }
        }

        items(capabilities) { item ->
            val (badgeLabel, statusColor) = when (item.status) {
                CapabilityStatus.SUPPORTED -> "Ready" to MintEmerald
                CapabilityStatus.PERMISSION_NEEDED -> "Needs Permission" to WarmAmber
                CapabilityStatus.UNSUPPORTED -> "Not on Phone" to SoftCoral
            }
            GlassCard(
                title = item.hardwareName,
                subtitle = item.kaelApplication,
                badgeText = badgeLabel,
                badgeColor = statusColor
            ) {
                Text(text = item.detail, color = TextBright, fontSize = 12.sp)
            }
        }
    }
}

@Composable
fun SensorsAndToolsGlassView(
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
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        item {
            GlassCard(
                title = "Live Phone Sensors",
                subtitle = "Orientation, environment, and battery health",
                badgeText = "${sensorSnap.batteryTempCelsius}°C",
                badgeColor = MintEmerald
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    MiniStatTile(
                        modifier = Modifier.weight(1f),
                        label = "Compass",
                        value = sensorSnap.compassAzimuthDeg?.let { "${it.roundToInt()}°" } ?: "N/A",
                        accent = SkyCyan
                    )
                    MiniStatTile(
                        modifier = Modifier.weight(1f),
                        label = "Battery",
                        value = "${sensorSnap.batteryPercent}% (${sensorSnap.batteryTempCelsius}°C)",
                        accent = MintEmerald
                    )
                    MiniStatTile(
                        modifier = Modifier.weight(1f),
                        label = "Barometer",
                        value = sensorSnap.pressureHpa?.let { "${it.roundToInt()} hPa" } ?: "None",
                        accent = WarmAmber
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
                GlassKVRow("GPS Position", if (sensorSnap.latitude != null) "${"%.5f".format(sensorSnap.latitude)}, ${"%.5f".format(sensorSnap.longitude)}" else "Indoor / No GPS Fix")
                GlassKVRow("Magnetic Field", sensorSnap.magneticFieldUt?.let { "${"%.1f".format(it)} µT" } ?: "N/A")
                GlassKVRow("Motion (Accelerometer)", if (sensorSnap.accelX != null) "${"%.1f".format(sensorSnap.accelX)}, ${"%.1f".format(sensorSnap.accelY)}, ${"%.1f".format(sensorSnap.accelZ)} m/s²" else "N/A")
                GlassKVRow("NFC / Infrared Remote", "NFC: ${if (sensorSnap.nfcSupported) (if (sensorSnap.nfcEnabled) "Ready" else "Turned Off") else "No"} • IR: ${if (sensorSnap.irEmitterPresent) "Ready" else "No"}")
            }
        }

        item {
            GlassCard(
                title = "USB-C OTG Hardware Lab",
                subtitle = "Plug in ESP32 boards, USB serial adapters, or external RF tools",
                badgeText = "${usbDevices.size} Connected",
                badgeColor = SkyCyan
            ) {
                if (usbDevices.isEmpty()) {
                    Text(
                        text = "No USB-C accessory plugged in. Connect an ESP32 or USB OTG serial adapter to inspect it here.",
                        color = TextSoft,
                        fontSize = 12.sp
                    )
                } else {
                    usbDevices.forEach { usb ->
                        GlassKVRow(usb.productName, usb.kaelDriverCategory)
                    }
                }
            }
        }

        item {
            GlassCard(
                title = "Network Info & Security Hash Tool",
                subtitle = "Active DNS servers, local IP addresses, and SHA-256 generator",
                badgeText = "Utilities",
                badgeColor = SoftIndigo
            ) {
                GlassKVRow("Active Connection", netPerf?.activeTransport ?: "Checking")
                GlassKVRow("DNS Servers", netPerf?.dnsServers?.joinToString(", ")?.ifBlank { "Default" } ?: "Default")
                netPerf?.localInterfaceIps?.forEach { ipLine ->
                    GlassKVRow("Local IP", ipLine)
                }
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = hashInput,
                    onValueChange = { hashInput = it },
                    label = { Text("Text to Hash (SHA-256)", fontSize = 12.sp) },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = sha256Out,
                    color = SkyCyan,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }
}

@Composable
fun SignalMapGlassModal(
    surveyPoints: List<SurveyPoint>,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = Color(0xFF0F172A),
        shape = RoundedCornerShape(24.dp),
        title = {
            Text(
                text = "Tested Locations (${surveyPoints.size})",
                color = TextBright,
                fontSize = 17.sp,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            if (surveyPoints.isEmpty()) {
                Text(
                    text = "You haven't tested any spots yet. Pick a room label and tap 'Test This Spot' in at least 2 places to compare them.",
                    color = TextSoft,
                    fontSize = 13.sp
                )
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    surveyPoints.forEachIndexed { idx, pt ->
                        val bestHere = maxOf(pt.cellularScores.compositeScore, pt.wifiScores.compositeScore)
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .background(GlassInnerFill)
                                .border(1.dp, GlassBorderTop, RoundedCornerShape(16.dp))
                                .padding(12.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "#${idx + 1} ${pt.label}",
                                    color = TextBright,
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                GlassPill(text = "Use ${pt.recommendedPath}", color = MintEmerald)
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "Score: $bestHere/100 • Ping: ${pt.latencyMs?.roundToInt() ?: "--"} ms • Loss: ${pt.packetLossPercent.roundToInt()}%",
                                color = TextSoft,
                                fontSize = 12.sp
                            )
                            Text(
                                text = "Mobile: ${pt.cellularTech} (${pt.cellularRsrpDbm ?: "--"} dBm) • Wi-Fi: ${pt.wifiBand} (${pt.wifiRssiDbm ?: "--"} dBm)",
                                color = TextDim,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Done", color = MintEmerald, fontWeight = FontWeight.Bold)
            }
        }
    )
}

@Composable
fun GlassSurface(
    shape: RoundedCornerShape = RoundedCornerShape(24.dp),
    contentPadding: PaddingValues = PaddingValues(18.dp),
    content: @Composable BoxScope.() -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(
                Brush.linearGradient(
                    colors = listOf(GlassFillTop, GlassFillBottom)
                )
            )
            .border(
                width = 1.dp,
                brush = Brush.linearGradient(
                    colors = listOf(GlassBorderTop, GlassBorderBottom)
                ),
                shape = shape
            )
            .animateContentSize()
            .padding(contentPadding),
        content = content
    )
}

@Composable
fun GlassCard(
    title: String,
    subtitle: String? = null,
    badgeText: String? = null,
    badgeColor: Color = SkyCyan,
    content: @Composable ColumnScope.() -> Unit
) {
    GlassSurface {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = title,
                        color = TextBright,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold
                    )
                    if (subtitle != null) {
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = subtitle,
                            color = TextDim,
                            fontSize = 12.sp
                        )
                    }
                }
                if (badgeText != null) {
                    Spacer(modifier = Modifier.width(8.dp))
                    GlassPill(text = badgeText, color = badgeColor)
                }
            }
            Spacer(modifier = Modifier.height(14.dp))
            content()
        }
    }
}

@Composable
fun GlassPill(text: String, color: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.16f))
            .border(1.dp, color.copy(alpha = 0.45f), RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 4.dp)
    ) {
        Text(
            text = text,
            color = color,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            softWrap = false
        )
    }
}

@Composable
fun LiveSignalSparkline(
    cellHistory: List<Int>,
    wifiHistory: List<Int>,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(GlassInnerFill)
            .border(1.dp, GlassBorderBottom, RoundedCornerShape(14.dp))
            .padding(horizontal = 10.dp, vertical = 8.dp)
    ) {
        if (cellHistory.size < 2 && wifiHistory.size < 2) {
            Text(
                text = "Collecting live signal samples...",
                color = TextDim,
                fontSize = 11.sp,
                modifier = Modifier.align(Alignment.Center)
            )
        } else {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val minDbm = -125f
                val maxDbm = -45f
                val span = (maxDbm - minDbm).coerceAtLeast(1f)

                // Subtle horizontal reference lines
                listOf(0.25f, 0.5f, 0.75f).forEach { frac ->
                    val y = size.height * frac
                    drawLine(
                        color = Color(0x1EFFFFFF),
                        start = Offset(0f, y),
                        end = Offset(size.width, y),
                        strokeWidth = 1f
                    )
                }

                fun drawSeries(values: List<Int>, lineColor: Color) {
                    if (values.size < 2) return
                    val path = Path()
                    val stepX = size.width / (values.size - 1).coerceAtLeast(1)
                    var lastX = 0f
                    var lastY = size.height
                    values.forEachIndexed { idx, dbm ->
                        val norm = ((dbm.toFloat() - minDbm) / span).coerceIn(0f, 1f)
                        val x = idx * stepX
                        val y = size.height * (1f - norm)
                        if (idx == 0) path.moveTo(x, y) else path.lineTo(x, y)
                        lastX = x
                        lastY = y
                    }
                    drawPath(
                        path = path,
                        color = lineColor,
                        style = Stroke(width = 4f, cap = StrokeCap.Round)
                    )
                    drawCircle(
                        color = lineColor,
                        radius = 7f,
                        center = Offset(lastX, lastY)
                    )
                }

                drawSeries(cellHistory, WarmAmber)
                drawSeries(wifiHistory, MintEmerald)
            }
        }
    }
}

@Composable
fun ScoreRingGauge(score: Int, color: Color) {
    val animatedProgress by animateFloatAsState(
        targetValue = (score.coerceIn(0, 100)) / 100f,
        animationSpec = tween(durationMillis = 650),
        label = "RingGauge"
    )
    Box(
        modifier = Modifier.size(68.dp),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            drawArc(
                color = Color.White.copy(alpha = 0.10f),
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                style = Stroke(width = 7.dp.toPx(), cap = StrokeCap.Round)
            )
            drawArc(
                color = color,
                startAngle = -90f,
                sweepAngle = 360f * animatedProgress,
                useCenter = false,
                style = Stroke(width = 7.dp.toPx(), cap = StrokeCap.Round)
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = "$score",
                color = TextBright,
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = "/100",
                color = TextDim,
                fontSize = 9.sp
            )
        }
    }
}

@Composable
fun SmoothProgressBar(score: Int, color: Color) {
    val animatedFraction by animateFloatAsState(
        targetValue = (score.coerceIn(4, 100)) / 100f,
        animationSpec = tween(durationMillis = 500),
        label = "SmoothBar"
    )
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(8.dp)
            .clip(RoundedCornerShape(50))
            .background(Color.White.copy(alpha = 0.10f))
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth(animatedFraction)
                .fillMaxHeight()
                .clip(RoundedCornerShape(50))
                .background(
                    Brush.horizontalGradient(
                        listOf(color.copy(alpha = 0.75f), color)
                    )
                )
        )
    }
}

@Composable
fun MiniStatTile(
    modifier: Modifier = Modifier,
    label: String,
    value: String,
    accent: Color
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(GlassInnerFill)
            .border(1.dp, GlassBorderBottom, RoundedCornerShape(14.dp))
            .padding(horizontal = 10.dp, vertical = 9.dp)
    ) {
        Text(text = label, color = TextDim, fontSize = 10.sp, maxLines = 1)
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = value,
            color = accent,
            fontSize = 13.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun GlassKVRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            color = TextSoft,
            fontSize = 12.sp,
            modifier = Modifier.weight(0.46f)
        )
        Text(
            text = value,
            color = TextBright,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.weight(0.54f)
        )
    }
}

private fun friendlyConnectionSummary(
    perf: NetworkPerfResult?,
    wifi: WifiSnapshot,
    cell: CellularSnapshot
): String = when {
    wifi.isConnected -> "Connected to ${wifi.currentSsid} (${wifi.bandLabel})"
    cell.permissionGranted -> "Mobile Data • ${cell.activeOperator} (${cell.networkTypeLabel})"
    else -> perf?.activeTransport ?: "Checking connection..."
}

private fun friendlySignalQuality(dbm: Int?, isWifi: Boolean): String {
    if (dbm == null) return "Checking..."
    return if (isWifi) {
        when {
            dbm >= -58 -> "Excellent"
            dbm >= -68 -> "Good"
            dbm >= -77 -> "Fair"
            else -> "Weak"
        }
    } else {
        when {
            dbm >= -88 -> "Excellent"
            dbm >= -98 -> "Good"
            dbm >= -108 -> "Fair"
            else -> "Weak"
        }
    }
}

private fun friendlyScoreWord(score: Int): String = when {
    score >= 82 -> "Excellent"
    score >= 65 -> "Good"
    score >= 45 -> "Fair"
    else -> "Weak"
}

private fun scoreColor(score: Int): Color = when {
    score >= 78 -> MintEmerald
    score >= 52 -> WarmAmber
    else -> SoftCoral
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

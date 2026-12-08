package ai.kael.moblab

import ai.kael.moblab.engine.*
import ai.kael.moblab.model.*
import ai.kael.moblab.security.FileTransferProgressState
import ai.kael.moblab.security.HotspotAndLanSecurityMonitor
import ai.kael.moblab.security.KaelVpnPacketService
import ai.kael.moblab.update.KaelAppUpdater
import ai.kael.moblab.update.UpdateInfo
import ai.kael.moblab.ui.MultiSimNetworksCard
import ai.kael.moblab.ui.NetworkBoosterCard
import ai.kael.moblab.ui.NetworkSpeedTestCard
import ai.kael.moblab.ui.SignalOscilloscopeCard
import ai.kael.moblab.security.ReceivedFileRecord
import ai.kael.moblab.security.TransferPhase
import ai.kael.moblab.security.WifiLabScreen
import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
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
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch
import java.io.File
import java.io.FileOutputStream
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
    SURVEY("Signal", Icons.Outlined.Radar),
    RADIOS("Radios", Icons.Outlined.Wifi),
    WIFI_LAB("WiFi Lab", Icons.Outlined.Lock),
    TRAFFIC("Security", Icons.Outlined.Security),
    HARDWARE("Phone", Icons.Outlined.PhoneAndroid),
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
        hotspotMonitor = HotspotAndLanSecurityMonitor(this)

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
        hotspotMonitor.stopLanMulticastInspector()
        hotspotMonitor.stopOwnedDeviceProxy()
        hotspotMonitor.stopLanFileServer()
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
    val receivedFiles by hotspotMonitor.receivedFiles.collectAsState()
    val latestReceivedAlert by hotspotMonitor.latestReceivedFileAlert.collectAsState()
    val transferProgress by hotspotMonitor.transferProgress.collectAsState()

    var vpnActive by remember { mutableStateOf(KaelVpnPacketService.isRunning.get()) }
    var lanMulticastActive by remember { mutableStateOf(hotspotMonitor.isLanCaptureRunning.get()) }
    var ownedProxyActive by remember { mutableStateOf(hotspotMonitor.isOwnedDeviceProxyRunning.get()) }
    var fileServerActive by remember { mutableStateOf(hotspotMonitor.isFileServerRunning.get()) }
    var isScanningWifiDevices by remember { mutableStateOf(false) }
    var hotspotClients by remember { mutableStateOf<List<HotspotClientRecord>>(emptyList()) }
    var ifaceStats by remember { mutableStateOf<List<InterfaceTrafficStat>>(emptyList()) }
    var selectedTargetIpForFile by remember { mutableStateOf("") }

    // GitHub Auto-Update state
    var updateInfo by remember { mutableStateOf<UpdateInfo?>(null) }
    var isCheckingUpdate by remember { mutableStateOf(false) }
    var isDownloadingUpdate by remember { mutableStateOf(false) }
    var updateDownloadProgress by remember { mutableStateOf(0f) }
    var updateStatusMessage by remember { mutableStateOf<String?>(null) }
    var showUpdateDialog by remember { mutableStateOf(false) }

    // Continuous Signal Oscilloscope & Network Booster state
    val boosterEngine = remember { NetworkBoosterEngine() }
    var oscilloscopeRunning by remember { mutableStateOf(true) }
    var oscilloscopeIntervalMs by remember { mutableStateOf(1000L) }
    var sim1History by remember { mutableStateOf<List<Int>>(emptyList()) }
    var sim2History by remember { mutableStateOf<List<Int>>(emptyList()) }
    var wifiHistory by remember { mutableStateOf<List<Int>>(emptyList()) }
    var boostReport by remember { mutableStateOf<NetworkBoostReport?>(null) }
    var isBoostingNetwork by remember { mutableStateOf(false) }
    var speedTestState by remember { mutableStateOf(SpeedTestSnapshot()) }
    var isRunningSpeedTest by remember { mutableStateOf(false) }

    val filePickerLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                val staged = withContext(Dispatchers.IO) {
                    copyUriToStagingFile(context, uri)
                }
                if (staged != null) {
                    fileServerActive = true
                    hotspotMonitor.sendFileToWifiDevice(
                        scope = scope,
                        targetIp = selectedTargetIpForFile,
                        file = staged.first,
                        displayName = staged.second,
                        originalUri = uri
                    )
                }
            }
        }
    }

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

        hotspotMonitor.startLanFileServer(scope, 8080)
        // Automatically check GitHub Releases for a newer KAEL MobLab APK
        isCheckingUpdate = true
        val latestRel = KaelAppUpdater.checkForUpdate()
        updateInfo = latestRel
        isCheckingUpdate = false
        if (latestRel.ok && KaelAppUpdater.isNewerVersion(latestRel.tag, BuildConfig.VERSION_NAME)) {
            showUpdateDialog = true
        }
        fileServerActive = true

        netPerf = networkEngine.runDiagnostics(runThroughputTest = false)
        isScanningWifiDevices = true
        hotspotClients = hotspotMonitor.scanHotspotAndSubnetClients()
        isScanningWifiDevices = false
        ifaceStats = hotspotMonitor.readInterfaceTrafficStats()
        recommendation = intelligenceEngine.generateRecommendation(cellSnap, wifiSnap, netPerf, surveyPoints)
    }

    LaunchedEffect(oscilloscopeRunning, oscilloscopeIntervalMs) {
        if (!oscilloscopeRunning) return@LaunchedEffect
        var tick = 0
        while (true) {
            if (tick % 3 == 0) {
                cellularCollector.requestLiveModemRefresh()
            }
            val liveCell = cellularCollector.collectSnapshot()
            val liveWifi = wifiCollector.collectSnapshot(false)
            cellSnap = liveCell
            wifiSnap = liveWifi

            liveCell.simReadings.getOrNull(0)?.rsrpDbm?.let { v ->
                sim1History = (sim1History + v).takeLast(60)
            }
            liveCell.simReadings.getOrNull(1)?.rsrpDbm?.let { v ->
                sim2History = (sim2History + v).takeLast(60)
            }
            if (liveWifi.isConnected) {
                liveWifi.rssiDbm?.let { v ->
                    wifiHistory = (wifiHistory + v).takeLast(60)
                }
            }
            tick++
            delay(oscilloscopeIntervalMs)
        }
    }

    LaunchedEffect(Unit) {
        while (true) {
            delay(3000)
            if (!hotspotMonitor.isFileServerRunning.get()) {
                hotspotMonitor.startLanFileServer(scope, 8080)
            }
            cellSnap = cellularCollector.collectSnapshot()
            wifiSnap = wifiCollector.collectSnapshot(false)
            bleDevices = bleCollector.getDiscoveredDevices()
            sensorSnap = sensorCollector.captureSnapshot()
            usbDevices = sensorCollector.inspectUsbOtgDevices()
            vpnActive = KaelVpnPacketService.isRunning.get()
            lanMulticastActive = hotspotMonitor.isLanCaptureRunning.get()
            ownedProxyActive = hotspotMonitor.isOwnedDeviceProxyRunning.get()
            fileServerActive = hotspotMonitor.isFileServerRunning.get()
            recommendation = intelligenceEngine.generateRecommendation(cellSnap, wifiSnap, netPerf, surveyPoints)
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(DeepBase)
    ) {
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
                        .statusBarsPadding()
                        .padding(horizontal = 16.dp, vertical = 8.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(20.dp))
                            .background(Brush.linearGradient(listOf(GlassFillTop, GlassFillBottom)))
                            .border(
                                1.dp,
                                Brush.linearGradient(listOf(GlassBorderTop, GlassBorderBottom)),
                                RoundedCornerShape(20.dp)
                            )
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            modifier = Modifier
                                .weight(1f)
                                .padding(end = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(34.dp)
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
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "KAEL MobLab",
                                    color = TextBright,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = friendlyConnectionSummary(netPerf, wifiSnap, cellSnap),
                                    color = TextSoft,
                                    fontSize = 11.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }

                        Box(
                            modifier = Modifier
                                .height(34.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(GlassInnerFill)
                                .border(1.dp, GlassBorderTop, RoundedCornerShape(12.dp))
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
                                .padding(horizontal = 10.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Icon(
                                    Icons.Outlined.Refresh,
                                    contentDescription = "Refresh",
                                    tint = SkyCyan,
                                    modifier = Modifier.size(14.dp)
                                )
                                Text(
                                    text = "Sync",
                                    color = TextBright,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1
                                )
                            }
                        }
                    }
                }
            },
            bottomBar = {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .navigationBarsPadding()
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(24.dp))
                            .background(Brush.linearGradient(listOf(GlassFillTop, GlassFillBottom)))
                            .border(
                                1.dp,
                                Brush.linearGradient(listOf(GlassBorderTop, GlassBorderBottom)),
                                RoundedCornerShape(24.dp)
                            )
                            .padding(horizontal = 6.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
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
                                    .weight(1f)
                                    .clip(RoundedCornerShape(18.dp))
                                    .background(pillBrush)
                                    .then(
                                        if (selected) Modifier.border(
                                            1.dp,
                                            MintEmerald.copy(alpha = 0.45f),
                                            RoundedCornerShape(18.dp)
                                        ) else Modifier
                                    )
                                    .clickable { currentTab = tab }
                                    .padding(horizontal = 2.dp, vertical = 7.dp),
                                horizontalAlignment = Alignment.CenterHorizontally
                            ) {
                                Icon(
                                    imageVector = tab.icon,
                                    contentDescription = tab.label,
                                    tint = if (selected) MintEmerald else TextSoft,
                                    modifier = Modifier.size(19.dp)
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = tab.label,
                                    color = if (selected) TextBright else TextDim,
                                    fontSize = 10.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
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
                        sim1History = sim1History,
                        sim2History = sim2History,
                        wifiHistory = wifiHistory,
                        oscilloscopeRunning = oscilloscopeRunning,
                        oscilloscopeIntervalMs = oscilloscopeIntervalMs,
                        onToggleOscilloscope = { oscilloscopeRunning = !oscilloscopeRunning },
                        onSelectOscilloscopeInterval = { oscilloscopeIntervalMs = it },
                        onClearOscilloscope = {
                            sim1History = emptyList()
                            sim2History = emptyList()
                            wifiHistory = emptyList()
                        },
                        speedTestState = speedTestState,
                        isRunningSpeedTest = isRunningSpeedTest,
                        onRunSpeedTest = {
                            if (!isRunningSpeedTest) {
                                scope.launch {
                                    isRunningSpeedTest = true
                                    val result = networkEngine.runSpeedTest { liveSnap ->
                                        speedTestState = liveSnap
                                    }
                                    speedTestState = result
                                    if (result.phase == SpeedTestPhase.DONE) {
                                        val updatedPerf = (netPerf ?: NetworkPerfResult(
                                            activeTransport = result.transportLabel,
                                            targetEndpoint = "1.1.1.1:443",
                                            latencyMs = result.pingMs,
                                            jitterMs = result.jitterMs,
                                            packetLossPercent = 0.0,
                                            dnsLookupMs = null,
                                            httpsHandshakeMs = null,
                                            downloadMbps = result.downloadMbps,
                                            uploadMbps = result.uploadMbps,
                                            estimatedDataUsedKb = (result.dataUsedMb * 1024).roundToInt(),
                                            dnsServers = emptyList(),
                                            localInterfaceIps = emptyList(),
                                            timestampMs = result.timestampMs
                                        )).copy(
                                            latencyMs = result.pingMs ?: netPerf?.latencyMs,
                                            jitterMs = result.jitterMs ?: netPerf?.jitterMs,
                                            downloadMbps = result.downloadMbps ?: netPerf?.downloadMbps,
                                            uploadMbps = result.uploadMbps ?: netPerf?.uploadMbps,
                                            timestampMs = result.timestampMs
                                        )
                                        netPerf = updatedPerf
                                        recommendation = intelligenceEngine.generateRecommendation(cellSnap, wifiSnap, updatedPerf, surveyPoints)
                                    }
                                    isRunningSpeedTest = false
                                }
                            }
                        },
                        boostReport = boostReport,
                        isBoostingNetwork = isBoostingNetwork,
                        onRunNetworkBoost = {
                            if (!isBoostingNetwork) {
                                scope.launch {
                                    isBoostingNetwork = true
                                    val (rep, newCell, newWifi) = boosterEngine.runOptimizeAndBoost(
                                        cellularCollector = cellularCollector,
                                        wifiCollector = wifiCollector,
                                        networkEngine = networkEngine
                                    )
                                    boostReport = rep
                                    cellSnap = newCell
                                    wifiSnap = newWifi
                                    recommendation = intelligenceEngine.generateRecommendation(newCell, newWifi, netPerf, surveyPoints)
                                    isBoostingNetwork = false
                                }
                            }
                        },
                        onOpenDnsSettings = {
                            try {
                                context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
                            } catch (_: Exception) {
                                try { context.startActivity(Intent(Settings.ACTION_SETTINGS)) } catch (_: Exception) {}
                            }
                        },
                        onOpenSimSettings = {
                            try {
                                context.startActivity(Intent(Settings.ACTION_NETWORK_OPERATOR_SETTINGS))
                            } catch (_: Exception) {
                                try { context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) } catch (_: Exception) {}
                            }
                        },
                        onOpenWifiSettings = {
                            try {
                                context.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS))
                            } catch (_: Exception) {}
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

                    KaelNavTab.WIFI_LAB -> WifiLabScreen(wifiSnapshot = wifiSnap)

                    KaelNavTab.TRAFFIC -> SecurityAndHotspotGlassView(
                        vpnActive = vpnActive,
                        lanMulticastActive = lanMulticastActive,
                        ownedProxyActive = ownedProxyActive,
                        fileServerActive = fileServerActive,
                        isScanningWifiDevices = isScanningWifiDevices,
                        phoneWifiIp = hotspotMonitor.getPrimaryLanIp(),
                        transferProgress = transferProgress,
                        receivedFiles = receivedFiles,
                        packetFlows = packetFlows,
                        hotspotClients = hotspotClients,
                        ifaceStats = ifaceStats,
                        onSendFileToDevice = { targetIp ->
                            selectedTargetIpForFile = targetIp
                            filePickerLauncher.launch("*/*")
                        },
                        onRetryDirectPush = {
                            val f = hotspotMonitor.stagedFile
                            val name = hotspotMonitor.stagedFileName
                            val target = hotspotMonitor.targetDeviceIp
                            if (f != null && f.exists()) {
                                scope.launch {
                                    hotspotMonitor.sendFileToWifiDevice(scope, target, f, name)
                                }
                            }
                        },
                        onQuickShareFile = {
                            val uri = hotspotMonitor.stagedFileUri
                            if (uri != null) {
                                try {
                                    val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                        type = "*/*"
                                        putExtra(Intent.EXTRA_STREAM, uri)
                                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                    }
                                    context.startActivity(Intent.createChooser(shareIntent, "Beam File via Quick Share / Bluetooth"))
                                } catch (_: Exception) {}
                            }
                        },
                        onDismissTransferProgress = {
                            hotspotMonitor.clearTransferProgress()
                        },
                        onShareLanLink = { link ->
                            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_SUBJECT, "KAEL MobLab Wi-Fi File Drop")
                                putExtra(Intent.EXTRA_TEXT, "Download or send files on our Wi-Fi at: $link")
                            }
                            context.startActivity(Intent.createChooser(sendIntent, "Share Wi-Fi File Drop Link"))
                        },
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
                        onToggleLanMulticast = {
                            if (lanMulticastActive) {
                                hotspotMonitor.stopLanMulticastInspector()
                                lanMulticastActive = false
                            } else {
                                hotspotMonitor.startLanMulticastInspector(scope)
                                lanMulticastActive = true
                            }
                        },
                        onToggleOwnedProxy = {
                            if (ownedProxyActive) {
                                hotspotMonitor.stopOwnedDeviceProxy()
                                ownedProxyActive = false
                            } else {
                                hotspotMonitor.startOwnedDeviceProxy(scope, 8888)
                                ownedProxyActive = true
                            }
                        },
                        onClearFlows = { KaelVpnPacketService.clearFlows() },
                        onRefreshHotspot = {
                            scope.launch {
                                isScanningWifiDevices = true
                                hotspotClients = hotspotMonitor.scanHotspotAndSubnetClients()
                                ifaceStats = hotspotMonitor.readInterfaceTrafficStats()
                                isScanningWifiDevices = false
                            }
                        }
                    )

                    KaelNavTab.HARDWARE -> HardwareCapabilitiesGlassView(
                        capabilities = capabilities,
                        onReinspect = { capabilities = capabilityEngine.inspectAllCapabilities() },
                        updateInfo = updateInfo,
                        isCheckingUpdate = isCheckingUpdate,
                        isDownloadingUpdate = isDownloadingUpdate,
                        updateDownloadProgress = updateDownloadProgress,
                        updateStatusMessage = updateStatusMessage,
                        onCheckForUpdate = {
                            if (!isCheckingUpdate && !isDownloadingUpdate) {
                                scope.launch {
                                    isCheckingUpdate = true
                                    updateStatusMessage = "Checking GitHub Releases..."
                                    val info = KaelAppUpdater.checkForUpdate()
                                    updateInfo = info
                                    isCheckingUpdate = false
                                    updateStatusMessage = when {
                                        !info.ok -> "Check failed: ${info.error ?: "Unable to reach GitHub"}"
                                        KaelAppUpdater.isNewerVersion(info.tag, BuildConfig.VERSION_NAME) ->
                                            "New update available: ${info.tag}!"
                                        else -> "You're up to date (v${BuildConfig.VERSION_NAME})."
                                    }
                                }
                            }
                        },
                        onDownloadAndInstall = { url ->
                            if (!isDownloadingUpdate && url.isNotBlank()) {
                                scope.launch {
                                    isDownloadingUpdate = true
                                    updateDownloadProgress = 0.02f
                                    updateStatusMessage = "Downloading latest APK..."
                                    val res = KaelAppUpdater.downloadAndInstallApk(context, url) { p ->
                                        updateDownloadProgress = p
                                    }
                                    isDownloadingUpdate = false
                                    updateStatusMessage = res.fold(
                                        onSuccess = { "APK ready — follow Android's install prompt." },
                                        onFailure = { it.message ?: "Update download failed" }
                                    )
                                }
                            }
                        },
                        onOpenReleasePage = { url ->
                            try {
                                context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url.ifBlank { KaelAppUpdater.GITHUB_RELEASES_URL })))
                            } catch (_: Exception) {}
                        }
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

            val pendingUpdate = updateInfo
            if (showUpdateDialog && pendingUpdate != null && pendingUpdate.ok &&
                KaelAppUpdater.isNewerVersion(pendingUpdate.tag, BuildConfig.VERSION_NAME)
            ) {
                UpdateAvailableDialog(
                    info = pendingUpdate,
                    isDownloading = isDownloadingUpdate,
                    downloadProgress = updateDownloadProgress,
                    statusMessage = updateStatusMessage,
                    onUpdateNow = {
                        if (!isDownloadingUpdate && pendingUpdate.downloadUrl.isNotBlank()) {
                            scope.launch {
                                isDownloadingUpdate = true
                                updateDownloadProgress = 0.02f
                                updateStatusMessage = "Downloading ${pendingUpdate.tag}..."
                                val res = KaelAppUpdater.downloadAndInstallApk(context, pendingUpdate.downloadUrl) { p ->
                                    updateDownloadProgress = p
                                }
                                isDownloadingUpdate = false
                                updateStatusMessage = res.fold(
                                    onSuccess = { "Installer opened — confirm update on Android." },
                                    onFailure = { it.message ?: "Update failed" }
                                )
                            }
                        }
                    },
                    onOpenReleasePage = {
                        try {
                            context.startActivity(
                                Intent(Intent.ACTION_VIEW, Uri.parse(pendingUpdate.releaseUrl.ifBlank { KaelAppUpdater.GITHUB_RELEASES_URL }))
                            )
                        } catch (_: Exception) {}
                    },
                    onDismiss = { if (!isDownloadingUpdate) showUpdateDialog = false }
                )
            }

            // Full-Screen "Done Receiving File!" Popup Dialog on the Receiver Device
            val alertRecord = latestReceivedAlert
            if (alertRecord != null) {
                ReceiverDoneDialog(
                    record = alertRecord,
                    onViewInSecurityTab = {
                        hotspotMonitor.dismissReceivedFileAlert()
                        currentTab = KaelNavTab.TRAFFIC
                    },
                    onDismiss = {
                        hotspotMonitor.dismissReceivedFileAlert()
                    }
                )
            }
        }
    }
}

@Composable
fun ReceiverDoneDialog(
    record: ReceivedFileRecord,
    onViewInSecurityTab: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = Color(0xFF0F172A),
        shape = RoundedCornerShape(26.dp),
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(MintEmerald.copy(alpha = 0.22f))
                        .border(1.dp, MintEmerald, CircleShape),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        Icons.Outlined.CheckCircle,
                        contentDescription = "Done Receiving",
                        tint = MintEmerald,
                        modifier = Modifier.size(24.dp)
                    )
                }
                Column {
                    Text(
                        text = "Done Receiving File!",
                        color = MintEmerald,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "100% Verified Wi-Fi Delivery",
                        color = TextSoft,
                        fontSize = 12.sp
                    )
                }
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(GlassInnerFill)
                    .border(1.dp, MintEmerald.copy(alpha = 0.45f), RoundedCornerShape(16.dp))
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                GlassKVRow("File Name", record.fileName)
                GlassKVRow("File Size", "${formatBytes(record.sizeBytes)} (100%)")
                GlassKVRow("Sent From IP", record.senderIp)
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Saved directly to:\n${record.savedPath}",
                    color = SkyCyan,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        },
        confirmButton = {
            Button(
                onClick = onViewInSecurityTab,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MintEmerald,
                    contentColor = DeepBase
                ),
                shape = RoundedCornerShape(14.dp)
            ) {
                Text("Done • View Files", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Close", color = TextSoft)
            }
        }
    )
}

@Composable
fun FindBetterSignalGlassView(
    sim1History: List<Int>,
    sim2History: List<Int>,
    wifiHistory: List<Int>,
    oscilloscopeRunning: Boolean,
    oscilloscopeIntervalMs: Long,
    onToggleOscilloscope: () -> Unit,
    onSelectOscilloscopeInterval: (Long) -> Unit,
    onClearOscilloscope: () -> Unit,
    speedTestState: SpeedTestSnapshot,
    isRunningSpeedTest: Boolean,
    onRunSpeedTest: () -> Unit,
    boostReport: NetworkBoostReport?,
    isBoostingNetwork: Boolean,
    onRunNetworkBoost: () -> Unit,
    onOpenDnsSettings: () -> Unit,
    onOpenSimSettings: () -> Unit,
    onOpenWifiSettings: () -> Unit,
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
        // 0A. Continuous Live Signal Oscilloscope
        item {
            SignalOscilloscopeCard(
                cellSnap = cellSnap,
                wifiSnap = wifiSnap,
                sim1History = sim1History,
                sim2History = sim2History,
                wifiHistory = wifiHistory,
                isRunning = oscilloscopeRunning,
                intervalMs = oscilloscopeIntervalMs,
                onToggleRunning = onToggleOscilloscope,
                onSelectInterval = onSelectOscilloscopeInterval,
                onClearTrace = onClearOscilloscope
            )
        }

        // 0A2. Live Network Speed Test (Download & Upload Mbps)
        item {
            NetworkSpeedTestCard(
                snapshot = speedTestState,
                isRunning = isRunningSpeedTest,
                cellSnap = cellSnap,
                wifiSnap = wifiSnap,
                onRunSpeedTest = onRunSpeedTest
            )
        }

        // 0B. All Detected SIM Networks (Dual-SIM / Multi-SIM)
        item {
            MultiSimNetworksCard(
                simReadings = cellSnap.simReadings,
                onOpenSimSettings = onOpenSimSettings
            )
        }

        // 0C. Network Booster & DNS Optimizer
        item {
            NetworkBoosterCard(
                report = boostReport,
                isBoosting = isBoostingNetwork,
                onRunBoost = onRunNetworkBoost,
                onOpenDnsSettings = onOpenDnsSettings,
                onOpenSimSettings = onOpenSimSettings,
                onOpenWifiSettings = onOpenWifiSettings
            )
        }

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
                            text = recommendation.bestMeasuredConnection.replace("\"", ""),
                            color = TextBright,
                            fontSize = 15.sp,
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

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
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
                                text = "${wifiSnap.currentSsid.replace("\"", "")} • ${wifiSnap.rssiDbm?.let { "$it dBm" } ?: "Off"}",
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

        item {
            GlassCard(
                title = "Find Your Best Spot (Room Survey)",
                subtitle = "Pick a room or spot below and tap Test This Spot as you walk around",
                badgeText = "${surveyPoints.size} Saved",
                badgeColor = SkyCyan
            ) {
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
                GlassKVRow("Connected Network", wifiSnap.currentSsid.replace("\"", ""))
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
    lanMulticastActive: Boolean,
    ownedProxyActive: Boolean,
    fileServerActive: Boolean,
    isScanningWifiDevices: Boolean,
    phoneWifiIp: String,
    transferProgress: FileTransferProgressState,
    receivedFiles: List<ReceivedFileRecord>,
    packetFlows: List<PacketFlowRecord>,
    hotspotClients: List<HotspotClientRecord>,
    ifaceStats: List<InterfaceTrafficStat>,
    onSendFileToDevice: (String) -> Unit,
    onRetryDirectPush: () -> Unit,
    onQuickShareFile: () -> Unit,
    onDismissTransferProgress: () -> Unit,
    onShareLanLink: (String) -> Unit,
    onToggleVpn: () -> Unit,
    onToggleLanMulticast: () -> Unit,
    onToggleOwnedProxy: () -> Unit,
    onClearFlows: () -> Unit,
    onRefreshHotspot: () -> Unit
) {
    val dropPortalUrl = "http://$phoneWifiIp:8080"

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        // 1. All Devices Connected to My Wi-Fi & Hotspot + Live File Transmission Progress Monitor
        item {
            GlassCard(
                title = "Devices on My Wi-Fi & Hotspot",
                subtitle = "Open KAEL MobLab on both devices for instant zero-link file push, or use Quick Share",
                badgeText = if (isScanningWifiDevices) "Scanning..." else "${hotspotClients.size} Found",
                badgeColor = MintEmerald
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = onRefreshHotspot,
                        enabled = !isScanningWifiDevices,
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = SkyCyan,
                            contentColor = DeepBase
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .height(44.dp)
                    ) {
                        Icon(Icons.Outlined.Devices, contentDescription = null, modifier = Modifier.size(17.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = if (isScanningWifiDevices) "Scanning Wi-Fi..." else "Scan Wi-Fi Devices",
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                    }

                    OutlinedButton(
                        onClick = { onSendFileToDevice("") },
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.height(44.dp)
                    ) {
                        Icon(Icons.Outlined.UploadFile, contentDescription = null, tint = MintEmerald, modifier = Modifier.size(17.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Send File", color = MintEmerald, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                }

                // Live File Transmission Progress & Verification Card
                if (transferProgress.phase != TransferPhase.IDLE) {
                    Spacer(modifier = Modifier.height(12.dp))
                    val (statusLabel, phaseColor) = when (transferProgress.phase) {
                        TransferPhase.STAGING -> "PREPARING" to SkyCyan
                        TransferPhase.TRANSMITTING_P2P -> "TRANSMITTING (${transferProgress.progressPercent}%)" to SkyCyan
                        TransferPhase.HOSTED_WAITING_FOR_PEER -> "NEEDS RECEIVER" to WarmAmber
                        TransferPhase.TRANSMITTING_TO_BROWSER -> "SENDING (${transferProgress.progressPercent}%)" to SkyCyan
                        TransferPhase.RECEIVING_FROM_PEER -> "RECEIVING (${transferProgress.progressPercent}%)" to SkyCyan
                        TransferPhase.COMPLETED_VERIFIED -> "DONE • 100% SENT" to MintEmerald
                        TransferPhase.FAILED -> "INTERRUPTED" to SoftCoral
                        TransferPhase.IDLE -> "" to SkyCyan
                    }

                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .background(phaseColor.copy(alpha = 0.13f))
                            .border(1.dp, phaseColor.copy(alpha = 0.5f), RoundedCornerShape(16.dp))
                            .padding(14.dp)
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
                                Icon(
                                    imageVector = when (transferProgress.phase) {
                                        TransferPhase.COMPLETED_VERIFIED -> Icons.Outlined.CheckCircle
                                        TransferPhase.HOSTED_WAITING_FOR_PEER -> Icons.Outlined.Info
                                        TransferPhase.FAILED -> Icons.Outlined.Warning
                                        else -> Icons.Outlined.Send
                                    },
                                    contentDescription = null,
                                    tint = phaseColor,
                                    modifier = Modifier.size(18.dp)
                                )
                                Text(
                                    text = transferProgress.fileName.ifBlank { "File Transfer" },
                                    color = TextBright,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Spacer(modifier = Modifier.width(6.dp))
                            GlassPill(text = statusLabel, color = phaseColor)
                        }

                        Spacer(modifier = Modifier.height(10.dp))

                        SmoothProgressBar(
                            score = transferProgress.progressPercent,
                            color = phaseColor
                        )

                        Spacer(modifier = Modifier.height(6.dp))

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "${formatBytes(transferProgress.bytesTransferred)} / ${formatBytes(transferProgress.totalBytes)} (${transferProgress.progressPercent}%)",
                                color = TextBright,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (transferProgress.speedMbps > 0.0) "${"%.1f".format(transferProgress.speedMbps)} Mbps • Peer: ${transferProgress.targetOrPeerIp}" else "Peer: ${transferProgress.targetOrPeerIp}",
                                color = TextSoft,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }

                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = transferProgress.verificationMessage,
                            color = TextSoft,
                            fontSize = 11.sp,
                            lineHeight = 15.sp
                        )

                        Spacer(modifier = Modifier.height(10.dp))

                        // Zero-Link Action Buttons (Retry Direct Push + Quick Share / Bluetooth + Dismiss)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            if (transferProgress.phase == TransferPhase.HOSTED_WAITING_FOR_PEER || transferProgress.phase == TransferPhase.FAILED) {
                                Button(
                                    onClick = onRetryDirectPush,
                                    shape = RoundedCornerShape(10.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = MintEmerald,
                                        contentColor = DeepBase
                                    ),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Retry Direct Push", fontSize = 11.sp, fontWeight = FontWeight.Bold, maxLines = 1)
                                }
                            }
                            OutlinedButton(
                                onClick = onQuickShareFile,
                                shape = RoundedCornerShape(10.dp),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Quick Share / BT", color = SkyCyan, fontSize = 11.sp, maxLines = 1)
                            }
                            TextButton(
                                onClick = onDismissTransferProgress,
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp)
                            ) {
                                Text("Dismiss", color = TextDim, fontSize = 11.sp)
                            }
                        }

                        Spacer(modifier = Modifier.height(4.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Browser Fallback: ${transferProgress.dropUrl.ifBlank { dropPortalUrl }}",
                                color = TextDim,
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "Share Link",
                                color = WarmAmber,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.clickable { onShareLanLink(dropPortalUrl) }
                            )
                        }
                    }
                }

                // Receiver Status Card: Shows files received on THIS phone with "DONE RECEIVING" badge
                if (receivedFiles.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .background(MintEmerald.copy(alpha = 0.14f))
                            .border(1.dp, MintEmerald.copy(alpha = 0.55f), RoundedCornerShape(16.dp))
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Icon(Icons.Outlined.CheckCircle, contentDescription = null, tint = MintEmerald, modifier = Modifier.size(18.dp))
                                Text(
                                    text = "Done Receiving on This Device (${receivedFiles.size})",
                                    color = TextBright,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            GlassPill(text = "SAVED TO DOWNLOADS", color = MintEmerald)
                        }
                        receivedFiles.forEach { rf ->
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(GlassInnerFill)
                                    .padding(8.dp)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = "✓ ${rf.fileName}",
                                        color = MintEmerald,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.Bold,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Text(
                                        text = "${formatBytes(rf.sizeBytes)} • From ${rf.senderIp}",
                                        color = TextBright,
                                        fontSize = 11.sp
                                    )
                                }
                                Text(
                                    text = "Saved: ${rf.savedPath}",
                                    color = TextSoft,
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                if (hotspotClients.isEmpty()) {
                    Text(
                        text = "Tap 'Scan Wi-Fi Devices' above to find every phone, laptop, smart TV, and router on your current Wi-Fi or Hotspot.",
                        color = TextSoft,
                        fontSize = 12.sp
                    )
                } else {
                    hotspotClients.forEach { client ->
                        val isMe = client.reachabilityState == "THIS PHONE"
                        val isActiveTarget = transferProgress.phase != TransferPhase.IDLE && transferProgress.targetOrPeerIp == client.ipAddress
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp)
                                .clip(RoundedCornerShape(14.dp))
                                .background(GlassInnerFill)
                                .border(
                                    1.dp,
                                    if (isActiveTarget) MintEmerald else GlassBorderBottom,
                                    RoundedCornerShape(14.dp)
                                )
                                .padding(12.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(
                                        imageVector = if (isMe) Icons.Outlined.PhoneAndroid else Icons.Outlined.Devices,
                                        contentDescription = null,
                                        tint = if (isMe) SkyCyan else MintEmerald,
                                        modifier = Modifier.size(18.dp)
                                    )
                                    Column {
                                        Text(
                                            text = client.ipAddress,
                                            color = TextBright,
                                            fontSize = 14.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                        Text(
                                            text = "${client.reachabilityState}${client.rttMs?.let { " • ${it}ms" } ?: ""}",
                                            color = if (isMe) SkyCyan else MintEmerald,
                                            fontSize = 11.sp
                                        )
                                    }
                                }

                                if (!isMe) {
                                    Box(
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(12.dp))
                                            .background(MintEmerald.copy(alpha = 0.2f))
                                            .border(1.dp, MintEmerald.copy(alpha = 0.55f), RoundedCornerShape(12.dp))
                                            .clickable { onSendFileToDevice(client.ipAddress) }
                                            .padding(horizontal = 12.dp, vertical = 7.dp)
                                    ) {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(5.dp)
                                        ) {
                                            Icon(
                                                Icons.Outlined.Send,
                                                contentDescription = "Send File",
                                                tint = MintEmerald,
                                                modifier = Modifier.size(14.dp)
                                            )
                                            Text(
                                                text = if (isActiveTarget && transferProgress.phase == TransferPhase.COMPLETED_VERIFIED) "Sent 100%" else "Send File",
                                                color = TextBright,
                                                fontSize = 11.sp,
                                                fontWeight = FontWeight.Bold
                                            )
                                        }
                                    }
                                } else {
                                    GlassPill(text = "THIS PHONE (RECEIVER ON)", color = SkyCyan)
                                }
                            }
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = client.observedTrafficNote,
                                color = TextBright,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "Host/MAC: ${client.macAddress} • Interface: ${client.interfaceName}",
                                color = TextDim,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            }
        }

        // 2. Multi-Device & Local Packet Inspector
        item {
            val activeModes = listOf(vpnActive, lanMulticastActive, ownedProxyActive).count { it }
            GlassCard(
                title = "Live Packet & Domain Inspector",
                subtitle = "Inspect packets from this phone AND from your other owned devices on Wi-Fi or Hotspot",
                badgeText = if (activeModes > 0) "$activeModes Active" else "Ready",
                badgeColor = if (activeModes > 0) MintEmerald else TextDim
            ) {
                PacketToggleRow(
                    title = "1. This Phone's Packets (Local VPN)",
                    description = "Captures DNS domains, HTTPS server names (SNI), and IP/port headers from this phone",
                    isActive = vpnActive,
                    onToggle = onToggleVpn
                )

                Spacer(modifier = Modifier.height(8.dp))

                PacketToggleRow(
                    title = "2. Other Wi-Fi Devices' Broadcast Packets",
                    description = "Captures live mDNS (UDP 5353) and SSDP (UDP 1900) discovery packets sent by other devices on your Wi-Fi",
                    isActive = lanMulticastActive,
                    onToggle = onToggleLanMulticast
                )

                Spacer(modifier = Modifier.height(8.dp))

                PacketToggleRow(
                    title = "3. My Other Devices' Web Traffic (Opt-In Proxy)",
                    description = "On your other phone/laptop, set Wi-Fi Proxy to $phoneWifiIp : 8888 to see all its domains & data packets here",
                    isActive = ownedProxyActive,
                    onToggle = onToggleOwnedProxy
                )

                Spacer(modifier = Modifier.height(12.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Captured Packet Stream (${packetFlows.size})",
                        color = TextBright,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    TextButton(onClick = onClearFlows) {
                        Text("Clear List", color = WarmAmber, fontSize = 12.sp)
                    }
                }

                if (packetFlows.isEmpty()) {
                    Text(
                        text = "Turn on any of the 3 switches above (or send a file over Wi-Fi) to see live data packets.",
                        color = TextSoft,
                        fontSize = 12.sp
                    )
                } else {
                    packetFlows.take(30).forEach { flow ->
                        val isOtherDevice = flow.direction.startsWith("OTHER DEVICE")
                        val badgeColor = if (isOtherDevice) WarmAmber else SkyCyan
                        val titleText = flow.dnsQueryDomain?.let { "Packet Info: $it" }
                            ?: flow.tlsSniHostname?.let { "HTTPS Server: $it" }
                            ?: "${flow.protocol} → ${flow.destIp}:${flow.destPort}"

                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 3.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(GlassInnerFill)
                                .border(
                                    1.dp,
                                    if (isOtherDevice) WarmAmber.copy(alpha = 0.35f) else GlassBorderBottom,
                                    RoundedCornerShape(12.dp)
                                )
                                .padding(10.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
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
                                GlassPill(
                                    text = if (isOtherDevice) "OTHER DEVICE • ${flow.protocol}" else "THIS PHONE • ${flow.protocol}",
                                    color = badgeColor
                                )
                            }
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = "From ${flow.sourceIp}:${flow.sourcePort} → ${flow.destIp}:${flow.destPort} (${flow.packetBytes} B)",
                                color = TextDim,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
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
    }
}

@Composable
fun PacketToggleRow(
    title: String,
    description: String,
    isActive: Boolean,
    onToggle: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(GlassInnerFill)
            .border(
                1.dp,
                if (isActive) MintEmerald.copy(alpha = 0.5f) else GlassBorderBottom,
                RoundedCornerShape(16.dp)
            )
            .clickable { onToggle() }
            .padding(12.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = TextBright,
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = description,
                color = TextSoft,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )
        }
        Spacer(modifier = Modifier.width(10.dp))
        Switch(
            checked = isActive,
            onCheckedChange = { onToggle() },
            colors = SwitchDefaults.colors(
                checkedThumbColor = DeepBase,
                checkedTrackColor = MintEmerald
            )
        )
    }
}

@Composable
fun HardwareCapabilitiesGlassView(
    capabilities: List<HardwareCapabilityItem>,
    onReinspect: () -> Unit,
    updateInfo: UpdateInfo?,
    isCheckingUpdate: Boolean,
    isDownloadingUpdate: Boolean,
    updateDownloadProgress: Float,
    updateStatusMessage: String?,
    onCheckForUpdate: () -> Unit,
    onDownloadAndInstall: (String) -> Unit,
    onOpenReleasePage: (String) -> Unit
) {
    val readyCount = capabilities.count { it.status == CapabilityStatus.SUPPORTED }
    val hasNewerRelease = updateInfo != null &&
        updateInfo.ok &&
        KaelAppUpdater.isNewerVersion(updateInfo.tag, BuildConfig.VERSION_NAME)

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        // 0. GitHub Auto-Updater Card
        item {
            GlassCard(
                title = "App Updates (GitHub Releases)",
                subtitle = "Installed: v${BuildConfig.VERSION_NAME} • Checks kzen390-debug/kael-moblab",
                badgeText = when {
                    isDownloadingUpdate -> "${(updateDownloadProgress * 100).roundToInt()}%"
                    hasNewerRelease -> "Update ${updateInfo?.tag}"
                    isCheckingUpdate -> "Checking..."
                    else -> "v${BuildConfig.VERSION_NAME}"
                },
                badgeColor = if (hasNewerRelease) MintEmerald else SkyCyan
            ) {
                val latestLabel = when {
                    isCheckingUpdate -> "Checking latest GitHub release..."
                    updateInfo == null -> "Tap Check for Updates to query GitHub Releases."
                    !updateInfo.ok -> updateInfo.error ?: "Unable to check updates."
                    hasNewerRelease -> {
                        val sizeMb = if (updateInfo.apkSizeBytes > 0L) {
                            " • ${"%.1f".format(updateInfo.apkSizeBytes / 1_048_576.0)} MB"
                        } else ""
                        "New version ${updateInfo.tag} is available$sizeMb"
                    }
                    else -> "Up to date (latest on GitHub: ${updateInfo.tag})"
                }
                Text(
                    text = latestLabel,
                    color = if (hasNewerRelease) MintEmerald else TextBright,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )

                if (isDownloadingUpdate) {
                    Spacer(modifier = Modifier.height(8.dp))
                    SmoothProgressBar(
                        score = (updateDownloadProgress * 100f).roundToInt().coerceIn(0, 100),
                        color = MintEmerald
                    )
                }

                if (!updateStatusMessage.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = updateStatusMessage,
                        color = TextSoft,
                        fontSize = 11.sp
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (hasNewerRelease && updateInfo?.directDownloadAvailable == true) {
                        Button(
                            onClick = { onDownloadAndInstall(updateInfo.downloadUrl) },
                            enabled = !isDownloadingUpdate,
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MintEmerald,
                                contentColor = DeepBase
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .height(42.dp)
                        ) {
                            Text(
                                text = if (isDownloadingUpdate) "Downloading..." else "Update Now",
                                fontWeight = FontWeight.Bold,
                                fontSize = 12.sp,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                    OutlinedButton(
                        onClick = onCheckForUpdate,
                        enabled = !isCheckingUpdate && !isDownloadingUpdate,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(42.dp)
                    ) {
                        Text(
                            text = if (isCheckingUpdate) "Checking..." else "Check Updates",
                            color = SkyCyan,
                            fontSize = 12.sp,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }

                if (updateInfo?.releaseUrl?.isNotBlank() == true) {
                    Spacer(modifier = Modifier.height(4.dp))
                    TextButton(
                        onClick = { onOpenReleasePage(updateInfo.releaseUrl) },
                        contentPadding = PaddingValues(0.dp)
                    ) {
                        Text(
                            text = "Open Release on GitHub",
                            color = TextSoft,
                            fontSize = 11.sp,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
            }
        }

        item {
            GlassCard(
                title = "Your Phone's Hardware Capabilities",
                subtitle = "KAEL automatically checks which radios and sensors are built into your phone",
                badgeText = "$readyCount/${capabilities.size} Ready",
                badgeColor = MintEmerald
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "$readyCount hardware modules active on this phone",
                        color = TextBright,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    TextButton(onClick = onReinspect) {
                        Text("Re-check", color = SkyCyan, fontSize = 12.sp)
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
            fontWeight = FontWeight.SemiBold
        )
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
        targetValue = (score.coerceIn(0, 100)) / 100f,
        animationSpec = tween(durationMillis = 250),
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
    wifi.isConnected -> "Connected to ${wifi.currentSsid.replace("\"", "")} (${wifi.bandLabel})"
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

private fun copyUriToStagingFile(context: Context, uri: Uri): Pair<File, String>? {
    return try {
        var displayName = "shared_file_${System.currentTimeMillis()}"
        context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (nameIdx >= 0 && cursor.moveToFirst()) {
                displayName = cursor.getString(nameIdx) ?: displayName
            }
        }
        val cleanName = displayName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val stagingDir = File(context.cacheDir, "kael_wifi_share")
        if (!stagingDir.exists()) stagingDir.mkdirs()
        val destFile = File(stagingDir, cleanName)
        context.contentResolver.openInputStream(uri)?.use { input ->
            FileOutputStream(destFile).use { output ->
                input.copyTo(output, 16384)
            }
        }
        destFile to displayName
    } catch (_: Exception) {
        null
    }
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
        append("  \"bestMeasuredConnection\": \"${rec.bestMeasuredConnection.replace("\"", "'")}\",\n")
        append("  \"mostStableLocation\": \"${rec.mostStableLocation}\",\n")
        append("  \"reasoning\": \"${rec.primaryReasoning.replace("\"", "'")}\",\n")
        append("  \"cellularOperator\": \"${cell.activeOperator}\",\n")
        append("  \"cellularTech\": \"${cell.networkTypeLabel}\",\n")
        append("  \"cellularRsrpDbm\": ${cell.primaryRsrpDbm ?: "null"},\n")
        append("  \"wifiSsid\": \"${wifi.currentSsid.replace("\"", "'")}\",\n")
        append("  \"wifiRssiDbm\": ${wifi.rssiDbm ?: "null"},\n")
        append("  \"latencyMs\": ${perf?.latencyMs ?: "null"},\n")
        append("  \"packetLossPercent\": ${perf?.packetLossPercent ?: 0.0},\n")
        append("  \"surveyPointsCount\": ${points.size}\n")
        append("}\n")
    }
    file.writeText(json)
    return file
}


@Composable
fun UpdateAvailableDialog(
    info: UpdateInfo,
    isDownloading: Boolean,
    downloadProgress: Float,
    statusMessage: String?,
    onUpdateNow: () -> Unit,
    onOpenReleasePage: () -> Unit,
    onDismiss: () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0xCC060913))
            .clickable(enabled = !isDownloading, onClick = onDismiss)
            .padding(20.dp),
        contentAlignment = Alignment.Center
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clickable(enabled = false) {}
        ) {
            GlassSurface(
                shape = RoundedCornerShape(24.dp),
                contentPadding = PaddingValues(20.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Update Available",
                        color = TextBright,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold
                    )
                    GlassPill(text = info.tag, color = MintEmerald)
                }

                val sizeText = if (info.apkSizeBytes > 0L) {
                    " • ${"%.1f".format(info.apkSizeBytes / 1_048_576.0)} MB"
                } else ""
                Text(
                    text = "Installed: v${BuildConfig.VERSION_NAME} → Latest: ${info.tag}$sizeText",
                    color = SkyCyan,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )

                if (info.changelog.isNotBlank()) {
                    Text(
                        text = info.changelog.take(360),
                        color = TextSoft,
                        fontSize = 12.sp,
                        lineHeight = 17.sp,
                        maxLines = 8,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                if (isDownloading) {
                    SmoothProgressBar(
                        score = (downloadProgress * 100f).roundToInt().coerceIn(0, 100),
                        color = MintEmerald
                    )
                    Text(
                        text = "Downloading APK... ${(downloadProgress * 100f).roundToInt()}%",
                        color = MintEmerald,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                } else if (!statusMessage.isNullOrBlank()) {
                    Text(
                        text = statusMessage,
                        color = WarmAmber,
                        fontSize = 11.sp
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    if (info.directDownloadAvailable) {
                        Button(
                            onClick = onUpdateNow,
                            enabled = !isDownloading,
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MintEmerald,
                                contentColor = DeepBase
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .height(44.dp)
                        ) {
                            Text(
                                text = if (isDownloading) "Downloading..." else "Update Now",
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    } else {
                        Button(
                            onClick = onOpenReleasePage,
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = SkyCyan,
                                contentColor = DeepBase
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .height(44.dp)
                        ) {
                            Text(
                                text = "Open GitHub",
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }

                    OutlinedButton(
                        onClick = onDismiss,
                        enabled = !isDownloading,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.height(44.dp)
                    ) {
                        Text(
                            text = "Later",
                            color = TextSoft,
                            fontSize = 13.sp,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
            }
        }
        }
    }
}

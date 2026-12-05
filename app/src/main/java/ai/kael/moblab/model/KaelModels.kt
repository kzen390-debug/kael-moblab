package ai.kael.moblab.model

enum class CapabilityStatus {
    SUPPORTED,
    PERMISSION_NEEDED,
    UNSUPPORTED
}

data class HardwareCapabilityItem(
    val id: String,
    val hardwareName: String,
    val kaelApplication: String,
    val status: CapabilityStatus,
    val detail: String,
    val apiLevelNotes: String
)

data class SimSlotReading(
    val slotIndex: Int,
    val carrierName: String,
    val networkTech: String, // e.g. "5G NR", "LTE", "HSPA+", "UNKNOWN"
    val rsrpDbm: Int?,       // LTE RSRP or 5G SS-RSRP
    val rsrqDb: Int?,        // LTE RSRQ or 5G SS-RSRQ
    val rssiDbm: Int?,       // RSSI where exposed
    val sinrDb: Int?,        // LTE RSSNR or 5G SS-SINR
    val asuLevel: Int?,
    val signalBars: Int,     // 0..4
    val cellIdentitySummary: String,
    val isActiveDataSim: Boolean,
    val timestampMs: Long
)

data class CellularSnapshot(
    val permissionGranted: Boolean,
    val activeOperator: String,
    val networkTypeLabel: String,
    val simReadings: List<SimSlotReading>,
    val primaryRsrpDbm: Int?,
    val primaryRsrqDb: Int?,
    val primarySinrDb: Int?,
    val limitationNote: String,
    val timestampMs: Long
)

data class WifiApItem(
    val ssid: String,
    val bssid: String,
    val rssiDbm: Int,
    val frequencyMhz: Int,
    val bandLabel: String, // "2.4 GHz", "5 GHz", "6 GHz"
    val channelNumber: Int,
    val securitySummary: String,
    val channelWidthMhz: Int
)

data class WifiSnapshot(
    val isEnabled: Boolean,
    val isConnected: Boolean,
    val currentSsid: String,
    val currentBssid: String,
    val rssiDbm: Int?,
    val frequencyMhz: Int?,
    val bandLabel: String,
    val linkSpeedMbps: Int?,
    val ipAddress: String,
    val gatewayIp: String,
    val securityPosture: String,
    val nearbyAps: List<WifiApItem>,
    val channelCongestionEstimate: String,
    val scanThrottledNote: String,
    val timestampMs: Long
)

data class BleDeviceItem(
    val name: String,
    val address: String,
    val rssiDbm: Int,
    val serviceUuids: List<String>,
    val lastSeenMs: Long
)

data class NetworkPerfResult(
    val activeTransport: String, // "WIFI", "CELLULAR", "VPN", "NONE"
    val targetEndpoint: String,
    val latencyMs: Double?,
    val jitterMs: Double?,
    val packetLossPercent: Double,
    val dnsLookupMs: Double?,
    val httpsHandshakeMs: Double?,
    val downloadMbps: Double?,
    val uploadMbps: Double?,
    val estimatedDataUsedKb: Int,
    val dnsServers: List<String>,
    val localInterfaceIps: List<String>,
    val timestampMs: Long
)

data class PillarScores(
    val radioQualityScore: Int,        // 0..100
    val internetPerformanceScore: Int, // 0..100
    val stabilityScore: Int,           // 0..100
    val confidenceScore: Int,          // 0..100
    val compositeScore: Int            // 0..100
)

data class SurveyPoint(
    val id: String,
    val label: String, // e.g. "Spot #1 (Desk / Living Room)" or GPS coordinates
    val latitude: Double?,
    val longitude: Double?,
    val accuracyMeters: Float?,
    val cellularTech: String,
    val cellularRsrpDbm: Int?,
    val cellularSinrDb: Int?,
    val wifiSsid: String,
    val wifiBand: String,
    val wifiRssiDbm: Int?,
    val bleDevicesCount: Int,
    val strongestBleRssiDbm: Int?,
    val latencyMs: Double?,
    val jitterMs: Double?,
    val packetLossPercent: Double,
    val throughputMbps: Double?,
    val cellularScores: PillarScores,
    val wifiScores: PillarScores,
    val recommendedPath: String,
    val timestampMs: Long
)

data class RecommendationReport(
    val bestMeasuredConnection: String,
    val mostStableLocation: String,
    val lowestLatencySummary: String,
    val bestThroughputSummary: String,
    val primaryReasoning: String,
    val actionableSteps: List<String>,
    val cellularPillar: PillarScores,
    val wifiPillar: PillarScores,
    val timestampMs: Long
)

data class PacketFlowRecord(
    val id: Long,
    val timestampMs: Long,
    val protocol: String, // "TCP", "UDP", "ICMP", "IPv6"
    val sourceIp: String,
    val sourcePort: Int,
    val destIp: String,
    val destPort: Int,
    val packetBytes: Int,
    val dnsQueryDomain: String?,
    val tlsSniHostname: String?,
    val direction: String // "OUTBOUND" or "INBOUND"
)

data class HotspotClientRecord(
    val ipAddress: String,
    val macAddress: String,
    val interfaceName: String,
    val reachabilityState: String, // "REACHABLE", "STALE", "DELAY", "ACTIVE"
    val rttMs: Long?,
    val observedTrafficNote: String,
    val hostname: String? = null
)

data class HotspotInterfaceStatus(
    val isHotspotActive: Boolean,
    val activeHotspotInterfaces: List<String>,
    val hotspotGatewayIp: String?,
    val activeLanSubnetPrefix: String?,
    val detectionMethod: String
)

data class InterfaceTrafficStat(
    val interfaceName: String,
    val roleLabel: String, // e.g. "Hotspot AP (Tethering)", "Wi-Fi Client", "Cellular RMNET", "VPN TUN"
    val rxBytes: Long,
    val txBytes: Long,
    val rxPackets: Long,
    val txPackets: Long
)

data class HotspotDnsAuditEntry(
    val timestampMs: Long,
    val clientIp: String,
    val queriedDomain: String,
    val queryType: String
)

data class SensorLiveSnapshot(
    val gpsSupported: Boolean,
    val latitude: Double?,
    val longitude: Double?,
    val gpsAccuracyM: Float?,
    val compassAzimuthDeg: Float?,
    val magneticFieldUt: Float?,
    val accelX: Float?,
    val accelY: Float?,
    val accelZ: Float?,
    val gyroMagnitudeRad: Float?,
    val pressureHpa: Float?,
    val batteryPercent: Int,
    val batteryTempCelsius: Float,
    val batteryVoltageMv: Int,
    val nfcSupported: Boolean,
    val nfcEnabled: Boolean,
    val irEmitterPresent: Boolean
)

data class UsbHardwareItem(
    val deviceName: String,
    val vendorId: Int,
    val productId: Int,
    val productName: String,
    val manufacturerName: String,
    val kaelDriverCategory: String // e.g. "ESP32 / CP210x UART", "CH340 Serial", "FTDI Lab Interface", "RTL-SDR Receiver", "Generic USB OTG"
)

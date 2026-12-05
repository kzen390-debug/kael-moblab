package ai.kael.moblab.engine

import ai.kael.moblab.model.*
import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult as BleScanResult
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.ConsumerIrManager
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.hardware.usb.UsbManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.nfc.NfcAdapter
import android.os.BatteryManager
import android.os.Build
import android.telephony.*
import androidx.core.content.ContextCompat
import kotlin.math.sqrt

class CellularSignalCollector(private val context: Context) {

    @SuppressLint("MissingPermission")
    fun collectSnapshot(): CellularSnapshot {
        val now = System.currentTimeMillis()
        val hasPhonePerm = ContextCompat.checkSelfPermission(
            context, Manifest.permission.READ_PHONE_STATE
        ) == PackageManager.PERMISSION_GRANTED
        val hasFineLoc = ContextCompat.checkSelfPermission(
            context, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            ?: return CellularSnapshot(
                permissionGranted = false,
                activeOperator = "No Telephony Service",
                networkTypeLabel = "UNAVAILABLE",
                simReadings = emptyList(),
                primaryRsrpDbm = null,
                primaryRsrqDb = null,
                primarySinrDb = null,
                limitationNote = "TelephonyManager unavailable on this hardware.",
                timestampMs = now
            )

        val operatorName = tm.networkOperatorName?.takeIf { it.isNotBlank() }
            ?: tm.simOperatorName?.takeIf { it.isNotBlank() }
            ?: "Unknown Operator"

        if (!hasPhonePerm) {
            return CellularSnapshot(
                permissionGranted = false,
                activeOperator = operatorName,
                networkTypeLabel = "PERMISSION_NEEDED",
                simReadings = emptyList(),
                primaryRsrpDbm = null,
                primaryRsrqDb = null,
                primarySinrDb = null,
                limitationNote = "Grant READ_PHONE_STATE and ACCESS_FINE_LOCATION to read LTE/5G RSRP, RSRQ, SINR, and serving cell info.",
                timestampMs = now
            )
        }

        val netTypeLabel = try {
            networkTypeToLabel(tm.dataNetworkType)
        } catch (_: Exception) {
            "UNKNOWN"
        }

        val readings = mutableListOf<SimSlotReading>()
        var primaryRsrp: Int? = null
        var primaryRsrq: Int? = null
        var primarySinr: Int? = null

        val signalStrength = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) tm.signalStrength else null
        if (signalStrength != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            for (css in signalStrength.cellSignalStrengths) {
                when (css) {
                    is CellSignalStrengthNr -> {
                        val rsrp = css.ssRsrp.takeIf { it != CellInfo.UNAVAILABLE && it in -150..-30 }
                        val rsrq = css.ssRsrq.takeIf { it != CellInfo.UNAVAILABLE && it in -40..10 }
                        val sinr = css.ssSinr.takeIf { it != CellInfo.UNAVAILABLE && it in -30..50 }
                        if (primaryRsrp == null) primaryRsrp = rsrp
                        if (primaryRsrq == null) primaryRsrq = rsrq
                        if (primarySinr == null) primarySinr = sinr
                    }
                    is CellSignalStrengthLte -> {
                        val rsrp = css.rsrp.takeIf { it != CellInfo.UNAVAILABLE && it in -150..-30 }
                        val rsrq = css.rsrq.takeIf { it != CellInfo.UNAVAILABLE && it in -40..10 }
                        val sinr = css.rssnr.takeIf { it != CellInfo.UNAVAILABLE && it in -30..50 }
                        if (primaryRsrp == null) primaryRsrp = rsrp
                        if (primaryRsrq == null) primaryRsrq = rsrq
                        if (primarySinr == null) primarySinr = sinr
                    }
                }
            }
        }

        val cellInfos = if (hasFineLoc) {
            try { tm.allCellInfo ?: emptyList() } catch (_: Exception) { emptyList() }
        } else {
            emptyList()
        }

        val registeredCells = cellInfos.filter { it.isRegistered }
        if (registeredCells.isNotEmpty()) {
            registeredCells.forEachIndexed { idx, cell ->
                when (cell) {
                    is CellInfoNr -> {
                        val ss = cell.cellSignalStrength as? CellSignalStrengthNr
                        val id = cell.cellIdentity as? CellIdentityNr
                        val rsrp = ss?.ssRsrp?.takeIf { it != CellInfo.UNAVAILABLE && it in -150..-30 } ?: primaryRsrp
                        val rsrq = ss?.ssRsrq?.takeIf { it != CellInfo.UNAVAILABLE && it in -40..10 } ?: primaryRsrq
                        val sinr = ss?.ssSinr?.takeIf { it != CellInfo.UNAVAILABLE && it in -30..50 } ?: primarySinr
                        if (primaryRsrp == null) primaryRsrp = rsrp
                        readings.add(
                            SimSlotReading(
                                slotIndex = idx + 1,
                                carrierName = id?.operatorAlphaLong?.toString()?.takeIf { it.isNotBlank() } ?: operatorName,
                                networkTech = "5G NR",
                                rsrpDbm = rsrp,
                                rsrqDb = rsrq,
                                rssiDbm = null,
                                sinrDb = sinr,
                                asuLevel = ss?.asuLevel,
                                signalBars = ss?.level ?: 0,
                                cellIdentitySummary = "PCI=${id?.pci ?: -1} TAC=${id?.tac ?: -1} NRARFCN=${id?.nrarfcn ?: -1}",
                                isActiveDataSim = idx == 0,
                                timestampMs = now
                            )
                        )
                    }
                    is CellInfoLte -> {
                        val ss = cell.cellSignalStrength
                        val id = cell.cellIdentity
                        val rsrp = ss.rsrp.takeIf { it != CellInfo.UNAVAILABLE && it in -150..-30 } ?: primaryRsrp
                        val rsrq = ss.rsrq.takeIf { it != CellInfo.UNAVAILABLE && it in -40..10 } ?: primaryRsrq
                        val rssi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                            ss.rssi.takeIf { it != CellInfo.UNAVAILABLE && it in -130..-30 }
                        } else null
                        val sinr = ss.rssnr.takeIf { it != CellInfo.UNAVAILABLE && it in -30..50 } ?: primarySinr
                        if (primaryRsrp == null) primaryRsrp = rsrp
                        if (primaryRsrq == null) primaryRsrq = rsrq
                        if (primarySinr == null) primarySinr = sinr
                        readings.add(
                            SimSlotReading(
                                slotIndex = idx + 1,
                                carrierName = id.operatorAlphaLong?.toString()?.takeIf { it.isNotBlank() } ?: operatorName,
                                networkTech = "LTE",
                                rsrpDbm = rsrp,
                                rsrqDb = rsrq,
                                rssiDbm = rssi,
                                sinrDb = sinr,
                                asuLevel = ss.asuLevel,
                                signalBars = ss.level,
                                cellIdentitySummary = "PCI=${id.pci} TAC=${id.tac} EARFCN=${id.earfcn}",
                                isActiveDataSim = idx == 0,
                                timestampMs = now
                            )
                        )
                    }
                    else -> {
                        val ss = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) cell.cellSignalStrength else null
                        readings.add(
                            SimSlotReading(
                                slotIndex = idx + 1,
                                carrierName = operatorName,
                                networkTech = netTypeLabel,
                                rsrpDbm = ss?.dbm?.takeIf { it in -150..-30 },
                                rsrqDb = null,
                                rssiDbm = ss?.dbm?.takeIf { it in -150..-30 },
                                sinrDb = null,
                                asuLevel = ss?.asuLevel,
                                signalBars = ss?.level ?: 0,
                                cellIdentitySummary = cell.javaClass.simpleName,
                                isActiveDataSim = idx == 0,
                                timestampMs = now
                            )
                        )
                    }
                }
            }
        } else {
            val level = signalStrength?.level ?: 0
            readings.add(
                SimSlotReading(
                    slotIndex = 1,
                    carrierName = operatorName,
                    networkTech = netTypeLabel,
                    rsrpDbm = primaryRsrp,
                    rsrqDb = primaryRsrq,
                    rssiDbm = null,
                    sinrDb = primarySinr,
                    asuLevel = null,
                    signalBars = level,
                    cellIdentitySummary = if (hasFineLoc) "Cell identity not exposed by modem" else "Grant Fine Location for PCI/EARFCN",
                    isActiveDataSim = true,
                    timestampMs = now
                )
            )
        }

        return CellularSnapshot(
            permissionGranted = true,
            activeOperator = operatorName,
            networkTypeLabel = netTypeLabel,
            simReadings = readings,
            primaryRsrpDbm = primaryRsrp,
            primaryRsrqDb = primaryRsrq,
            primarySinrDb = primarySinr,
            limitationNote = "Android exposes modem measurements via TelephonyManager. Unrooted APKs cannot alter RF TX power or force cell tower handovers.",
            timestampMs = now
        )
    }

    private fun networkTypeToLabel(type: Int): String = when (type) {
        TelephonyManager.NETWORK_TYPE_NR -> "5G NR"
        TelephonyManager.NETWORK_TYPE_LTE -> "LTE"
        TelephonyManager.NETWORK_TYPE_HSPAP,
        TelephonyManager.NETWORK_TYPE_HSPA,
        TelephonyManager.NETWORK_TYPE_HSDPA,
        TelephonyManager.NETWORK_TYPE_UMTS -> "3G HSPA/UMTS"
        TelephonyManager.NETWORK_TYPE_EDGE,
        TelephonyManager.NETWORK_TYPE_GPRS,
        TelephonyManager.NETWORK_TYPE_GSM -> "2G GSM/EDGE"
        else -> "CELLULAR"
    }
}

class WifiScannerCollector(private val context: Context) {

    @SuppressLint("MissingPermission")
    fun collectSnapshot(triggerActiveScan: Boolean = false): WifiSnapshot {
        val now = System.currentTimeMillis()
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: return WifiSnapshot(
                isEnabled = false,
                isConnected = false,
                currentSsid = "Unavailable",
                currentBssid = "N/A",
                rssiDbm = null,
                frequencyMhz = null,
                bandLabel = "N/A",
                linkSpeedMbps = null,
                ipAddress = "N/A",
                gatewayIp = "N/A",
                securityPosture = "N/A",
                nearbyAps = emptyList(),
                channelCongestionEstimate = "Wi-Fi service unavailable",
                scanThrottledNote = "",
                timestampMs = now
            )

        val enabled = wm.isWifiEnabled
        var scanStarted = false
        if (triggerActiveScan && enabled) {
            scanStarted = try {
                @Suppress("DEPRECATION")
                wm.startScan()
            } catch (_: Exception) {
                false
            }
        }

        val info = try {
            @Suppress("DEPRECATION")
            wm.connectionInfo
        } catch (_: Exception) {
            null
        }

        val rssi = info?.rssi?.takeIf { it in -126..-1 }
        val freq = info?.frequency?.takeIf { it > 0 }
        val band = freqToBand(freq)
        val rawSsid = info?.ssid?.removePrefix(""")?.removeSuffix(""") ?: "<unknown ssid>"
        val bssid = info?.bssid ?: "N/A"
        val linkSpeed = info?.linkSpeed?.takeIf { it > 0 }
        val isConnected = enabled && rssi != null && bssid != "02:00:00:00:00:00"

        val dhcp = try {
            @Suppress("DEPRECATION")
            wm.dhcpInfo
        } catch (_: Exception) {
            null
        }
        val ipStr = dhcp?.ipAddress?.let { intToIp(it) } ?: "N/A"
        val gwStr = dhcp?.gateway?.let { intToIp(it) } ?: "N/A"

        val hasLocPerm = ContextCompat.checkSelfPermission(
            context, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

        val rawScans: List<ScanResult> = if (hasLocPerm) {
            try { wm.scanResults ?: emptyList() } catch (_: Exception) { emptyList() }
        } else {
            emptyList()
        }

        val apItems = rawScans
            .sortedByDescending { it.level }
            .map { sr ->
                @Suppress("DEPRECATION")
                val ssidName = sr.SSID?.takeIf { it.isNotBlank() } ?: "<Hidden SSID>"
                WifiApItem(
                    ssid = ssidName,
                    bssid = sr.BSSID ?: "N/A",
                    rssiDbm = sr.level,
                    frequencyMhz = sr.frequency,
                    bandLabel = freqToBand(sr.frequency),
                    channelNumber = freqToChannel(sr.frequency),
                    securitySummary = parseCapabilities(sr.capabilities ?: ""),
                    channelWidthMhz = channelWidthToMhz(sr.channelWidth)
                )
            }

        val matchedCurrentAp = apItems.firstOrNull { it.bssid.equals(bssid, ignoreCase = true) }
        val securityPosture = matchedCurrentAp?.securitySummary
            ?: if (isConnected) "Connected (Grant Location to inspect AP RSN/WPA capabilities)" else "Not connected"

        val count24 = apItems.count { it.bandLabel == "2.4 GHz" }
        val count5 = apItems.count { it.bandLabel == "5 GHz" }
        val count6 = apItems.count { it.bandLabel == "6 GHz" }
        val congestion = if (apItems.isEmpty()) {
            if (!hasLocPerm) "Grant Fine Location to view nearby AP channel overlap" else "No AP scan results cached"
        } else {
            "2.4 GHz: $count24 APs | 5 GHz: $count5 APs | 6 GHz: $count6 APs"
        }

        val throttleNote = when {
            !triggerActiveScan -> "Reading cached platform scan results (${apItems.size} APs)"
            scanStarted -> "Active scan completed (${apItems.size} APs)"
            else -> "OS scan throttle active (4 scans / 2 min limit); using cached platform results"
        }

        return WifiSnapshot(
            isEnabled = enabled,
            isConnected = isConnected,
            currentSsid = if (isConnected) rawSsid else "Disconnected",
            currentBssid = if (isConnected) bssid else "N/A",
            rssiDbm = rssi,
            frequencyMhz = freq,
            bandLabel = band,
            linkSpeedMbps = linkSpeed,
            ipAddress = ipStr,
            gatewayIp = gwStr,
            securityPosture = securityPosture,
            nearbyAps = apItems,
            channelCongestionEstimate = congestion,
            scanThrottledNote = throttleNote,
            timestampMs = now
        )
    }

    private fun freqToBand(freqMhz: Int?): String = when (freqMhz) {
        null -> "N/A"
        in 2400..2499 -> "2.4 GHz"
        in 4900..5899 -> "5 GHz"
        in 5925..7125 -> "6 GHz"
        else -> "${freqMhz} MHz"
    }

    private fun freqToChannel(freq: Int): Int = when (freq) {
        2484 -> 14
        in 2412..2472 -> (freq - 2407) / 5
        in 5170..5825 -> (freq - 5000) / 5
        in 5955..7115 -> (freq - 5950) / 5
        else -> 0
    }

    private fun channelWidthToMhz(widthConst: Int): Int = when (widthConst) {
        ScanResult.CHANNEL_WIDTH_20MHZ -> 20
        ScanResult.CHANNEL_WIDTH_40MHZ -> 40
        ScanResult.CHANNEL_WIDTH_80MHZ -> 80
        ScanResult.CHANNEL_WIDTH_160MHZ, ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ -> 160
        else -> 20
    }

    private fun parseCapabilities(caps: String): String {
        val u = caps.uppercase()
        return when {
            "SAE" in u || "WPA3" in u -> "WPA3-SAE (Strong)"
            "WPA2" in u || "RSN" in u -> "WPA2-PSK/CCMP (Standard)"
            "WPA" in u -> "WPA1 (Legacy - Upgrade Recommended)"
            "WEP" in u -> "WEP (Insecure - Vulnerable)"
            "OWE" in u -> "Enhanced Open (OWE)"
            else -> "Open / Unencrypted (Warning)"
        }
    }

    private fun intToIp(ip: Int): String {
        if (ip == 0) return "N/A"
        return "${ip and 0xFF}.${(ip shr 8) and 0xFF}.${(ip shr 16) and 0xFF}.${(ip shr 24) and 0xFF}"
    }
}

class BluetoothLabCollector(private val context: Context) {
    private val discovered = linkedMapOf<String, BleDeviceItem>()
    private var isScanning = false

    private val scanCallback = object : ScanCallback() {
        @SuppressLint("MissingPermission")
        override fun onScanResult(callbackType: Int, result: BleScanResult?) {
            val r = result ?: return
            val addr = r.device?.address ?: return
            val name = try { r.device?.name?.takeIf { it.isNotBlank() } } catch (_: Exception) { null }
                ?: r.scanRecord?.deviceName?.takeIf { it.isNotBlank() }
                ?: "Unnamed BLE Device"
            val uuids = r.scanRecord?.serviceUuids?.map { it.uuid.toString() } ?: emptyList()
            synchronized(discovered) {
                discovered[addr] = BleDeviceItem(
                    name = name,
                    address = addr,
                    rssiDbm = r.rssi,
                    serviceUuids = uuids,
                    lastSeenMs = System.currentTimeMillis()
                )
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun startBleScan(): Boolean {
        val bm = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager ?: return false
        val scanner = bm.adapter?.bluetoothLeScanner ?: return false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val hasScan = ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED
            if (!hasScan) return false
        }
        return try {
            if (!isScanning) {
                scanner.startScan(scanCallback)
                isScanning = true
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    @SuppressLint("MissingPermission")
    fun stopBleScan() {
        if (!isScanning) return
        val bm = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager ?: return
        try {
            bm.adapter?.bluetoothLeScanner?.stopScan(scanCallback)
        } catch (_: Exception) {}
        isScanning = false
    }

    fun getDiscoveredDevices(): List<BleDeviceItem> = synchronized(discovered) {
        discovered.values.sortedByDescending { it.rssiDbm }
    }
}

class SensorAndHardwareCollector(private val context: Context) : SensorEventListener {
    private val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
    private val accelValues = FloatArray(3)
    private val magValues = FloatArray(3)
    private var hasAccel = false
    private var hasMag = false
    private var azimuthDeg: Float? = null
    private var magFieldUt: Float? = null
    private var gyroMag: Float? = null
    private var pressureHpa: Float? = null

    fun startListening() {
        val sm = sensorManager ?: return
        sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)?.let {
            sm.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
        sm.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD)?.let {
            sm.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
        sm.getDefaultSensor(Sensor.TYPE_GYROSCOPE)?.let {
            sm.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
        sm.getDefaultSensor(Sensor.TYPE_PRESSURE)?.let {
            sm.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
    }

    fun stopListening() {
        sensorManager?.unregisterListener(this)
    }

    override fun onSensorChanged(event: SensorEvent?) {
        val e = event ?: return
        when (e.sensor.type) {
            Sensor.TYPE_ACCELEROMETER -> {
                System.arraycopy(e.values, 0, accelValues, 0, 3)
                hasAccel = true
                updateCompass()
            }
            Sensor.TYPE_MAGNETIC_FIELD -> {
                System.arraycopy(e.values, 0, magValues, 0, 3)
                hasMag = true
                magFieldUt = sqrt(
                    e.values[0] * e.values[0] +
                    e.values[1] * e.values[1] +
                    e.values[2] * e.values[2]
                )
                updateCompass()
            }
            Sensor.TYPE_GYROSCOPE -> {
                gyroMag = sqrt(
                    e.values[0] * e.values[0] +
                    e.values[1] * e.values[1] +
                    e.values[2] * e.values[2]
                )
            }
            Sensor.TYPE_PRESSURE -> {
                pressureHpa = e.values[0]
            }
        }
    }

    private fun updateCompass() {
        if (!hasAccel || !hasMag) return
        val r = FloatArray(9)
        val i = FloatArray(9)
        if (SensorManager.getRotationMatrix(r, i, accelValues, magValues)) {
            val orientation = FloatArray(3)
            SensorManager.getOrientation(r, orientation)
            val deg = (Math.toDegrees(orientation[0].toDouble()).toFloat() + 360f) % 360f
            azimuthDeg = deg
        }
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}

    @SuppressLint("MissingPermission")
    fun captureSnapshot(): SensorLiveSnapshot {
        val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
        val hasFineLoc = ContextCompat.checkSelfPermission(
            context, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

        val lastLoc = if (hasFineLoc && lm != null) {
            try {
                lm.getLastKnownLocation(LocationManager.GPS_PROVIDER)
                    ?: lm.getLastKnownLocation(LocationManager.NETWORK_PROVIDER)
            } catch (_: Exception) { null }
        } else null

        val battIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = battIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = battIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val pct = if (level >= 0 && scale > 0) (level * 100) / scale else -1
        val tempTenths = battIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) ?: 0
        val voltageMv = battIntent?.getIntExtra(BatteryManager.EXTRA_VOLTAGE, 0) ?: 0

        val nfc = NfcAdapter.getDefaultAdapter(context)
        val ir = context.getSystemService(Context.CONSUMER_IR_SERVICE) as? ConsumerIrManager

        return SensorLiveSnapshot(
            gpsSupported = context.packageManager.hasSystemFeature(PackageManager.FEATURE_LOCATION_GPS),
            latitude = lastLoc?.latitude,
            longitude = lastLoc?.longitude,
            gpsAccuracyM = lastLoc?.accuracy,
            compassAzimuthDeg = azimuthDeg,
            magneticFieldUt = magFieldUt,
            accelX = if (hasAccel) accelValues[0] else null,
            accelY = if (hasAccel) accelValues[1] else null,
            accelZ = if (hasAccel) accelValues[2] else null,
            gyroMagnitudeRad = gyroMag,
            pressureHpa = pressureHpa,
            batteryPercent = pct,
            batteryTempCelsius = tempTenths / 10f,
            batteryVoltageMv = voltageMv,
            nfcSupported = nfc != null,
            nfcEnabled = nfc?.isEnabled == true,
            irEmitterPresent = try { ir?.hasIrEmitter() == true } catch (_: Exception) { false }
        )
    }

    fun inspectUsbOtgDevices(): List<UsbHardwareItem> {
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return emptyList()
        val map = try { usbManager.deviceList ?: emptyMap() } catch (_: Exception) { emptyMap() }
        return map.values.map { dev ->
            val vid = dev.vendorId
            val pid = dev.productId
            val category = when (vid) {
                0x10C4 -> "Silicon Labs CP210x (ESP32 / UART Bridge)"
                0x1A86 -> "QinHeng CH340/CH341 (ESP32 / Arduino Serial)"
                0x0403 -> "FTDI FT232/FT2232 (Hardware Lab UART/JTAG)"
                0x303A -> "Espressif Native USB (ESP32-S2/S3/C3/C6)"
                0x0BDA -> if (pid == 0x2838 || pid == 0x2832) "RTL2832U (Receive-Only SDR Dongle)" else "Realtek USB Adapter"
                else -> "USB OTG Accessory"
            }
            UsbHardwareItem(
                deviceName = dev.deviceName,
                vendorId = vid,
                productId = pid,
                productName = dev.productName ?: "USB Device",
                manufacturerName = dev.manufacturerName ?: "VID 0x${vid.toString(16).uppercase()}",
                kaelDriverCategory = category
            )
        }
    }
}

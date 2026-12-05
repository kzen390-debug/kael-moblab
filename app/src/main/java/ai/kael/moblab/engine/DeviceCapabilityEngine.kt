package ai.kael.moblab.engine

import ai.kael.moblab.model.CapabilityStatus
import ai.kael.moblab.model.HardwareCapabilityItem
import android.Manifest
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.ConsumerIrManager
import android.hardware.Sensor
import android.hardware.SensorManager
import android.hardware.usb.UsbManager
import android.net.wifi.WifiManager
import android.nfc.NfcAdapter
import android.os.BatteryManager
import android.os.Build
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat

class DeviceCapabilityEngine(private val context: Context) {

    fun inspectAllCapabilities(): List<HardwareCapabilityItem> {
        val pm = context.packageManager
        val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val telephonyManager = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
        val irManager = context.getSystemService(Context.CONSUMER_IR_SERVICE) as? ConsumerIrManager
        val batteryManager = context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        val nfcAdapter = NfcAdapter.getDefaultAdapter(context)

        val items = mutableListOf<HardwareCapabilityItem>()

        // 1. Cellular modem
        val hasTelephony = pm.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)
        val hasPhonePerm = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED
        val simCount = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) telephonyManager?.activeModemCount ?: 1 else 1
        } catch (_: Exception) { 1 }
        items.add(
            HardwareCapabilityItem(
                id = "cellular_modem",
                hardwareName = "Cellular Modem",
                kaelApplication = "SIM, LTE & 5G NR signal analysis (RSRP, RSRQ, SINR)",
                status = when {
                    !hasTelephony -> CapabilityStatus.UNSUPPORTED
                    !hasPhonePerm -> CapabilityStatus.PERMISSION_NEEDED
                    else -> CapabilityStatus.SUPPORTED
                },
                detail = if (hasTelephony) "Active modem slots: $simCount (API ${Build.VERSION.SDK_INT})" else "No cellular radio detected",
                apiLevelNotes = "CellSignalStrengthLte & CellSignalStrengthNr available on Android 10+ (API 29+); modem reporting varies by OEM."
            )
        )

        // 2. Wi-Fi chipset
        val hasWifi = pm.hasSystemFeature(PackageManager.FEATURE_WIFI)
        val is5Ghz = try { wifiManager?.is5GHzBandSupported == true } catch (_: Exception) { false }
        val is6Ghz = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) wifiManager?.is6GHzBandSupported == true else false
        } catch (_: Exception) { false }
        val bands = buildList {
            add("2.4 GHz")
            if (is5Ghz) add("5 GHz")
            if (is6Ghz) add("6 GHz")
        }.joinToString(" / ")
        items.add(
            HardwareCapabilityItem(
                id = "wifi_chipset",
                hardwareName = "Wi-Fi Chipset",
                kaelApplication = "AP discovery, channel overlap & coverage survey",
                status = if (hasWifi) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                detail = if (hasWifi) "Supported bands: $bands" else "Wi-Fi hardware not present",
                apiLevelNotes = "Android 9+ throttles foreground Wi-Fi scans to 4 every 2 minutes; KAEL reuses cached platform scans."
            )
        )

        // 3. Bluetooth chipset
        val hasBle = pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)
        val btAdapter = btManager?.adapter
        items.add(
            HardwareCapabilityItem(
                id = "bluetooth_chipset",
                hardwareName = "Bluetooth / BLE Chipset",
                kaelApplication = "BLE peripheral discovery, RSSI trend & GATT diagnostics",
                status = if (hasBle && btAdapter != null) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                detail = if (hasBle) "BLE supported (Enabled: ${btAdapter?.isEnabled == true})" else "BLE unsupported",
                apiLevelNotes = "Requires BLUETOOTH_SCAN & BLUETOOTH_CONNECT on Android 12+ (API 31+)."
            )
        )

        // 4. GPS receiver
        val hasGps = pm.hasSystemFeature(PackageManager.FEATURE_LOCATION_GPS)
        val hasLocPerm = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        items.add(
            HardwareCapabilityItem(
                id = "gps_receiver",
                hardwareName = "GPS Receiver",
                kaelApplication = "Geo-tagged Signal Survey mapping & outdoor walk tests",
                status = when {
                    !hasGps -> CapabilityStatus.UNSUPPORTED
                    !hasLocPerm -> CapabilityStatus.PERMISSION_NEEDED
                    else -> CapabilityStatus.SUPPORTED
                },
                detail = if (hasGps) "GNSS/GPS receiver present (Fine location granted: $hasLocPerm)" else "No GPS hardware",
                apiLevelNotes = "Indoor surveys automatically offer manual room/grid labels when GPS accuracy degrades."
            )
        )

        // 5. Magnetometer
        val magSensor = sensorManager?.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD)
        items.add(
            HardwareCapabilityItem(
                id = "magnetometer",
                hardwareName = "Magnetometer",
                kaelApplication = "Compass heading & directional antenna/AP orientation",
                status = if (magSensor != null) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                detail = magSensor?.name ?: "Not present on this device",
                apiLevelNotes = "Sensor.TYPE_MAGNETIC_FIELD combined with Accelerometer for azimuth calculation."
            )
        )

        // 6. Accelerometer
        val accelSensor = sensorManager?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
        items.add(
            HardwareCapabilityItem(
                id = "accelerometer",
                hardwareName = "Accelerometer",
                kaelApplication = "Walk-test step & movement stability detection",
                status = if (accelSensor != null) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                detail = accelSensor?.name ?: "Not present on this device",
                apiLevelNotes = "Tracks movement during Find Better Signal surveys."
            )
        )

        // 7. Gyroscope
        val gyroSensor = sensorManager?.getDefaultSensor(Sensor.TYPE_GYROSCOPE)
        items.add(
            HardwareCapabilityItem(
                id = "gyroscope",
                hardwareName = "Gyroscope",
                kaelApplication = "3D device orientation & survey turn tracking",
                status = if (gyroSensor != null) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                detail = gyroSensor?.name ?: "Not present on this device",
                apiLevelNotes = "Sensor.TYPE_GYROSCOPE angular velocity in rad/s."
            )
        )

        // 8. Barometer
        val baroSensor = sensorManager?.getDefaultSensor(Sensor.TYPE_PRESSURE)
        items.add(
            HardwareCapabilityItem(
                id = "barometer",
                hardwareName = "Barometer",
                kaelApplication = "Multi-floor elevation estimate & environmental context",
                status = if (baroSensor != null) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                detail = baroSensor?.name ?: "Not present on this device (common on mid-range handsets)",
                apiLevelNotes = "Sensor.TYPE_PRESSURE in hPa (millibars)."
            )
        )

        // 9. NFC controller
        val hasNfc = pm.hasSystemFeature(PackageManager.FEATURE_NFC) && nfcAdapter != null
        val hasHce = pm.hasSystemFeature(PackageManager.FEATURE_NFC_HOST_CARD_EMULATION)
        items.add(
            HardwareCapabilityItem(
                id = "nfc_controller",
                hardwareName = "NFC Controller",
                kaelApplication = "13.56 MHz tag reading, NDEF writing & authorized HCE lab",
                status = if (hasNfc) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                detail = if (hasNfc) "NFC enabled: ${nfcAdapter?.isEnabled == true}, HCE: $hasHce" else "No NFC controller",
                apiLevelNotes = "Supports ISO-DEP, NfcA, NfcB, NfcF, NfcV, NDEF; 125 kHz RFID requires USB OTG hardware."
            )
        )

        // 10. IR transmitter
        val hasIr = try { irManager?.hasIrEmitter() == true } catch (_: Exception) { false }
        items.add(
            HardwareCapabilityItem(
                id = "ir_transmitter",
                hardwareName = "IR Transmitter",
                kaelApplication = "Built-in infrared carrier output & remote profiles",
                status = if (hasIr) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                detail = if (hasIr) "Built-in IR blaster detected" else "No built-in IR blaster (use USB-C IR accessory)",
                apiLevelNotes = "ConsumerIrManager.transmit() supports carrier frequencies exposed by OEM HAL."
            )
        )

        // 11. USB-C OTG
        val hasUsbHost = pm.hasSystemFeature(PackageManager.FEATURE_USB_HOST)
        val connectedCount = try { usbManager?.deviceList?.size ?: 0 } catch (_: Exception) { 0 }
        items.add(
            HardwareCapabilityItem(
                id = "usb_otg",
                hardwareName = "USB-C OTG Host",
                kaelApplication = "ESP32, USB Serial (CP210x/CH340/FTDI) & external RF peripherals",
                status = if (hasUsbHost) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                detail = if (hasUsbHost) "USB Host active ($connectedCount device(s) attached)" else "USB Host unsupported",
                apiLevelNotes = "UsbManager per-accessory runtime permission prompt upon connection."
            )
        )

        // 12. Camera
        val hasCamera = pm.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
        items.add(
            HardwareCapabilityItem(
                id = "camera",
                hardwareName = "Camera Subsystem",
                kaelApplication = "Wi-Fi QR credential scanner & hardware label identification",
                status = if (hasCamera) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                detail = if (hasCamera) "Camera hardware available" else "No camera detected",
                apiLevelNotes = "Requested just-in-time only when launching QR/hardware scanner."
            )
        )

        // 13. Battery & Thermal sensors
        val batteryPct = batteryManager?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1
        items.add(
            HardwareCapabilityItem(
                id = "battery_sensors",
                hardwareName = "Battery & Thermal Sensors",
                kaelApplication = "Power draw & modem thermal-throttling diagnostics",
                status = if (batteryPct >= 0) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                detail = if (batteryPct >= 0) "Battery capacity readable ($batteryPct%)" else "Battery telemetry unavailable",
                apiLevelNotes = "Monitors temperature (°C) and voltage (mV) to detect RF/CPU thermal throttling."
            )
        )

        return items
    }
}

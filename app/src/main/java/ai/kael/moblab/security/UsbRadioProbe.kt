package ai.kael.moblab.security

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.usb.UsbManager

sealed interface UsbRadioState {
    data object T4NoDevice : UsbRadioState
    data class T4Present(val vidPid: String, val chipset: String) : UsbRadioState
    data class T4Bound(val vidPid: String, val chipset: String, val iface: String) : UsbRadioState
}

object UsbRadioProbe {
    private val KNOWN_RADIOS = mapOf(
        "0cf3:9271" to "AR9271 (ath9k_htc)",
        "0e8d:7961" to "MT7921AU (mt76)",
        "0e8d:7612" to "MT7612U (mt76)",
        "0bda:8812" to "RTL8812AU"
    )

    private val EXTRA_WLAN_RE = Regex("""\b(wlan[1-9]\d*|wlx[0-9a-f]{12})\b""")
    private val DMESG_BIND_RE = Regex("""(?:ath9k_htc|mt76|88XXau).*?\b(wlan\d+|wlx[0-9a-f]{12})\b""")

    suspend fun probe(
        context: Context,
        readIpLink: suspend () -> String? = { null },
        readDmesg: suspend () -> String? = { null }
    ): UsbRadioState {
        if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST)) {
            return UsbRadioState.T4NoDevice
        }
        val usb = context.getSystemService(UsbManager::class.java) ?: return UsbRadioState.T4NoDevice
        val match = usb.deviceList.values.firstNotNullOfOrNull { dev ->
            val key = "%04x:%04x".format(dev.vendorId, dev.productId)
            KNOWN_RADIOS[key]?.let { key to it }
        } ?: return UsbRadioState.T4NoDevice

        val (vidPid, chipset) = match
        val boundIface = detectBoundInterface(readIpLink(), readDmesg())
        return if (boundIface != null) {
            UsbRadioState.T4Bound(vidPid, chipset, boundIface)
        } else {
            UsbRadioState.T4Present(vidPid, chipset)
        }
    }

    internal fun detectBoundInterface(ipLinkOut: String?, dmesgOut: String?): String? {
        val extraWlan = ipLinkOut?.let { EXTRA_WLAN_RE.find(it)?.groupValues?.get(1) }
        if (extraWlan != null) return extraWlan
        return dmesgOut?.let { DMESG_BIND_RE.find(it)?.groupValues?.get(1) }
    }
}

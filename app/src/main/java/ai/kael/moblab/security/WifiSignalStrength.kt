package ai.kael.moblab.security

/** Pure Wi-Fi signal interpretation helpers; values come from Android scan metadata. */
internal data class NearbyWifiNetwork(
    val ssid: String,
    val bssid: String,
    val rssiDbm: Int,
    val frequencyMhz: Int,
    val bandLabel: String,
    val channelNumber: Int?,
    val securityLabel: String
)

internal fun wifiBandForFrequency(frequencyMhz: Int): String = when (frequencyMhz) {
    in 2400..2499 -> "2.4 GHz"
    in 4900..5924 -> "5 GHz"
    in 5925..7125 -> "6 GHz"
    else -> "Unknown band"
}

internal fun wifiChannelForFrequency(frequencyMhz: Int): Int? = when (frequencyMhz) {
    2484 -> 14
    5935 -> 2
    in 2412..2472 -> if ((frequencyMhz - 2407) % 5 == 0) (frequencyMhz - 2407) / 5 else null
    in 4900..4999 -> if ((frequencyMhz - 4000) % 5 == 0) (frequencyMhz - 4000) / 5 else null
    in 5000..5924 -> if ((frequencyMhz - 5000) % 5 == 0) (frequencyMhz - 5000) / 5 else null
    in 5955..7125 -> if ((frequencyMhz - 5950) % 5 == 0) (frequencyMhz - 5950) / 5 else null
    else -> null
}

internal fun wifiStrengthLabel(rssiDbm: Int): String = when {
    rssiDbm >= -50 -> "Excellent"
    rssiDbm >= -60 -> "Strong"
    rssiDbm >= -67 -> "Good"
    rssiDbm >= -75 -> "Fair"
    else -> "Weak"
}

internal fun wifiStrengthProgress(rssiDbm: Int): Float =
    ((rssiDbm + 100) / 70f).coerceIn(0f, 1f)

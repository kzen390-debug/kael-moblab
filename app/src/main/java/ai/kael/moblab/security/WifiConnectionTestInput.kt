package ai.kael.moblab.security

internal object WifiConnectionTestInput {
    fun validate(ssid: String, passphrase: String, sdkInt: Int): String? {
        if (sdkInt < 29) return "Android 10 or newer is required for this connection test."
        val normalizedSsid = ssid.trim()
        if (normalizedSsid.isEmpty() || normalizedSsid.length > 32) {
            return "Enter a valid network name."
        }
        if (passphrase.length !in 8..63) {
            return "Passphrase must contain 8–63 characters."
        }
        return null
    }
}

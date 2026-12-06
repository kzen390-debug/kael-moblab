package ai.kael.moblab.security

enum class WifiChipsetFamily(val displayName: String) {
    QUALCOMM("Qualcomm"),
    MEDIATEK("MediaTek"),
    SAMSUNG("Samsung / Exynos"),
    GOOGLE("Google Tensor"),
    HUAWEI("HiSilicon / Kirin"),
    UNKNOWN("Unknown chipset")
}

enum class WifiCapabilityStatus {
    AVAILABLE,
    NOT_AVAILABLE,
    NOT_DETECTED,
    NOT_COMPATIBLE,
    NOT_VERIFIED
}

data class WifiHardwareAssessment(
    val chipsetFamily: WifiChipsetFamily,
    val chipsetLabel: String,
    val amwfBuiltInPathStatus: WifiCapabilityStatus,
    val amwfBuiltInPathNote: String,
    val usbHostStatus: WifiCapabilityStatus,
    val connectedUsbDeviceCount: Int,
    val usbAdapterDriverStatus: WifiCapabilityStatus,
    val monitorModeStatus: WifiCapabilityStatus,
    val nextStep: String
)

/**
 * Reports evidence available from Android's public hardware APIs. Chipset family
 * and USB enumeration are not proof that a driver supports monitor mode or raw capture.
 */
object WifiHardwareCompatibility {
    fun assess(
        socManufacturer: String,
        socModel: String,
        hardware: String,
        board: String,
        device: String,
        usbHostAvailable: Boolean,
        connectedUsbDeviceCount: Int
    ): WifiHardwareAssessment {
        val fingerprint = listOf(socManufacturer, socModel, hardware, board, device)
            .joinToString(" ") { it.trim() }
            .lowercase()
        val family = when {
            listOf("qualcomm", "qcom", "snapdragon").any(fingerprint::contains) -> WifiChipsetFamily.QUALCOMM
            listOf("mediatek", "mtk", "helio", "dimensity").any(fingerprint::contains) ||
                Regex("\\bmt\\d{3,}").containsMatchIn(fingerprint) -> WifiChipsetFamily.MEDIATEK
            listOf("samsung", "exynos").any(fingerprint::contains) -> WifiChipsetFamily.SAMSUNG
            listOf("google", "tensor").any(fingerprint::contains) -> WifiChipsetFamily.GOOGLE
            listOf("hisilicon", "kirin").any(fingerprint::contains) -> WifiChipsetFamily.HUAWEI
            else -> WifiChipsetFamily.UNKNOWN
        }
        val chipsetLabel = listOf(socManufacturer.trim(), socModel.trim())
            .filter { it.isNotBlank() }
            .joinToString(" ")
            .ifBlank { family.displayName }
        val amwfStatus = if (family == WifiChipsetFamily.MEDIATEK) {
            WifiCapabilityStatus.NOT_COMPATIBLE
        } else {
            WifiCapabilityStatus.NOT_VERIFIED
        }
        val amwfNote = when (family) {
            WifiChipsetFamily.QUALCOMM -> "Qualcomm reference family detected; exact driver, root and capture support remain unverified."
            WifiChipsetFamily.MEDIATEK -> "Not compatible with AmWF's documented built-in Qualcomm driver path."
            else -> "No verified match for AmWF's documented Qualcomm built-in path."
        }
        val usbStatus = if (usbHostAvailable) WifiCapabilityStatus.AVAILABLE else WifiCapabilityStatus.NOT_AVAILABLE
        val usbDriverStatus = when {
            connectedUsbDeviceCount > 0 -> WifiCapabilityStatus.NOT_VERIFIED
            else -> WifiCapabilityStatus.NOT_DETECTED
        }
        val nextStep = when (family) {
            WifiChipsetFamily.MEDIATEK -> "For a real monitor-mode lab, identify an OTG Wi-Fi adapter chipset and confirm that this Android kernel has its driver."
            WifiChipsetFamily.QUALCOMM -> "Verify the exact kernel driver and capture capability before relying on the built-in radio."
            else -> "Identify the exact Wi-Fi chipset and kernel driver, or verify an OTG adapter's driver support."
        }
        return WifiHardwareAssessment(
            chipsetFamily = family,
            chipsetLabel = chipsetLabel,
            amwfBuiltInPathStatus = amwfStatus,
            amwfBuiltInPathNote = amwfNote,
            usbHostStatus = usbStatus,
            connectedUsbDeviceCount = connectedUsbDeviceCount.coerceAtLeast(0),
            usbAdapterDriverStatus = usbDriverStatus,
            monitorModeStatus = WifiCapabilityStatus.NOT_VERIFIED,
            nextStep = nextStep
        )
    }
}

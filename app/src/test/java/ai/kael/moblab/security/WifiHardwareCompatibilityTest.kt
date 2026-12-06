package ai.kael.moblab.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiHardwareCompatibilityTest {
    @Test
    fun mediaTekDoesNotMatchAmwfQualcommBuiltInPath() {
        val result = WifiHardwareCompatibility.assess(
            socManufacturer = "MediaTek",
            socModel = "Helio G85",
            hardware = "mt6765",
            board = "mt6765",
            device = "gale",
            usbHostAvailable = true,
            connectedUsbDeviceCount = 0
        )

        assertEquals(WifiChipsetFamily.MEDIATEK, result.chipsetFamily)
        assertEquals(WifiCapabilityStatus.NOT_COMPATIBLE, result.amwfBuiltInPathStatus)
        assertEquals(WifiCapabilityStatus.NOT_VERIFIED, result.monitorModeStatus)
    }

    @Test
    fun qualcommIsOnlyAReferenceMatchAndDoesNotProveMonitorMode() {
        val result = WifiHardwareCompatibility.assess(
            socManufacturer = "Qualcomm",
            socModel = "SM8650",
            hardware = "qcom",
            board = "kalama",
            device = "reference",
            usbHostAvailable = true,
            connectedUsbDeviceCount = 0
        )

        assertEquals(WifiChipsetFamily.QUALCOMM, result.chipsetFamily)
        assertEquals(WifiCapabilityStatus.NOT_VERIFIED, result.amwfBuiltInPathStatus)
        assertEquals(WifiCapabilityStatus.NOT_VERIFIED, result.monitorModeStatus)
    }

    @Test
    fun connectedUsbDeviceDoesNotProveWifiAdapterDriverSupport() {
        val result = WifiHardwareCompatibility.assess(
            socManufacturer = "MediaTek",
            socModel = "Helio G85",
            hardware = "mt6765",
            board = "mt6765",
            device = "gale",
            usbHostAvailable = true,
            connectedUsbDeviceCount = 1
        )

        assertEquals(WifiCapabilityStatus.NOT_VERIFIED, result.usbAdapterDriverStatus)
        assertTrue(result.nextStep.contains("driver", ignoreCase = true))
    }

    @Test
    fun unknownChipsetIsReportedAsUnverifiedRatherThanAssumedSupported() {
        val result = WifiHardwareCompatibility.assess(
            socManufacturer = "",
            socModel = "",
            hardware = "unknown",
            board = "",
            device = "",
            usbHostAvailable = false,
            connectedUsbDeviceCount = 0
        )

        assertEquals(WifiChipsetFamily.UNKNOWN, result.chipsetFamily)
        assertEquals(WifiCapabilityStatus.NOT_VERIFIED, result.amwfBuiltInPathStatus)
        assertEquals(WifiCapabilityStatus.NOT_VERIFIED, result.monitorModeStatus)
        assertEquals(WifiCapabilityStatus.NOT_DETECTED, result.usbAdapterDriverStatus)
    }

    @Test
    fun detectsMediaTekFromHardwareFingerprintWhenSocManufacturerIsMissing() {
        val result = WifiHardwareCompatibility.assess(
            socManufacturer = "",
            socModel = "",
            hardware = "mt6765",
            board = "",
            device = "gale",
            usbHostAvailable = true,
            connectedUsbDeviceCount = 0
        )

        assertEquals(WifiChipsetFamily.MEDIATEK, result.chipsetFamily)
    }
}

package ai.kael.moblab.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class UsbRadioProbeTest {

    @Test
    fun detectsBoundSecondaryWlanFromIpLink() {
        val ipLink = "1: lo: <LOOPBACK>\n2: wlan0: <UP>\n3: wlan1: <BROADCAST,MULTICAST>"
        assertEquals("wlan1", UsbRadioProbe.detectBoundInterface(ipLink, null))
    }

    @Test
    fun detectsBoundWlanFromDmesgWhenIpLinkHasOnlyWlan0() {
        val ipLink = "2: wlan0: <UP>"
        val dmesg = "[ 123.45] ath9k_htc 1-1:1.0 wlx00c0ca123456: renamed from wlan1"
        assertEquals("wlx00c0ca123456", UsbRadioProbe.detectBoundInterface(ipLink, dmesg))
    }

    @Test
    fun returnsNullWhenNoDriverEvidenceExists() {
        assertNull(UsbRadioProbe.detectBoundInterface("2: wlan0: <UP>", "usb 1-1: new high-speed USB device"))
    }

    @Test
    fun resolvesCapabilityTierHonestlyFromRootAndUsbState() {
        assertEquals(
            CapabilityTier.T0,
            CapabilityTier.resolve(RootStatus.Unrooted("no su"), UsbRadioState.T4Present("0cf3:9271", "AR9271"))
        )
        assertEquals(
            CapabilityTier.T1,
            CapabilityTier.resolve(RootStatus.RootedReady(setOf("iw", "tcpdump")), UsbRadioState.T4NoDevice)
        )
        assertEquals(
            CapabilityTier.T4,
            CapabilityTier.resolve(RootStatus.Unrooted("no su"), UsbRadioState.T4Bound("0cf3:9271", "AR9271", "wlan1"))
        )
    }
}

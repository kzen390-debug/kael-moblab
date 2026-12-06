package ai.kael.moblab.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiSignalStrengthTest {
    @Test fun identifiesCommonWifiBands() {
        assertEquals("2.4 GHz", wifiBandForFrequency(2412))
        assertEquals("5 GHz", wifiBandForFrequency(5180))
        assertEquals("6 GHz", wifiBandForFrequency(5975))
        assertEquals("Unknown band", wifiBandForFrequency(900))
    }

    @Test fun convertsFrequencyToChannel() {
        assertEquals(1, wifiChannelForFrequency(2412))
        assertEquals(14, wifiChannelForFrequency(2484))
        assertEquals(36, wifiChannelForFrequency(5180))
        assertEquals(2, wifiChannelForFrequency(5935))
        assertEquals(5, wifiChannelForFrequency(5975))
    }

    @Test fun rejectsFrequenciesThatDoNotMapToAStandardChannel() {
        assertNull(wifiChannelForFrequency(900))
        assertNull(wifiChannelForFrequency(2413))
    }

    @Test fun classifiesSignalStrengthUsingRssiThresholds() {
        assertEquals("Excellent", wifiStrengthLabel(-45))
        assertEquals("Strong", wifiStrengthLabel(-55))
        assertEquals("Good", wifiStrengthLabel(-65))
        assertEquals("Fair", wifiStrengthLabel(-72))
        assertEquals("Weak", wifiStrengthLabel(-88))
    }

    @Test fun clampsSignalBarProgressToZeroThroughOne() {
        assertEquals(0f, wifiStrengthProgress(-110))
        assertEquals(1f, wifiStrengthProgress(-20))
        assertTrue(wifiStrengthProgress(-65) in 0f..1f)
    }
}

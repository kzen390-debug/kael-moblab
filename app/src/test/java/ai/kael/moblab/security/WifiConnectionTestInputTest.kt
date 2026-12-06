package ai.kael.moblab.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class WifiConnectionTestInputTest {
    @Test fun acceptsOneValidWpaPassphraseOnAndroid10OrNewer() {
        assertNull(WifiConnectionTestInput.validate("Home WiFi", "correct-horse", 29))
    }

    @Test fun rejectsBlankOrOversizedSsid() {
        assertEquals("Enter a valid network name.", WifiConnectionTestInput.validate(" ", "correct-horse", 29))
        assertEquals("Enter a valid network name.", WifiConnectionTestInput.validate("x".repeat(33), "correct-horse", 29))
    }

    @Test fun rejectsPassphrasesOutsideWpaPersonalLength() {
        assertEquals("Passphrase must contain 8–63 characters.", WifiConnectionTestInput.validate("Home", "short", 29))
        assertEquals("Passphrase must contain 8–63 characters.", WifiConnectionTestInput.validate("Home", "x".repeat(64), 29))
    }

    @Test fun rejectsUnsupportedAndroidVersions() {
        assertEquals("Android 10 or newer is required for this connection test.", WifiConnectionTestInput.validate("Home", "correct-horse", 28))
    }
}

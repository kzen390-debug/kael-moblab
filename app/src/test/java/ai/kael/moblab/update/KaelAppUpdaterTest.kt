package ai.kael.moblab.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KaelAppUpdaterTest {

    @Test
    fun parseBuildNumber_extractsTrailingPatchVersion() {
        assertEquals(44, KaelAppUpdater.parseBuildNumber("v1.0.44"))
        assertEquals(4, KaelAppUpdater.parseBuildNumber("1.0.4"))
        assertEquals(0, KaelAppUpdater.parseBuildNumber(""))
    }

    @Test
    fun isNewerVersion_comparesSemanticSegmentsAccurately() {
        assertTrue(KaelAppUpdater.isNewerVersion("v1.0.44", "1.0.43"))
        assertTrue(KaelAppUpdater.isNewerVersion("v1.1.0", "1.0.99"))
        assertTrue(KaelAppUpdater.isNewerVersion("v2.0.0", "1.9.9"))
        assertFalse(KaelAppUpdater.isNewerVersion("v1.0.43", "1.0.43"))
        assertFalse(KaelAppUpdater.isNewerVersion("v1.0.42", "1.0.43"))
        assertFalse(KaelAppUpdater.isNewerVersion("", "1.0.43"))
    }
}

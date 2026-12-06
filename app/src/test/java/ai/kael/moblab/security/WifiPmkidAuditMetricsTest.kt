package ai.kael.moblab.security

import org.junit.Assert.assertEquals
import org.junit.Test

class WifiPmkidAuditMetricsTest {
    @Test
    fun calculatesElapsedTimeAndCandidateRate() {
        val metrics = WifiPmkidAuditMetrics.calculate(testedCandidates = 240, elapsedMillis = 2_000)
        assertEquals(2_000L, metrics.elapsedMillis)
        assertEquals(120, metrics.candidatesPerSecond)
    }

    @Test
    fun avoidsDivisionByZeroForInstantaneousProgress() {
        val metrics = WifiPmkidAuditMetrics.calculate(testedCandidates = 10, elapsedMillis = 0)
        assertEquals(0, metrics.candidatesPerSecond)
    }

    @Test
    fun clampsNegativeInputsToZero() {
        val metrics = WifiPmkidAuditMetrics.calculate(testedCandidates = -5, elapsedMillis = -10)
        assertEquals(0L, metrics.elapsedMillis)
        assertEquals(0, metrics.candidatesPerSecond)
    }
}

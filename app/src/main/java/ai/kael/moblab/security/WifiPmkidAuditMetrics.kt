package ai.kael.moblab.security

/** Immutable, local-only progress summary for an offline PMKID audit session. */
data class WifiPmkidAuditMetrics(
    val elapsedMillis: Long,
    val candidatesPerSecond: Int
) {
    companion object {
        fun calculate(testedCandidates: Int, elapsedMillis: Long): WifiPmkidAuditMetrics {
            val safeElapsed = elapsedMillis.coerceAtLeast(0L)
            val safeTested = testedCandidates.coerceAtLeast(0)
            val rate = if (safeElapsed == 0L) 0 else
                ((safeTested.toLong() * 1_000L) / safeElapsed).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            return WifiPmkidAuditMetrics(safeElapsed, rate)
        }
    }
}

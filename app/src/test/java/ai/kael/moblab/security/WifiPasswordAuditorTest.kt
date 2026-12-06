package ai.kael.moblab.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiPasswordAuditorTest {
    @Test
    fun emptyInputIsNotAssessed() {
        val result = WifiPasswordAuditor.audit("")
        assertEquals("Not assessed", result.rating)
        assertFalse(result.isValidWpaPassphrase)
    }

    @Test
    fun rejectsPassphrasesShorterThanEightCharacters() {
        val result = WifiPasswordAuditor.audit("abc123")
        assertFalse(result.isValidWpaPassphrase)
        assertTrue(result.findings.any { it.contains("8–63") })
    }

    @Test
    fun longMixedPassphraseReceivesStrongRating() {
        val result = WifiPasswordAuditor.audit("V7!mQ2#rL9@pT4\$x")
        assertTrue(result.isValidWpaPassphrase)
        assertTrue(result.score >= 75)
        assertEquals("Strong", result.rating)
    }

    @Test
    fun commonPasswordPatternsArePenalized() {
        val result = WifiPasswordAuditor.audit("password123")
        assertTrue(result.score < 40)
        assertTrue(result.findings.any { it.contains("common", ignoreCase = true) })
    }

    @Test
    fun rejectsPassphrasesLongerThanWpaPersonalLimit() {
        val result = WifiPasswordAuditor.audit("A".repeat(64))
        assertFalse(result.isValidWpaPassphrase)
    }

    @Test
    fun repeatedCharactersReduceTheScore() {
        val repeated = WifiPasswordAuditor.audit("aaaaaaaaaaaaaaaa")
        val varied = WifiPasswordAuditor.audit("V7!mQ2#rL9@pT4\$x")
        assertTrue(repeated.score < varied.score)
    }
}

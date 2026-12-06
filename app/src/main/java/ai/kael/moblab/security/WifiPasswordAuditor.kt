package ai.kael.moblab.security

import kotlin.math.ln

data class WifiPasswordAuditResult(
    val score: Int,
    val rating: String,
    val isValidWpaPassphrase: Boolean,
    val theoreticalEntropyBits: Double,
    val findings: List<String>
)

/**
 * Offline heuristic for user-supplied WPA-Personal passphrases.
 * The input is evaluated in memory only; it is never stored or transmitted.
 * This deliberately does not capture handshakes or attempt authentication/cracking.
 */
object WifiPasswordAuditor {
    private val commonPasswords = setOf(
        "password", "password1", "password123", "12345678", "123456789",
        "qwerty123", "admin", "admin123", "letmein", "welcome1", "iloveyou"
    )
    private val commonFragments = listOf("password", "qwerty", "admin", "letmein", "welcome")
    private val sequentialPattern = Regex("0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf|zxcv", RegexOption.IGNORE_CASE)
    private val repeatedCharacterPattern = Regex("(.)\\1{3,}")
    private val yearPattern = Regex("(?:19|20)\\d{2}")

    fun audit(passphrase: String): WifiPasswordAuditResult {
        if (passphrase.isBlank()) {
            return WifiPasswordAuditResult(
                score = 0,
                rating = "Not assessed",
                isValidWpaPassphrase = false,
                theoreticalEntropyBits = 0.0,
                findings = listOf("Enter a passphrase to run the local assessment.")
            )
        }

        val length = passphrase.length
        val validLength = length in 8..63
        val hasLower = passphrase.any { it.isLowerCase() }
        val hasUpper = passphrase.any { it.isUpperCase() }
        val hasDigit = passphrase.any { it.isDigit() }
        val hasSymbol = passphrase.any { !it.isLetterOrDigit() }
        val categoryCount = listOf(hasLower, hasUpper, hasDigit, hasSymbol).count { it }
        val characterPool = (if (hasLower) 26 else 0) +
            (if (hasUpper) 26 else 0) +
            (if (hasDigit) 10 else 0) +
            (if (hasSymbol) 32 else 0)
        val entropyCeiling = if (characterPool > 1) {
            length * (ln(characterPool.toDouble()) / ln(2.0))
        } else 0.0

        var score = when {
            length < 8 -> 0
            length < 12 -> 24
            length < 16 -> 40
            length < 20 -> 55
            else -> 65
        }
        score += categoryCount * 5

        val normalized = passphrase.lowercase()
        val findings = mutableListOf<String>()
        if (!validLength) {
            findings += "WPA-Personal passphrases must contain 8–63 characters."
        } else {
            findings += "Passphrase length is within the WPA-Personal range."
        }
        if (categoryCount < 3) {
            findings += "Use a broader mix of lowercase, uppercase, numbers and symbols."
        }

        when {
            normalized in commonPasswords -> {
                score -= 45
                findings += "A commonly guessed password was detected."
            }
            commonFragments.any { normalized.contains(it) } -> {
                score -= 20
                findings += "A common password word or pattern was detected."
            }
        }
        if (repeatedCharacterPattern.containsMatchIn(passphrase)) {
            score -= 25
            findings += "Long repeated-character runs make guessing easier."
        }
        if (sequentialPattern.containsMatchIn(normalized)) {
            score -= 18
            findings += "A predictable keyboard or sequential pattern was detected."
        }
        if (yearPattern.containsMatchIn(passphrase)) {
            score -= 6
            findings += "A year-like number sequence may be predictable."
        }
        if (passphrase.all { it.isDigit() } || passphrase.all { it.isLetter() }) {
            score -= 8
            findings += "Using only one character type reduces resistance."
        }
        if (findings.size == 1) {
            findings += "No obvious common or sequential pattern was detected by the local checks."
        }

        val boundedScore = score.coerceIn(0, 100)
        val rating = if (!validLength) "Invalid length" else when {
            boundedScore >= 75 -> "Strong"
            boundedScore >= 60 -> "Good"
            boundedScore >= 40 -> "Fair"
            else -> "Weak"
        }
        return WifiPasswordAuditResult(
            score = boundedScore,
            rating = rating,
            isValidWpaPassphrase = validLength,
            theoreticalEntropyBits = entropyCeiling,
            findings = findings
        )
    }
}

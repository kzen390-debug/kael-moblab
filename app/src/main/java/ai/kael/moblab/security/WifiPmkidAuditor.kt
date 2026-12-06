package ai.kael.moblab.security

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

enum class WifiPmkidAuditStatus {
    MATCH_FOUND,
    NO_MATCH,
    CANDIDATE_LIMIT_REACHED,
    CANCELLED
}

data class WifiPmkidCapture internal constructor(
    val pmkid: ByteArray,
    internal val accessPointAddress: ByteArray,
    internal val stationAddress: ByteArray,
    internal val ssidBytes: ByteArray
) {
    val ssidText: String
        get() = String(ssidBytes, StandardCharsets.UTF_8)

    val accessPointMac: String
        get() = accessPointAddress.toMacAddress()

    val clientMac: String
        get() = stationAddress.toMacAddress()
}

data class WifiPmkidAuditResult(
    val status: WifiPmkidAuditStatus,
    val recoveredPassphrase: String?,
    val testedCandidates: Int,
    val skippedCandidates: Int
)

/**
 * Offline WPA2-Personal PMKID verifier for user-supplied hc22000 records.
 *
 * This implementation does not scan, capture, connect to, or transmit anything
 * to an access point. It only checks candidates against a locally supplied
 * PMKID record. WPA*02 EAPOL records and WPA3-SAE are not supported here.
 */
object WifiPmkidAuditor {
    private const val PBKDF2_ITERATIONS = 4096
    private const val PMK_LENGTH_BYTES = 32
    private const val PMKID_LENGTH_BYTES = 16
    private const val DEFAULT_MAX_CANDIDATES = 100_000
    private const val HARD_MAX_CANDIDATES = 1_000_000
    const val MAX_CAPTURE_RECORDS = 500
    private val PMK_NAME_PREFIX = "PMK Name".toByteArray(StandardCharsets.US_ASCII)

    /**
     * Parses one Hashcat 22000 PMKID record:
     * WPA*01*PMKID*AP_MAC*CLIENT_MAC*SSID_HEX***
     *
     * Returns null for unsupported record types or malformed input.
     */
    fun parseCaptureLine(line: String): WifiPmkidCapture? {
        val fields = line.trim().split('*')
        if (fields.size < 6 || fields[0] != "WPA" || fields[1] != "01") return null

        val pmkid = decodeHex(fields[2]) ?: return null
        val apMac = decodeHex(fields[3]) ?: return null
        val clientMac = decodeHex(fields[4]) ?: return null
        val ssid = decodeHex(fields[5]) ?: return null

        if (pmkid.size != PMKID_LENGTH_BYTES) return null
        if (apMac.size != 6 || clientMac.size != 6) return null
        if (ssid.isEmpty() || ssid.size > 32) return null

        return WifiPmkidCapture(
            pmkid = pmkid,
            accessPointAddress = apMac,
            stationAddress = clientMac,
            ssidBytes = ssid
        )
    }

    /**
     * Parses supported PMKID records from a Hashcat 22000 capture file.
     * Invalid and unsupported lines are ignored. Parsing stops after
     * [maxRecords] valid records so a malformed or oversized file cannot
     * consume unbounded memory. Record order is preserved.
     */
    fun parseCaptureLines(
        lines: Sequence<String>,
        maxRecords: Int = MAX_CAPTURE_RECORDS
    ): List<WifiPmkidCapture> {
        require(maxRecords in 1..MAX_CAPTURE_RECORDS) {
            "Record limit must be between 1 and $MAX_CAPTURE_RECORDS."
        }

        val captures = ArrayList<WifiPmkidCapture>(minOf(maxRecords, 32))
        for (line in lines) {
            if (captures.size >= maxRecords) break
            parseCaptureLine(line)?.let(captures::add)
        }
        return captures
    }

    /**
     * Checks a sequence of candidates locally. The candidate sequence is lazy,
     * allowing callers to stream large wordlist files without loading them all
     * into memory. Candidate lines are not trimmed because spaces can be valid
     * passphrase characters.
     */
    fun audit(
        capture: WifiPmkidCapture,
        candidates: Sequence<String>,
        maxCandidates: Int = DEFAULT_MAX_CANDIDATES,
        isCancelled: () -> Boolean = { false },
        onProgress: (testedCandidates: Int) -> Unit = {}
    ): WifiPmkidAuditResult {
        require(maxCandidates in 1..HARD_MAX_CANDIDATES) {
            "Candidate limit must be between 1 and $HARD_MAX_CANDIDATES."
        }

        var processedCandidates = 0
        var testedCandidates = 0
        var skippedCandidates = 0

        for (candidate in candidates) {
            if (isCancelled()) {
                return result(WifiPmkidAuditStatus.CANCELLED, null, testedCandidates, skippedCandidates)
            }
            if (processedCandidates >= maxCandidates) {
                return result(
                    WifiPmkidAuditStatus.CANDIDATE_LIMIT_REACHED,
                    null,
                    testedCandidates,
                    skippedCandidates
                )
            }
            processedCandidates++

            val candidateBytes = candidate.toByteArray(StandardCharsets.UTF_8)
            if (candidateBytes.size !in 8..63) {
                skippedCandidates++
                continue
            }

            testedCandidates++
            val calculatedPmkid = derivePmkid(candidate, capture)
            if (MessageDigest.isEqual(capture.pmkid, calculatedPmkid)) {
                onProgress(testedCandidates)
                return result(
                    WifiPmkidAuditStatus.MATCH_FOUND,
                    candidate,
                    testedCandidates,
                    skippedCandidates
                )
            }

            if (testedCandidates % 100 == 0) onProgress(testedCandidates)
        }

        onProgress(testedCandidates)
        return result(WifiPmkidAuditStatus.NO_MATCH, null, testedCandidates, skippedCandidates)
    }

    internal fun derivePmkid(passphrase: String, capture: WifiPmkidCapture): ByteArray {
        val passphraseBytes = passphrase.toByteArray(StandardCharsets.UTF_8)
        require(passphraseBytes.size in 8..63) {
            "WPA-Personal passphrases must be 8 to 63 UTF-8 bytes."
        }

        val pmk = pbkdf2HmacSha1(
            password = passphraseBytes,
            salt = capture.ssidBytes,
            iterations = PBKDF2_ITERATIONS,
            keyLength = PMK_LENGTH_BYTES
        )

        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(pmk, "HmacSHA1"))
        val message = PMK_NAME_PREFIX + capture.accessPointAddress + capture.stationAddress
        return mac.doFinal(message).copyOf(PMKID_LENGTH_BYTES)
    }

    private fun pbkdf2HmacSha1(
        password: ByteArray,
        salt: ByteArray,
        iterations: Int,
        keyLength: Int
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(password, "HmacSHA1"))
        val hmacLength = mac.macLength
        val blockCount = (keyLength + hmacLength - 1) / hmacLength
        val derivedKey = ByteArray(blockCount * hmacLength)

        for (blockIndex in 1..blockCount) {
            val blockInput = ByteArray(salt.size + 4)
            System.arraycopy(salt, 0, blockInput, 0, salt.size)
            blockInput[blockInput.lastIndex - 3] = (blockIndex ushr 24).toByte()
            blockInput[blockInput.lastIndex - 2] = (blockIndex ushr 16).toByte()
            blockInput[blockInput.lastIndex - 1] = (blockIndex ushr 8).toByte()
            blockInput[blockInput.lastIndex] = blockIndex.toByte()

            var u = mac.doFinal(blockInput)
            val block = u.copyOf()
            for (round in 1 until iterations) {
                u = mac.doFinal(u)
                for (index in block.indices) {
                    block[index] = (block[index].toInt() xor u[index].toInt()).toByte()
                }
            }
            System.arraycopy(block, 0, derivedKey, (blockIndex - 1) * hmacLength, hmacLength)
        }

        return derivedKey.copyOf(keyLength)
    }

    private fun decodeHex(value: String): ByteArray? {
        if (value.isEmpty() || value.length % 2 != 0 || value.any { it.digitToIntOrNull(16) == null }) {
            return null
        }
        return ByteArray(value.length / 2) { index ->
            value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }


    private fun result(
        status: WifiPmkidAuditStatus,
        passphrase: String?,
        tested: Int,
        skipped: Int
    ) = WifiPmkidAuditResult(status, passphrase, tested, skipped)
}

private fun ByteArray.toMacAddress(): String =
    joinToString(":") { byte -> "%02X".format(byte.toInt() and 0xFF) }

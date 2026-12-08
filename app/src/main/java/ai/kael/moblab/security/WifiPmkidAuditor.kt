package ai.kael.moblab.security

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

enum class WifiPmkidAuditStatus {
    MATCH_FOUND,
    NO_MATCH,
    CANDIDATE_LIMIT_REACHED,
    CANCELLED,
    UNSUPPORTED_PROTOCOL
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

data class Wpa02Record(
    val mic: ByteArray,
    val apMac: ByteArray,
    val staMac: ByteArray,
    val ssid: ByteArray,
    val externalNonce: ByteArray,
    val eapol: ByteArray,
    val messagePair: Int,
    val algorithm: String
) {
    val ssidText: String
        get() = String(ssid, StandardCharsets.UTF_8)

    val accessPointMac: String
        get() = apMac.toMacAddress()

    val clientMac: String
        get() = staMac.toMacAddress()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Wpa02Record) return false
        return messagePair == other.messagePair &&
            algorithm == other.algorithm &&
            mic.contentEquals(other.mic) &&
            apMac.contentEquals(other.apMac) &&
            staMac.contentEquals(other.staMac) &&
            ssid.contentEquals(other.ssid) &&
            externalNonce.contentEquals(other.externalNonce) &&
            eapol.contentEquals(other.eapol)
    }

    override fun hashCode(): Int {
        var r = mic.contentHashCode()
        r = 31 * r + apMac.contentHashCode()
        r = 31 * r + staMac.contentHashCode()
        r = 31 * r + ssid.contentHashCode()
        r = 31 * r + externalNonce.contentHashCode()
        r = 31 * r + eapol.contentHashCode()
        r = 31 * r + messagePair
        return 31 * r + algorithm.hashCode()
    }
}

enum class Wpa02Reject {
    BAD_SHAPE,
    NO_MIC_PAIR,
    M4_NONCE_ZEROED,
    UNSUPPORTED_KDV,
    WPA3_SAE_UNSUPPORTED
}

sealed interface Wpa02Parse {
    data class Ok(val record: Wpa02Record) : Wpa02Parse
    data class Bad(val reason: Wpa02Reject, val message: String) : Wpa02Parse
}

data class WifiPmkidAuditResult(
    val status: WifiPmkidAuditStatus,
    val recoveredPassphrase: String?,
    val testedCandidates: Int,
    val skippedCandidates: Int,
    val note: String? = null
)

object WifiPmkidAuditor {
    private const val PBKDF2_ITERATIONS = 4096
    private const val PMK_LENGTH_BYTES = 32
    private const val PMKID_LENGTH_BYTES = 16
    private const val DEFAULT_MAX_CANDIDATES = 100_000
    private const val HARD_MAX_CANDIDATES = 1_000_000
    const val MAX_CAPTURE_RECORDS = 500

    private const val WPA02_MIN_EAPOL = 99
    private const val KEY_INFO_OFFSET = 6
    private const val KDV_MASK = 0x07
    private const val PAIR_MASK = 0x07
    private const val MIC_OFFSET = 81
    private const val MIC_LEN = 16
    private const val NONCE_OFFSET = 17
    private const val NONCE_LEN = 32

    private val PMK_NAME_PREFIX = "PMK Name".toByteArray(StandardCharsets.US_ASCII)
    private val PRF_LABEL = "Pairwise key expansion".toByteArray(StandardCharsets.US_ASCII) + 0x00
    private val pbkdf2Factory = ThreadLocal.withInitial {
        runCatching { SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1") }.getOrNull()
    }

    fun isWpa3Sae(line: String): Boolean {
        val u = line.trim().uppercase()
        return u.startsWith("WPA*03*") || "WPA3" in u || "SAE" in u
    }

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

    fun parseWpa02Line(line: String): Wpa02Parse {
        if (isWpa3Sae(line)) {
            return Wpa02Parse.Bad(
                Wpa02Reject.WPA3_SAE_UNSUPPORTED,
                "WPA3-SAE is not supported for offline PBKDF2/EAPOL auditing."
            )
        }
        val f = line.trim().split('*')
        if (f.size < 9 || f[0] != "WPA" || f[1] != "02") {
            return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Malformed WPA*02 record.")
        }

        val mic = decodeHex(f[2]) ?: return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Invalid MIC hex.")
        val ap = decodeHex(f[3]) ?: return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Invalid AP MAC hex.")
        val sta = decodeHex(f[4]) ?: return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Invalid STA MAC hex.")
        val ssid = decodeHex(f[5]) ?: return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Invalid SSID hex.")
        val externalNonce = decodeHex(f[6]) ?: return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Invalid nonce hex.")
        val eapol = decodeHex(f[7]) ?: return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Invalid EAPOL hex.")

        if (mic.size != MIC_LEN || ap.size != 6 || sta.size != 6) {
            return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Invalid MAC or MIC length.")
        }
        if (ssid.isEmpty() || ssid.size > 32 || externalNonce.size != NONCE_LEN) {
            return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Invalid SSID or nonce length.")
        }
        if (eapol.size < WPA02_MIN_EAPOL) {
            return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Truncated EAPOL frame.")
        }
        if (eapol[0].toInt() !in 1..3 || eapol[1] != 0x03.toByte()) {
            return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Unsupported 802.1X version or EAPOL type.")
        }

        val declared = ((eapol[2].toInt() and 0xFF) shl 8) or (eapol[3].toInt() and 0xFF)
        if (declared != eapol.size - 4) {
            return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "EAPOL declared length mismatch.")
        }

        val pair = f[8].trim().toIntOrNull(16)?.and(PAIR_MASK)
            ?: return Wpa02Parse.Bad(Wpa02Reject.BAD_SHAPE, "Invalid MESSAGEPAIR hex.")
        if (pair > 5) {
            return Wpa02Parse.Bad(Wpa02Reject.NO_MIC_PAIR, "Message pair $pair carries no verifiable MIC.")
        }

        val kdv = eapol[KEY_INFO_OFFSET].toInt() and KDV_MASK
        val algorithm = when (kdv) {
            2 -> "HmacSHA1"
            1 -> "HmacMD5"
            else -> return Wpa02Parse.Bad(
                Wpa02Reject.UNSUPPORTED_KDV,
                "Unsupported Key Descriptor Version ($kdv); only KDV 1 (HMAC-MD5) and KDV 2 (HMAC-SHA1) are supported."
            )
        }

        val frameNonce = eapol.copyOfRange(NONCE_OFFSET, NONCE_OFFSET + NONCE_LEN)
        if ((pair == 1 || pair == 5) && frameNonce.all { it == 0.toByte() }) {
            return Wpa02Parse.Bad(
                Wpa02Reject.M4_NONCE_ZEROED,
                "M4 Key Nonce is zeroed (pair 0x0$pair); capture is not crackable."
            )
        }

        return Wpa02Parse.Ok(Wpa02Record(mic, ap, sta, ssid, externalNonce, eapol, pair, algorithm))
    }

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
                return result(WifiPmkidAuditStatus.CANDIDATE_LIMIT_REACHED, null, testedCandidates, skippedCandidates)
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
                return result(WifiPmkidAuditStatus.MATCH_FOUND, candidate, testedCandidates, skippedCandidates)
            }

            if (testedCandidates % 100 == 0) onProgress(testedCandidates)
        }

        onProgress(testedCandidates)
        return result(WifiPmkidAuditStatus.NO_MATCH, null, testedCandidates, skippedCandidates)
    }

    suspend fun auditAsync(
        capture: WifiPmkidCapture,
        candidates: Sequence<String>,
        maxCandidates: Int = DEFAULT_MAX_CANDIDATES,
        isCancelled: () -> Boolean = { false },
        onProgress: (testedCandidates: Int) -> Unit = {}
    ): WifiPmkidAuditResult = withContext(Dispatchers.Default) {
        audit(
            capture = capture,
            candidates = candidates,
            maxCandidates = maxCandidates,
            isCancelled = { !isActive || isCancelled() },
            onProgress = onProgress
        )
    }

    suspend fun auditWpa02(
        record: Wpa02Record,
        candidates: Sequence<String>,
        maxCandidates: Int = DEFAULT_MAX_CANDIDATES,
        isCancelled: () -> Boolean = { false },
        onProgress: (testedCandidates: Int) -> Unit = {}
    ): WifiPmkidAuditResult = withContext(Dispatchers.Default) {
        require(maxCandidates in 1..HARD_MAX_CANDIDATES) {
            "Candidate limit must be between 1 and $HARD_MAX_CANDIDATES."
        }

        var processedCandidates = 0
        var testedCandidates = 0
        var skippedCandidates = 0

        for (candidate in candidates) {
            if (!isActive || isCancelled()) {
                return@withContext result(WifiPmkidAuditStatus.CANCELLED, null, testedCandidates, skippedCandidates)
            }
            if (processedCandidates >= maxCandidates) {
                return@withContext result(WifiPmkidAuditStatus.CANDIDATE_LIMIT_REACHED, null, testedCandidates, skippedCandidates)
            }
            processedCandidates++

            val candidateBytes = candidate.toByteArray(StandardCharsets.UTF_8)
            if (candidateBytes.size !in 8..63) {
                skippedCandidates++
                continue
            }

            testedCandidates++
            if (verifyWpa02(record, candidate)) {
                onProgress(testedCandidates)
                return@withContext result(WifiPmkidAuditStatus.MATCH_FOUND, candidate, testedCandidates, skippedCandidates)
            }

            if (testedCandidates % 100 == 0) onProgress(testedCandidates)
        }

        onProgress(testedCandidates)
        result(WifiPmkidAuditStatus.NO_MATCH, null, testedCandidates, skippedCandidates)
    }

    internal fun verifyWpa02(record: Wpa02Record, passphrase: String): Boolean {
        val pass = passphrase.toByteArray(StandardCharsets.UTF_8)
        if (pass.size !in 8..63) return false

        val pmk = pbkdf2HmacSha1(passphrase, pass, record.ssid, PBKDF2_ITERATIONS, PMK_LENGTH_BYTES)
        val frameNonce = record.eapol.copyOfRange(NONCE_OFFSET, NONCE_OFFSET + NONCE_LEN)

        // Roles invert for pairs 0x03/0x04 (EAPOL from M3). prf512 sorts the pair so order is cosmetic.
        val ptk = prf512(pmk, record.apMac, record.staMac, record.externalNonce, frameNonce)
        val kck = ptk.copyOfRange(0, 16)

        val frame = record.eapol.copyOf()
        frame.fill(0, MIC_OFFSET, MIC_OFFSET + MIC_LEN)

        val mac = Mac.getInstance(record.algorithm)
        mac.init(SecretKeySpec(kck, record.algorithm))
        return MessageDigest.isEqual(mac.doFinal(frame).copyOf(MIC_LEN), record.mic)
    }

    internal fun prf512(
        pmk: ByteArray,
        ap: ByteArray,
        sta: ByteArray,
        nonceA: ByteArray,
        nonceB: ByteArray
    ): ByteArray {
        val macs = if (unsignedLess(ap, sta)) ap + sta else sta + ap
        val nonces = if (unsignedLess(nonceA, nonceB)) nonceA + nonceB else nonceB + nonceA
        val base = PRF_LABEL + macs + nonces

        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(pmk, "HmacSHA1"))

        val out = ByteArray(64)
        var pos = 0
        var counter = 0
        while (pos < out.size) {
            mac.update(base)
            mac.update(counter.toByte())
            val block = mac.doFinal()
            val n = minOf(block.size, out.size - pos)
            System.arraycopy(block, 0, out, pos, n)
            pos += n
            counter++
        }
        return out
    }

    internal fun derivePmkid(passphrase: String, capture: WifiPmkidCapture): ByteArray {
        val passphraseBytes = passphrase.toByteArray(StandardCharsets.UTF_8)
        require(passphraseBytes.size in 8..63) {
            "WPA-Personal passphrases must be 8 to 63 UTF-8 bytes."
        }

        val pmk = pbkdf2HmacSha1(
            passphrase = passphrase,
            passwordBytes = passphraseBytes,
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
        passphrase: String,
        passwordBytes: ByteArray,
        salt: ByteArray,
        iterations: Int,
        keyLength: Int
    ): ByteArray {
        val isAscii = passphrase.all { it.code in 0x20..0x7E }
        if (isAscii) {
            val jca = runCatching {
                val spec = PBEKeySpec(passphrase.toCharArray(), salt, iterations, keyLength * 8)
                try {
                    pbkdf2Factory.get()?.generateSecret(spec)?.encoded
                } finally {
                    spec.clearPassword()
                }
            }.getOrNull()
            if (jca != null && jca.size == keyLength) return jca
        }
        return pbkdf2Fallback(passwordBytes, salt, iterations, keyLength)
    }

    private fun pbkdf2Fallback(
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

    private fun unsignedLess(a: ByteArray, b: ByteArray): Boolean {
        for (i in 0 until minOf(a.size, b.size)) {
            val x = a[i].toInt() and 0xFF
            val y = b[i].toInt() and 0xFF
            if (x != y) return x < y
        }
        return a.size < b.size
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
        skipped: Int,
        note: String? = null
    ) = WifiPmkidAuditResult(status, passphrase, tested, skipped, note)
}

private fun ByteArray.toMacAddress(): String =
    joinToString(":") { byte -> "%02X".format(byte.toInt() and 0xFF) }

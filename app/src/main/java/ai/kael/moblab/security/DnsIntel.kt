package ai.kael.moblab.security

import android.content.Context
import android.net.ConnectivityManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.UUID

data class DnsWireAnswer(
    val type: Int,
    val value: String,
    val ttl: Long
)

data class DnsWireResponse(
    val rcode: Int,
    val adFlag: Boolean,
    val answers: List<DnsWireAnswer>,
    val rttMs: Long
)

/**
 * Direct UDP/53 resolver intelligence against the active Android LinkProperties resolver.
 * Queries A, AAAA, MX, TXT, CNAME, wildcard probe, DNSSEC AD-bit, and resolver RTT.
 */
object DnsIntel {

    const val TYPE_A = 1
    const val TYPE_CNAME = 5
    const val TYPE_MX = 15
    const val TYPE_TXT = 16
    const val TYPE_AAAA = 28

    private const val UDP_TIMEOUT_MS = 2_000
    private const val OVERALL_TIMEOUT_MS = 12_000L

    fun activeResolver(context: Context): String? = runCatching {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val lp = cm.getLinkProperties(cm.activeNetwork) ?: return null
        lp.dnsServers.firstOrNull { it.address.size == 4 }?.hostAddress
            ?: lp.dnsServers.firstOrNull()?.hostAddress
    }.getOrNull()

    suspend fun inspect(
        context: Context,
        domain: String,
        resolverOverride: String? = null
    ): String = withTimeoutOrNull(OVERALL_TIMEOUT_MS) {
        withContext(Dispatchers.IO) {
            val cleanDomain = domain.trim().trimEnd('.')
            if (cleanDomain.isEmpty() || !cleanDomain.contains('.')) {
                return@withContext "error: invalid domain '$domain'"
            }
            val resolver = resolverOverride ?: activeResolver(context)
                ?: return@withContext "unavailable: no active DNS resolver"

            val aRes = queryUdp(resolver, cleanDomain, TYPE_A)
            val aaaaRes = queryUdp(resolver, cleanDomain, TYPE_AAAA)
            val cnameRes = queryUdp(resolver, cleanDomain, TYPE_CNAME)
            val mxRes = queryUdp(resolver, cleanDomain, TYPE_MX)
            val txtRes = queryUdp(resolver, cleanDomain, TYPE_TXT)

            val wildcardLabel = "kael-${UUID.randomUUID().toString().take(8)}.$cleanDomain"
            val wildcardRes = queryUdp(resolver, wildcardLabel, TYPE_A)
            val hasWildcard = wildcardRes != null && wildcardRes.rcode == 0 && wildcardRes.answers.isNotEmpty()

            val adBit = aRes?.adFlag ?: aaaaRes?.adFlag ?: false
            val rtt = aRes?.rttMs ?: aaaaRes?.rttMs ?: -1L

            buildString {
                appendLine("resolver=$resolver rttMs=${if (rtt >= 0) rtt else "unavailable"} dnssecAD=$adBit wildcard=$hasWildcard")
                appendLine("A=${aRes?.answers?.filter { it.type == TYPE_A }?.joinToString(",") { it.value }.orEmpty().ifEmpty { "-" }}")
                appendLine("AAAA=${aaaaRes?.answers?.filter { it.type == TYPE_AAAA }?.joinToString(",") { it.value }.orEmpty().ifEmpty { "-" }}")
                appendLine("CNAME=${cnameRes?.answers?.filter { it.type == TYPE_CNAME }?.joinToString(" -> ") { it.value }.orEmpty().ifEmpty { "-" }}")
                appendLine("MX=${mxRes?.answers?.filter { it.type == TYPE_MX }?.joinToString(",") { it.value }.orEmpty().ifEmpty { "-" }}")
                appendLine("TXT=${txtRes?.answers?.filter { it.type == TYPE_TXT }?.joinToString(" | ") { it.value }.orEmpty().ifEmpty { "-" }}")
            }.trimEnd()
        }
    } ?: "TIMEOUT after ${OVERALL_TIMEOUT_MS}ms"

    internal fun buildQueryPacket(domain: String, qtype: Int, txId: Int = 0x4B41): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01)
        out.write(0x20)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x01)

        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            if (bytes.isEmpty() || bytes.size > 63) continue
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qtype ushr 8) and 0xFF)
        out.write(qtype and 0xFF)
        out.write(0x00); out.write(0x01)

        out.write(0x00)
        out.write(0x00); out.write(0x29)
        out.write(0x04); out.write(0xD0)
        out.write(0x00)
        out.write(0x00)
        out.write(0x80); out.write(0x00)
        out.write(0x00); out.write(0x00)
        return out.toByteArray()
    }

    internal fun parseResponsePacket(buf: ByteArray, length: Int, rttMs: Long): DnsWireResponse? {
        if (length < 12) return null
        val flags = ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)
        val rcode = flags and 0x0F
        val adFlag = (flags and 0x0020) != 0
        val qdCount = ((buf[4].toInt() and 0xFF) shl 8) or (buf[5].toInt() and 0xFF)
        val anCount = ((buf[6].toInt() and 0xFF) shl 8) or (buf[7].toInt() and 0xFF)

        var pos = 12
        repeat(qdCount) {
            pos = skipName(buf, pos, length) ?: return null
            pos += 4
            if (pos > length) return null
        }

        val answers = mutableListOf<DnsWireAnswer>()
        repeat(anCount) {
            pos = skipName(buf, pos, length) ?: return@repeat
            if (pos + 10 > length) return@repeat
            val rtype = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
            val ttl = ((buf[pos + 4].toLong() and 0xFF) shl 24) or
                ((buf[pos + 5].toLong() and 0xFF) shl 16) or
                ((buf[pos + 6].toLong() and 0xFF) shl 8) or
                (buf[pos + 7].toLong() and 0xFF)
            val rdlen = ((buf[pos + 8].toInt() and 0xFF) shl 8) or (buf[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdlen > length) return@repeat

            val value = when (rtype) {
                TYPE_A -> if (rdlen == 4) {
                    (0 until 4).joinToString(".") { (buf[pos + it].toInt() and 0xFF).toString() }
                } else null
                TYPE_AAAA -> if (rdlen == 16) {
                    runCatching { InetAddress.getByAddress(buf.copyOfRange(pos, pos + 16)).hostAddress }.getOrNull()
                } else null
                TYPE_CNAME -> readName(buf, pos, length)?.first
                TYPE_MX -> if (rdlen >= 3) {
                    val pref = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                    val host = readName(buf, pos + 2, length)?.first
                    host?.let { "$pref $it" }
                } else null
                TYPE_TXT -> {
                    val sb = StringBuilder()
                    var p = pos
                    val end = pos + rdlen
                    while (p < end) {
                        val segLen = buf[p].toInt() and 0xFF
                        p++
                        if (p + segLen > end) break
                        sb.append(String(buf, p, segLen, Charsets.UTF_8))
                        p += segLen
                    }
                    sb.toString()
                }
                else -> null
            }
            if (!value.isNullOrBlank()) {
                answers += DnsWireAnswer(rtype, value, ttl)
            }
            pos += rdlen
        }
        return DnsWireResponse(rcode, adFlag, answers, rttMs)
    }

    private fun skipName(buf: ByteArray, start: Int, limit: Int): Int? {
        var pos = start
        var steps = 0
        while (pos < limit && steps++ < 128) {
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if ((len and 0xC0) == 0xC0) return if (pos + 2 <= limit) pos + 2 else null
            pos += 1 + len
        }
        return null
    }

    private fun readName(buf: ByteArray, start: Int, limit: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var pos = start
        var jumped = false
        var endPos = start
        var steps = 0
        while (pos < limit && steps++ < 128) {
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endPos = pos + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= limit) return null
                val ptr = ((len and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                if (!jumped) endPos = pos + 2
                pos = ptr
                jumped = true
            } else {
                pos++
                if (pos + len > limit) return null
                labels += String(buf, pos, len, Charsets.US_ASCII)
                pos += len
            }
        }
        return labels.joinToString(".") to endPos
    }

    private fun queryUdp(resolverIp: String, domain: String, qtype: Int): DnsWireResponse? = runCatching {
        val query = buildQueryPacket(domain, qtype)
        val addr = InetAddress.getByName(resolverIp)
        DatagramSocket().use { sock ->
            sock.soTimeout = UDP_TIMEOUT_MS
            val t0 = System.nanoTime()
            sock.send(DatagramPacket(query, query.size, addr, 53))
            val rx = ByteArray(2048)
            val pkt = DatagramPacket(rx, rx.size)
            sock.receive(pkt)
            val rttMs = (System.nanoTime() - t0) / 1_000_000L
            parseResponsePacket(rx, pkt.length, rttMs)
        }
    }.getOrNull()
}

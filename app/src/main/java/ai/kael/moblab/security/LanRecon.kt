package ai.kael.moblab.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * Active local reconnaissance, unrooted.
 *
 * Nothing here needs privilege: a TCP connect scan is plain java.net.Socket.
 * Client isolation on the AP will legitimately hide hosts; an empty result is
 * not a bug.
 */
object LanRecon {

    private const val CONNECT_TIMEOUT_MS = 400
    private const val READ_TIMEOUT_MS = 800
    private const val BANNER_BYTES = 256
    private const val CONCURRENCY = 32
    private const val DEFAULT_OVERALL_TIMEOUT_MS = 180_000L
    const val MAX_PORTS = 4096

    private val LIMITER = Semaphore(CONCURRENCY)

    private val HTTP_PORTS = setOf(80, 81, 8000, 8008, 8080, 8081, 8888)
    private val TLS_PORTS = setOf(443, 8443, 993, 995, 5061, 32400)

    /** SMTP before FTP — "220 mail.x ESMTP" matches both patterns. */
    private val SERVICES = listOf(
        Regex("^220 .*(SMTP|mail)", RegexOption.IGNORE_CASE) to "smtp",
        Regex("^SSH-([\\d.]+)") to "ssh",
        Regex("^220[ -]") to "ftp",
        Regex("^\\+OK") to "pop3",
        Regex("^\\* OK") to "imap",
        Regex("^HTTP/[\\d.]+ \\d{3}") to "http",
        Regex("^RFB (\\d{3})") to "vnc"
    )

    /** Per-method permissive trust: LAN certs are self-signed by design. */
    private val LENIENT_TLS: SSLContext by lazy {
        SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }), SecureRandom())
        }
    }

    /** Deduplicated, ordered, capped port list. Accepts "22,80,8000-8100". */
    fun parsePorts(spec: String): List<Int> {
        val out = LinkedHashSet<Int>()
        for (raw in spec.split(',')) {
            val token = raw.trim()
            if (token.isEmpty()) continue
            val range = token.split('-')
            when {
                range.size == 2 -> {
                    val lo = range[0].trim().toIntOrNull() ?: continue
                    val hi = range[1].trim().toIntOrNull() ?: continue
                    if (lo !in 1..65535 || hi !in 1..65535) continue
                    for (p in minOf(lo, hi)..maxOf(lo, hi)) {
                        if (out.size >= MAX_PORTS) return out.toList()
                        out += p
                    }
                }
                else -> {
                    val p = token.toIntOrNull() ?: continue
                    if (p in 1..65535 && out.size < MAX_PORTS) out += p
                }
            }
        }
        return out.toList()
    }

    /**
     * Returns one line per open port: "host port open service banner".
     * Returns "TIMEOUT after Nms" if the overall budget expires first.
     */
    suspend fun scanPorts(
        host: String,
        ports: String = TOP_PORTS.joinToString(","),
        overallTimeoutMs: Long = DEFAULT_OVERALL_TIMEOUT_MS
    ): String = withTimeoutOrNull(overallTimeoutMs) {
        val portList = parsePorts(ports)
        if (portList.isEmpty()) return@withTimeoutOrNull "no valid ports in spec"
        coroutineScope {
            portList.map { port -> async(Dispatchers.IO) { probe(host, port) } }.awaitAll()
        }.filterNotNull().joinToString("\n").ifEmpty { "no open ports" }
    } ?: "TIMEOUT after ${overallTimeoutMs}ms"

    private suspend fun probe(host: String, port: Int): String? = LIMITER.withPermit {
        withTimeoutOrNull(CONNECT_TIMEOUT_MS + READ_TIMEOUT_MS + 400L) {
            var socket: Socket? = null
            try {
                socket = Socket()
                socket.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
                socket.soTimeout = READ_TIMEOUT_MS
                val banner = grabBanner(socket, host, port)
                val service = guessService(port, banner)
                "$host $port open $service ${clean(banner)}".trimEnd()
            } catch (_: Throwable) {
                null
            } finally {
                runCatching { socket?.close() }
            }
        }
    }

    private fun grabBanner(socket: Socket, host: String, port: Int): String {
        if (port in HTTP_PORTS) {
            runCatching {
                socket.getOutputStream().write("HEAD / HTTP/1.0\r\nHost: $host\r\n\r\n".toByteArray())
                socket.getOutputStream().flush()
            }
            return readSome(socket)
        }
        if (port in TLS_PORTS) {
            return runCatching {
                // 4th arg is autoClose=false; probe() closes the socket in finally.
                // Endpoint identification is unset on purpose: we report the mismatch
                // instead of failing the handshake on self-signed LAN certs.
                val tls = LENIENT_TLS.socketFactory
                    .createSocket(socket, host, port, false) as SSLSocket
                tls.soTimeout = READ_TIMEOUT_MS
                tls.startHandshake()
                val cert = tls.session.peerCertificates.firstOrNull() as? X509Certificate
                val out = cert?.let {
                    val sans = runCatching {
                        it.subjectAlternativeNames
                            ?.mapNotNull { san -> san.getOrNull(1) as? String }
                            ?.joinToString(",")
                            ?.ifEmpty { null }
                            ?: "-"
                    }.getOrDefault("-")
                    "TLS subj=${it.subjectX500Principal.name} issuer=${it.issuerX500Principal.name} san=$sans"
                } ?: "TLS"
                tls.close()
                out
            }.getOrElse { "tls-error" }
        }
        return readSome(socket)
    }

    private fun readSome(socket: Socket): String {
        val buf = ByteArray(BANNER_BYTES)
        val n = runCatching { socket.getInputStream().read(buf) }.getOrDefault(-1)
        return if (n > 0) String(buf, 0, n) else ""
    }

    internal fun guessService(port: Int, banner: String): String {
        for ((pattern, name) in SERVICES) if (pattern.containsMatchIn(banner)) return name
        return when (port) {
            22 -> "ssh"; 23 -> "telnet"; 53 -> "dns"
            80, 81, 8000, 8008, 8080, 8081, 8888 -> "http"
            443, 8443 -> "https"; 139, 445 -> "smb"; 3306 -> "mysql"; 5432 -> "postgres"
            6379 -> "redis"; 27017 -> "mongo"; 5900 -> "vnc"; 9100 -> "jetdirect"; 7547 -> "tr-069"
            else -> "unknown"
        }
    }

    private fun clean(banner: String) =
        banner.replace('\r', ' ').replace('\n', ' ').trim().take(BANNER_BYTES)

    /**
     * Host sweep. ICMP is unavailable unrooted, so this reads the neighbour
     * table and confirms each entry with a TCP probe.
     */
    suspend fun sweepHosts(context: Context, limit: Int = 254): String = withTimeoutOrNull(60_000) {
        val candidates = NeighbourTable.snapshot(limit).map { it.ip }
            .ifEmpty { listOfNotNull(gatewayOf(context)) }
        if (candidates.isEmpty()) return@withTimeoutOrNull "no hosts; neighbour table empty and no gateway"

        coroutineScope {
            candidates.map { ip -> async(Dispatchers.IO) { confirm(ip) } }.awaitAll()
        }.filterNotNull().joinToString("\n").ifEmpty { "neighbour table populated but no host answered" }
    } ?: "TIMEOUT during sweep"

    private suspend fun confirm(ip: String): String? {
        for (port in intArrayOf(443, 80, 22, 445)) {
            probe(ip, port) ?: continue
            return "$ip up"
        }
        return null
    }

    private fun gatewayOf(context: Context): String? = runCatching {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        cm.getLinkProperties(cm.activeNetwork)?.routes?.firstOrNull { it.isDefaultRoute }
            ?.gateway?.hostAddress
    }.getOrNull()

    /** Gateway, DNS servers and interface state, without scanning. */
    fun interfaceInventory(context: Context): String {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return "unavailable"
        val lp: LinkProperties = cm.getLinkProperties(cm.activeNetwork) ?: return "unavailable"
        return buildString {
            append("iface=").append(lp.interfaceName ?: "-").append('\n')
            append("gateway=").append(lp.routes.firstOrNull { it.isDefaultRoute }?.gateway?.hostAddress ?: "-").append('\n')
            append("dns=").append(lp.dnsServers.joinToString(",") { it.hostAddress ?: "-" })
        }
    }

    val TOP_PORTS = listOf(
        21, 22, 23, 53, 80, 81, 111, 135, 139, 443, 445, 515, 548, 554, 587,
        631, 873, 993, 995, 1080, 1433, 1521, 1723, 1883, 2049, 2375, 3000,
        3306, 3389, 5000, 5060, 5432, 5555, 5900, 6379, 7547, 8000, 8008,
        8080, 8081, 8443, 8888, 9000, 9090, 9100, 10000, 27017, 32400, 49152,
        62078
    )
}

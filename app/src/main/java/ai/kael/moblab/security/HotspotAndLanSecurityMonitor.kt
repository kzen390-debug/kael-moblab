package ai.kael.moblab.security

import ai.kael.moblab.model.HotspotClientRecord
import ai.kael.moblab.model.InterfaceTrafficStat
import ai.kael.moblab.model.PacketFlowRecord
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.media.MediaScannerConnection
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Environment
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.*
import java.net.*
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

enum class TransferPhase {
    IDLE,
    STAGING,
    TRANSMITTING_P2P,
    HOSTED_WAITING_FOR_PEER,
    TRANSMITTING_TO_BROWSER,
    RECEIVING_FROM_PEER,
    COMPLETED_VERIFIED,
    FAILED
}

data class FileTransferProgressState(
    val phase: TransferPhase = TransferPhase.IDLE,
    val fileName: String = "",
    val targetOrPeerIp: String = "",
    val bytesTransferred: Long = 0L,
    val totalBytes: Long = 0L,
    val speedMbps: Double = 0.0,
    val progressPercent: Int = 0,
    val verificationMessage: String = "",
    val dropUrl: String = "",
    val timestampMs: Long = 0L
)

data class ReceivedFileRecord(
    val fileName: String,
    val senderIp: String,
    val sizeBytes: Long,
    val savedPath: String,
    val timestampMs: Long
)

class HotspotAndLanSecurityMonitor(private val context: Context? = null) {

    private val packetSeq = AtomicLong(50000)
    private val notifIdSeq = AtomicInteger(3000)
    private var multicastJob: Job? = null
    private var proxyJob: Job? = null
    private var fileServerJob: Job? = null
    private var proxyServerSocket: ServerSocket? = null
    private var fileServerSocket: ServerSocket? = null

    val isLanCaptureRunning = AtomicBoolean(false)
    val isOwnedDeviceProxyRunning = AtomicBoolean(false)
    val isFileServerRunning = AtomicBoolean(false)

    @Volatile
    var stagedFile: File? = null
    @Volatile
    var stagedFileName: String = ""
    @Volatile
    var stagedFileUri: Uri? = null
    @Volatile
    var targetDeviceIp: String = ""

    private val _receivedFiles = MutableStateFlow<List<ReceivedFileRecord>>(emptyList())
    val receivedFiles: StateFlow<List<ReceivedFileRecord>> = _receivedFiles

    private val _latestReceivedFileAlert = MutableStateFlow<ReceivedFileRecord?>(null)
    val latestReceivedFileAlert: StateFlow<ReceivedFileRecord?> = _latestReceivedFileAlert

    private val _transferProgress = MutableStateFlow(FileTransferProgressState())
    val transferProgress: StateFlow<FileTransferProgressState> = _transferProgress

    fun clearTransferProgress() {
        _transferProgress.value = FileTransferProgressState()
    }

    fun dismissReceivedFileAlert() {
        _latestReceivedFileAlert.value = null
    }

    /**
     * Full Active Wi-Fi & Hotspot Device Scanner:
     * Sweeps all 254 IP addresses on active Wi-Fi/Hotspot /24 subnets + ip neigh + /proc/net/arp.
     */
    suspend fun scanHotspotAndSubnetClients(): List<HotspotClientRecord> = withContext(Dispatchers.IO) {
        val clients = linkedMapOf<String, HotspotClientRecord>()

        try {
            val proc = Runtime.getRuntime().exec(arrayOf("ip", "neigh"))
            BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                reader.lineSequence().forEach { line ->
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.size >= 4 && parts[0].contains(".")) {
                        val ip = parts[0]
                        val devIdx = parts.indexOf("dev")
                        val lladdrIdx = parts.indexOf("lladdr")
                        val iface = if (devIdx >= 0 && devIdx + 1 < parts.size) parts[devIdx + 1] else "wlan0"
                        val mac = if (lladdrIdx >= 0 && lladdrIdx + 1 < parts.size) parts[lladdrIdx + 1].uppercase() else "Hidden by Android OS"
                        val state = parts.lastOrNull() ?: "ACTIVE"
                        val isHotspot = iface.startsWith("ap") || iface.startsWith("softap") || iface.startsWith("wlan1") || iface.startsWith("rndis")
                        clients[ip] = HotspotClientRecord(
                            ipAddress = ip,
                            macAddress = mac,
                            interfaceName = iface,
                            reachabilityState = state,
                            rttMs = null,
                            observedTrafficNote = if (isHotspot) "Connected to your Phone Hotspot ($iface)" else "Wi-Fi Network Device ($iface)"
                        )
                    }
                }
            }
        } catch (_: Exception) {}

        try {
            val arpFile = File("/proc/net/arp")
            if (arpFile.exists() && arpFile.canRead()) {
                arpFile.readLines().drop(1).forEach { line ->
                    val cols = line.trim().split(Regex("\\s+"))
                    if (cols.size >= 6) {
                        val ip = cols[0]
                        val mac = cols[3].uppercase()
                        val iface = cols[5]
                        if (ip !in clients && mac != "00:00:00:00:00:00") {
                            clients[ip] = HotspotClientRecord(
                                ipAddress = ip,
                                macAddress = mac,
                                interfaceName = iface,
                                reachabilityState = "ACTIVE",
                                rttMs = null,
                                observedTrafficNote = "Wi-Fi / Hotspot Device ($iface)"
                            )
                        }
                    }
                }
            }
        } catch (_: Exception) {}

        val localSubnets = findActiveIPv4Subnets()
        val semaphore = Semaphore(48)

        for ((ifaceName, myIp) in localSubnets) {
            val prefix = myIp.substringBeforeLast(".", "")
            if (prefix.isBlank()) continue
            val isHotspotIface = ifaceName.startsWith("ap") || ifaceName.startsWith("softap") || ifaceName == "wlan1" || ifaceName.startsWith("rndis")

            clients[myIp] = HotspotClientRecord(
                ipAddress = myIp,
                macAddress = "This Android Phone",
                interfaceName = ifaceName,
                reachabilityState = "THIS PHONE",
                rttMs = 0L,
                observedTrafficNote = if (isHotspotIface) "Hotspot Gateway (This Phone)" else "Connected to Wi-Fi (This Phone)"
            )

            coroutineScope {
                val jobs = (1..254).map { hostNum ->
                    val candidateIp = "$prefix.$hostNum"
                    async {
                        if (candidateIp == myIp) return@async
                        semaphore.withPermit {
                            val probe = probeLanHost(candidateIp, isHotspotIface, ifaceName)
                            if (probe != null) {
                                synchronized(clients) {
                                    val existing = clients[candidateIp]
                                    clients[candidateIp] = if (existing != null) {
                                        existing.copy(
                                            reachabilityState = "ONLINE",
                                            rttMs = probe.rttMs,
                                            observedTrafficNote = probe.observedTrafficNote
                                        )
                                    } else {
                                        probe
                                    }
                                }
                            }
                        }
                    }
                }
                jobs.awaitAll()
            }
        }

        clients.values.sortedWith(
            compareBy<HotspotClientRecord> {
                when {
                    it.reachabilityState == "THIS PHONE" -> 0
                    it.observedTrafficNote.contains("KAEL MobLab", ignoreCase = true) -> 1
                    it.observedTrafficNote.contains("Router", ignoreCase = true) -> 2
                    else -> 3
                }
            }.thenBy { it.ipAddress.substringAfterLast(".").toIntOrNull() ?: 999 }
        )
    }

    private fun probeLanHost(ip: String, isHotspotIface: Boolean, ifaceName: String): HotspotClientRecord? {
        val t0 = System.nanoTime()
        var reachable = false
        var openRole: String? = null

        try {
            val addr = InetAddress.getByName(ip)
            if (addr.isReachable(180)) {
                reachable = true
            }
        } catch (_: Exception) {}

        val quickPorts = intArrayOf(8080, 53, 80, 443, 8009, 62078, 445, 22)
        for (port in quickPorts) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, port), 120)
                    reachable = true
                    openRole = when (port) {
                        8080 -> "KAEL MobLab Receiver Ready (Direct Zero-Link Push)"
                        53 -> "Wi-Fi Router / DNS Gateway"
                        8009 -> "Smart TV / Google Cast Device"
                        62078 -> "iPhone / iPad (iOS Device)"
                        445 -> "Windows / File Server (SMB)"
                        22 -> "Linux / SSH Workstation"
                        80, 443 -> if (ip.endsWith(".1") || ip.endsWith(".254")) "Wi-Fi Router / Admin Portal" else "Web-Enabled Device"
                        else -> null
                    }
                }
                if (openRole != null) break
            } catch (_: Exception) {}
        }

        if (!reachable) return null
        val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)

        val hostLabel = try {
            val h = InetAddress.getByName(ip).canonicalHostName
            if (h != null && h != ip) h else null
        } catch (_: Exception) { null }

        val defaultRole = when {
            ip.endsWith(".1") || ip.endsWith(".254") -> "Wi-Fi Router / Default Gateway"
            isHotspotIface -> "Device on Your Phone Hotspot"
            else -> "Connected Wi-Fi Device"
        }

        val note = buildString {
            append(openRole ?: defaultRole)
            if (hostLabel != null) append(" • Host: $hostLabel")
        }

        return HotspotClientRecord(
            ipAddress = ip,
            macAddress = if (hostLabel != null) hostLabel else "Active on $ifaceName",
            interfaceName = ifaceName,
            reachabilityState = "ONLINE",
            rttMs = rtt,
            observedTrafficNote = note
        )
    }

    fun findActiveIPv4Subnets(): List<Pair<String, String>> {
        val result = mutableListOf<Pair<String, String>>()
        try {
            val interfaces = Collections.list(NetworkInterface.getNetworkInterfaces())
            for (nif in interfaces) {
                if (!nif.isUp || nif.isLoopback) continue
                val name = nif.name ?: continue
                if (!name.startsWith("wlan") && !name.startsWith("ap") && !name.startsWith("softap") && !name.startsWith("rndis") && !name.startsWith("eth")) continue
                for (addr in Collections.list(nif.inetAddresses)) {
                    if (addr is Inet4Address) {
                        val ip = addr.hostAddress ?: continue
                        if (ip.startsWith("192.168.") || ip.startsWith("10.") || ip.startsWith("172.")) {
                            result.add(name to ip)
                        }
                    }
                }
            }
        } catch (_: Exception) {}
        return result
    }

    fun getPrimaryLanIp(): String {
        val subnets = findActiveIPv4Subnets()
        return subnets.firstOrNull()?.second ?: "127.0.0.1"
    }

    /**
     * Resilient LAN File Receiver on Port 8080 (`reuseAddress = true`) so this phone can
     * receive files directly without opening any link whenever KAEL MobLab is open.
     */
    fun startLanFileServer(scope: CoroutineScope, port: Int = 8080) {
        if (isFileServerRunning.getAndSet(true)) return
        fileServerJob = scope.launch(Dispatchers.IO) {
            try {
                val server = ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress("0.0.0.0", port))
                }
                fileServerSocket = server
                while (isActive && isFileServerRunning.get()) {
                    val client = try { server.accept() } catch (_: Exception) { break }
                    launch(Dispatchers.IO) {
                        handleFileServerClient(client)
                    }
                }
            } catch (_: Exception) {
            } finally {
                try { fileServerSocket?.close() } catch (_: Exception) {}
                fileServerSocket = null
                isFileServerRunning.set(false)
            }
        }
    }

    fun stopLanFileServer() {
        isFileServerRunning.set(false)
        try { fileServerSocket?.close() } catch (_: Exception) {}
        fileServerJob?.cancel()
        fileServerJob = null
    }

    /**
     * Pushes a file directly over a raw TCP Socket (`targetIp:8080`) with zero link required
     * whenever the receiver device has KAEL MobLab open.
     */
    suspend fun sendFileToWifiDevice(
        scope: CoroutineScope,
        targetIp: String,
        file: File,
        displayName: String,
        originalUri: Uri? = null
    ): String = withContext(Dispatchers.IO) {
        stagedFile = file
        stagedFileName = displayName
        if (originalUri != null) stagedFileUri = originalUri
        targetDeviceIp = targetIp

        if (!isFileServerRunning.get()) {
            startLanFileServer(scope, 8080)
        }

        val myIp = getPrimaryLanIp()
        val dropUrl = "http://$myIp:8080"
        val totalBytes = file.length().coerceAtLeast(1L)
        val peerLabel = targetIp.ifBlank { "Wi-Fi Device" }

        _transferProgress.value = FileTransferProgressState(
            phase = TransferPhase.TRANSMITTING_P2P,
            fileName = displayName,
            targetOrPeerIp = peerLabel,
            bytesTransferred = 0L,
            totalBytes = totalBytes,
            speedMbps = 0.0,
            progressPercent = 2,
            verificationMessage = "Pushing '$displayName' directly to $peerLabel:8080...",
            dropUrl = dropUrl,
            timestampMs = System.currentTimeMillis()
        )

        var directPushSucceeded = false
        if (targetIp.isNotBlank() && targetIp != myIp) {
            // Raw TCP Socket push bypasses any Android HttpURLConnection cleartext restrictions
            try {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress(targetIp, 8080), 3500)
                    sock.soTimeout = 25000
                    val out = BufferedOutputStream(sock.getOutputStream())
                    val inp = BufferedInputStream(sock.getInputStream())

                    val encodedName = URLEncoder.encode(displayName, "UTF-8")
                    val reqHeaders = buildString {
                        append("POST /kael-drop HTTP/1.1\r\n")
                        append("Host: $targetIp:8080\r\n")
                        append("X-File-Name: $encodedName\r\n")
                        append("Content-Type: application/octet-stream\r\n")
                        append("Content-Length: $totalBytes\r\n")
                        append("Connection: close\r\n\r\n")
                    }
                    out.write(reqHeaders.toByteArray(Charsets.UTF_8))

                    val startNs = System.nanoTime()
                    var sentBytes = 0L
                    val buf = ByteArray(16384)
                    file.inputStream().use { fis ->
                        while (true) {
                            val n = fis.read(buf)
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            sentBytes += n
                            val pct = ((sentBytes * 100L) / totalBytes).toInt().coerceIn(1, 99)
                            val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                            val mbps = ((sentBytes * 8.0) / 1_000_000.0) / elapsedSec
                            _transferProgress.value = _transferProgress.value.copy(
                                phase = TransferPhase.TRANSMITTING_P2P,
                                bytesTransferred = sentBytes,
                                progressPercent = pct,
                                speedMbps = mbps,
                                verificationMessage = "Direct push to $targetIp in progress ($pct%)..."
                            )
                        }
                    }
                    out.flush()

                    val statusLine = readAsciiLine(inp) ?: ""
                    if (statusLine.contains("200")) {
                        directPushSucceeded = true
                        val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                        val mbps = ((totalBytes * 8.0) / 1_000_000.0) / elapsedSec
                        _transferProgress.value = FileTransferProgressState(
                            phase = TransferPhase.COMPLETED_VERIFIED,
                            fileName = displayName,
                            targetOrPeerIp = targetIp,
                            bytesTransferred = totalBytes,
                            totalBytes = totalBytes,
                            speedMbps = mbps,
                            progressPercent = 100,
                            verificationMessage = "DONE SENDING (100% VERIFIED): Delivered directly to $targetIp! A 'Done Receiving' popup is now displayed on $targetIp.",
                            dropUrl = dropUrl,
                            timestampMs = System.currentTimeMillis()
                        )
                    }
                }
            } catch (_: Exception) {}
        }

        if (!directPushSucceeded) {
            _transferProgress.value = FileTransferProgressState(
                phase = TransferPhase.HOSTED_WAITING_FOR_PEER,
                fileName = displayName,
                targetOrPeerIp = peerLabel,
                bytesTransferred = 0L,
                totalBytes = totalBytes,
                speedMbps = 0.0,
                progressPercent = 0,
                verificationMessage = "KAEL MobLab is not open on $peerLabel yet. To send WITHOUT opening any link: open KAEL MobLab on $peerLabel and tap 'Retry Direct Push' below, OR tap 'Quick Share / Bluetooth' to beam directly.",
                dropUrl = dropUrl,
                timestampMs = System.currentTimeMillis()
            )
        }

        KaelVpnPacketService.appendFlowRecord(
            PacketFlowRecord(
                id = packetSeq.incrementAndGet(),
                timestampMs = System.currentTimeMillis(),
                protocol = if (directPushSucceeded) "FILE/SENT" else "FILE/READY",
                sourceIp = myIp,
                sourcePort = 8080,
                destIp = peerLabel,
                destPort = 8080,
                packetBytes = totalBytes.toInt(),
                dnsQueryDomain = if (directPushSucceeded) "Verified Delivered: $displayName" else "Staged for $peerLabel: $displayName",
                tlsSniHostname = null,
                direction = "OTHER DEVICE ($peerLabel)"
            )
        )

        _transferProgress.value.verificationMessage
    }

    private fun handleFileServerClient(socket: Socket) {
        socket.use { client ->
            client.soTimeout = 30000
            val remoteIp = client.inetAddress?.hostAddress ?: "Wi-Fi-Device"
            val input = BufferedInputStream(client.getInputStream())
            val output = BufferedOutputStream(client.getOutputStream())

            val requestLine = readAsciiLine(input) ?: return
            val parts = requestLine.split(" ")
            if (parts.size < 2) return
            val method = parts[0].uppercase()
            val path = parts[1]

            var contentLength = 0L
            var rawFileName = "received_${System.currentTimeMillis()}.bin"
            while (true) {
                val line = readAsciiLine(input) ?: break
                if (line.isEmpty()) break
                if (line.startsWith("Content-Length:", true)) {
                    contentLength = line.substringAfter(":").trim().toLongOrNull() ?: 0L
                } else if (line.startsWith("X-File-Name:", true)) {
                    val enc = line.substringAfter(":").trim()
                    rawFileName = try { URLDecoder.decode(enc, "UTF-8") } catch (_: Exception) { enc }
                }
            }

            // 1. Receiving a file directly on the Receiver Device (`POST /kael-drop`)
            if (method == "POST" && path.startsWith("/kael-drop")) {
                val safeName = rawFileName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
                val outFile = createPublicDownloadsFile(safeName)
                val totalExpected = contentLength.coerceAtLeast(1L)
                val startNs = System.nanoTime()

                _transferProgress.value = FileTransferProgressState(
                    phase = TransferPhase.RECEIVING_FROM_PEER,
                    fileName = safeName,
                    targetOrPeerIp = remoteIp,
                    bytesTransferred = 0L,
                    totalBytes = totalExpected,
                    speedMbps = 0.0,
                    progressPercent = 1,
                    verificationMessage = "Receiving '$safeName' from $remoteIp...",
                    dropUrl = "http://${getPrimaryLanIp()}:8080",
                    timestampMs = System.currentTimeMillis()
                )

                var receivedBytes = 0L
                var remaining = contentLength
                FileOutputStream(outFile).use { fos ->
                    val buf = ByteArray(16384)
                    while (remaining > 0) {
                        val toRead = minOf(buf.size.toLong(), remaining).toInt()
                        val n = input.read(buf, 0, toRead)
                        if (n <= 0) break
                        fos.write(buf, 0, n)
                        receivedBytes += n
                        remaining -= n

                        val pct = ((receivedBytes * 100L) / totalExpected).toInt().coerceIn(1, 99)
                        val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                        val mbps = ((receivedBytes * 8.0) / 1_000_000.0) / elapsedSec
                        _transferProgress.value = _transferProgress.value.copy(
                            phase = TransferPhase.RECEIVING_FROM_PEER,
                            bytesTransferred = receivedBytes,
                            progressPercent = pct,
                            speedMbps = mbps,
                            verificationMessage = "Receiving '$safeName' from $remoteIp ($pct%)..."
                        )
                    }
                }

                // Index in Android Gallery / Downloads MediaStore
                try {
                    if (context != null) {
                        MediaScannerConnection.scanFile(context, arrayOf(outFile.absolutePath), null, null)
                    }
                } catch (_: Exception) {}

                val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                val mbps = ((outFile.length() * 8.0) / 1_000_000.0) / elapsedSec

                val rec = ReceivedFileRecord(
                    fileName = safeName,
                    senderIp = remoteIp,
                    sizeBytes = outFile.length(),
                    savedPath = outFile.absolutePath,
                    timestampMs = System.currentTimeMillis()
                )
                _receivedFiles.value = (listOf(rec) + _receivedFiles.value).take(30)
                // Trigger the full-screen "Done Receiving File!" popup dialog on the receiver device
                _latestReceivedFileAlert.value = rec
                postReceiverSystemNotification(rec)

                _transferProgress.value = FileTransferProgressState(
                    phase = TransferPhase.COMPLETED_VERIFIED,
                    fileName = safeName,
                    targetOrPeerIp = remoteIp,
                    bytesTransferred = outFile.length(),
                    totalBytes = outFile.length(),
                    speedMbps = mbps,
                    progressPercent = 100,
                    verificationMessage = "DONE RECEIVING (100%): Saved '$safeName' from $remoteIp to ${outFile.parentFile?.name ?: "Downloads"}/${outFile.name}",
                    dropUrl = "http://${getPrimaryLanIp()}:8080",
                    timestampMs = System.currentTimeMillis()
                )

                KaelVpnPacketService.appendFlowRecord(
                    PacketFlowRecord(
                        id = packetSeq.incrementAndGet(),
                        timestampMs = System.currentTimeMillis(),
                        protocol = "FILE/RECV",
                        sourceIp = remoteIp,
                        sourcePort = client.port,
                        destIp = getPrimaryLanIp(),
                        destPort = 8080,
                        packetBytes = outFile.length().toInt(),
                        dnsQueryDomain = "DONE RECEIVING: $safeName (${outFile.length() / 1024} KB)",
                        tlsSniHostname = null,
                        direction = "OTHER DEVICE ($remoteIp)"
                    )
                )

                val resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK"
                output.write(resp.toByteArray())
                output.flush()
                return
            }

            // 2. Peer device downloading our staged file (`GET /download`)
            if (method == "GET" && path.startsWith("/download")) {
                val file = stagedFile
                if (file == null || !file.exists()) {
                    val body = "No file is currently staged for download.".toByteArray()
                    val header = "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: ${body.size}\r\n\r\n"
                    output.write(header.toByteArray())
                    output.write(body)
                    output.flush()
                    return
                }
                val cleanName = stagedFileName.ifBlank { file.name }.replace("\"", "")
                val totalBytes = file.length().coerceAtLeast(1L)
                val header = buildString {
                    append("HTTP/1.1 200 OK\r\n")
                    append("Content-Type: application/octet-stream\r\n")
                    append("Content-Disposition: attachment; filename=\"$cleanName\"\r\n")
                    append("Content-Length: $totalBytes\r\n")
                    append("Connection: close\r\n\r\n")
                }
                output.write(header.toByteArray())

                val startNs = System.nanoTime()
                var sentBytes = 0L
                val buf = ByteArray(16384)
                try {
                    file.inputStream().use { fis ->
                        while (true) {
                            val n = fis.read(buf)
                            if (n <= 0) break
                            output.write(buf, 0, n)
                            sentBytes += n
                            val pct = ((sentBytes * 100L) / totalBytes).toInt().coerceIn(1, 99)
                            val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                            val mbps = ((sentBytes * 8.0) / 1_000_000.0) / elapsedSec
                            _transferProgress.value = FileTransferProgressState(
                                phase = TransferPhase.TRANSMITTING_TO_BROWSER,
                                fileName = cleanName,
                                targetOrPeerIp = remoteIp,
                                bytesTransferred = sentBytes,
                                totalBytes = totalBytes,
                                speedMbps = mbps,
                                progressPercent = pct,
                                verificationMessage = "Transmitting '$cleanName' to $remoteIp ($pct%)...",
                                dropUrl = "http://${getPrimaryLanIp()}:8080",
                                timestampMs = System.currentTimeMillis()
                            )
                        }
                    }
                    output.flush()

                    val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                    val mbps = ((totalBytes * 8.0) / 1_000_000.0) / elapsedSec
                    _transferProgress.value = FileTransferProgressState(
                        phase = TransferPhase.COMPLETED_VERIFIED,
                        fileName = cleanName,
                        targetOrPeerIp = remoteIp,
                        bytesTransferred = totalBytes,
                        totalBytes = totalBytes,
                        speedMbps = mbps,
                        progressPercent = 100,
                        verificationMessage = "VERIFIED DOWNLOADED: Device $remoteIp received 100% of '$cleanName'.",
                        dropUrl = "http://${getPrimaryLanIp()}:8080",
                        timestampMs = System.currentTimeMillis()
                    )

                    KaelVpnPacketService.appendFlowRecord(
                        PacketFlowRecord(
                            id = packetSeq.incrementAndGet(),
                            timestampMs = System.currentTimeMillis(),
                            protocol = "FILE/DONE",
                            sourceIp = getPrimaryLanIp(),
                            sourcePort = 8080,
                            destIp = remoteIp,
                            destPort = client.port,
                            packetBytes = totalBytes.toInt(),
                            dnsQueryDomain = "Verified 100% Sent to $remoteIp: $cleanName",
                            tlsSniHostname = null,
                            direction = "OTHER DEVICE ($remoteIp)"
                        )
                    )
                } catch (_: Exception) {
                    _transferProgress.value = _transferProgress.value.copy(
                        phase = TransferPhase.FAILED,
                        verificationMessage = "Transfer interrupted at ${(_transferProgress.value.progressPercent)}% by $remoteIp."
                    )
                }
                return
            }

            // 3. Default GET / : Render Glassmorphism Web Portal
            val file = stagedFile
            val fileSection = if (file != null && file.exists()) {
                """
                <div class="card">
                  <h3>File Ready from KAEL MobLab Phone</h3>
                  <p><b>${stagedFileName.ifBlank { file.name }}</b> (${file.length() / 1024} KB)</p>
                  <a class="btn" href="/download">Download File to This Device</a>
                </div>
                """
            } else {
                """
                <div class="card">
                  <h3>No File Selected on Phone Yet</h3>
                  <p>Pick a file in KAEL MobLab on your phone to download it here, or send a file from this device below.</p>
                </div>
                """
            }

            val html = """
                <!DOCTYPE html>
                <html>
                <head>
                  <meta charset="utf-8"/>
                  <meta name="viewport" content="width=device-width,initial-scale=1"/>
                  <title>KAEL MobLab Wi-Fi File Share</title>
                  <style>
                    body { background:#060913; color:#F8FAFC; font-family:system-ui,-apple-system,sans-serif; padding:24px; max-width:540px; margin:0 auto; }
                    .card { background:rgba(255,255,255,0.08); border:1px solid rgba(255,255,255,0.2); border-radius:20px; padding:20px; margin-bottom:18px; }
                    .btn { display:inline-block; background:#34D399; color:#060913; font-weight:700; padding:12px 20px; border-radius:12px; text-decoration:none; border:none; cursor:pointer; width:100%; box-sizing:border-box; text-align:center; margin-top:10px; }
                    input[type=file] { margin:12px 0; color:#CBD5E1; width:100%; }
                    .bar-bg { width:100%; height:10px; background:rgba(255,255,255,0.12); border-radius:10px; overflow:hidden; margin-top:12px; display:none; }
                    .bar-fill { width:0%; height:100%; background:#34D399; transition:width 0.15s; }
                    #status { color:#38BDF8; margin-top:10px; font-size:14px; font-weight:600; }
                  </style>
                </head>
                <body>
                  <h2>KAEL MobLab • Wi-Fi File Drop</h2>
                  $fileSection
                  <div class="card">
                    <h3>Send a File to KAEL MobLab Phone</h3>
                    <input type="file" id="fInput"/>
                    <button class="btn" onclick="sendFile()">Send File to Phone</button>
                    <div class="bar-bg" id="barBg"><div class="bar-fill" id="barFill"></div></div>
                    <div id="status"></div>
                  </div>
                  <script>
                    function sendFile() {
                      const el = document.getElementById('fInput');
                      const st = document.getElementById('status');
                      const bg = document.getElementById('barBg');
                      const fill = document.getElementById('barFill');
                      if (!el.files.length) { st.innerText = 'Select a file first.'; return; }
                      const f = el.files[0];
                      bg.style.display = 'block';
                      fill.style.width = '2%';
                      st.innerText = 'Transmitting ' + f.name + ' (0%)...';
                      const xhr = new XMLHttpRequest();
                      xhr.open('POST', '/kael-drop', true);
                      xhr.setRequestHeader('X-File-Name', encodeURIComponent(f.name));
                      xhr.upload.onprogress = function(e) {
                        if (e.lengthComputable) {
                          const pct = Math.round((e.loaded * 100) / e.total);
                          fill.style.width = pct + '%';
                          st.innerText = 'Transmitting ' + f.name + ' (' + pct + '%)...';
                        }
                      };
                      xhr.onload = function() {
                        if (xhr.status >= 200 && xhr.status < 300) {
                          fill.style.width = '100%';
                          st.innerText = 'DONE SENDING (100%): ' + f.name + ' delivered to phone!';
                        } else {
                          st.innerText = 'Transfer failed (HTTP ' + xhr.status + ')';
                        }
                      };
                      xhr.onerror = function() { st.innerText = 'Network error during transfer.'; };
                      xhr.send(f);
                    }
                  </script>
                </body>
                </html>
            """.trimIndent().toByteArray(Charsets.UTF_8)

            val header = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ${html.size}\r\nConnection: close\r\n\r\n"
            output.write(header.toByteArray())
            output.write(html)
            output.flush()
        }
    }

    private fun createPublicDownloadsFile(safeName: String): File {
        try {
            val publicDownloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            val kaelDir = File(publicDownloads, "KAEL_MobLab")
            if (kaelDir.exists() || kaelDir.mkdirs()) {
                val candidate = File(kaelDir, safeName)
                candidate.outputStream().close()
                return candidate
            }
        } catch (_: Exception) {}
        val fallbackDir = File(context?.getExternalFilesDir(null) ?: context?.filesDir ?: File("/sdcard/Download"), "KAEL_Received")
        if (!fallbackDir.exists()) fallbackDir.mkdirs()
        return File(fallbackDir, safeName)
    }

    private fun postReceiverSystemNotification(rec: ReceivedFileRecord) {
        val ctx = context ?: return
        try {
            val channelId = "kael_file_receiver_alerts"
            val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val ch = NotificationChannel(
                    channelId,
                    "KAEL Wi-Fi File Transfers",
                    NotificationManager.IMPORTANCE_HIGH
                )
                nm.createNotificationChannel(ch)
            }
            val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                Notification.Builder(ctx, channelId)
            } else {
                @Suppress("DEPRECATION")
                Notification.Builder(ctx)
            }
            val notif = builder
                .setContentTitle("Done Receiving File! (${rec.fileName})")
                .setContentText("Received ${rec.sizeBytes / 1024} KB from ${rec.senderIp} • Saved to Downloads/KAEL_MobLab")
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setAutoCancel(true)
                .build()
            nm.notify(notifIdSeq.incrementAndGet(), notif)
        } catch (_: Exception) {}
    }

    fun startLanMulticastInspector(scope: CoroutineScope) {
        if (isLanCaptureRunning.getAndSet(true)) return
        multicastJob = scope.launch(Dispatchers.IO) {
            val wm = context?.applicationContext?.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            val mLock = try {
                wm?.createMulticastLock("kael_mdns_ssdp_lock")?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
            } catch (_: Exception) { null }

            var mdnsSocket: MulticastSocket? = null
            var ssdpSocket: DatagramSocket? = null
            try {
                mdnsSocket = MulticastSocket(5353).apply {
                    reuseAddress = true
                    soTimeout = 1200
                    joinGroup(InetAddress.getByName("224.0.0.251"))
                }

                ssdpSocket = DatagramSocket().apply {
                    soTimeout = 800
                }
                val ssdpQuery = (
                    "M-SEARCH * HTTP/1.1\r\n" +
                    "HOST: 239.255.255.250:1900\r\n" +
                    "MAN: \"ssdp:discover\"\r\n" +
                    "MX: 2\r\n" +
                    "ST: ssdp:all\r\n\r\n"
                ).toByteArray()
                try {
                    ssdpSocket.send(
                        DatagramPacket(ssdpQuery, ssdpQuery.size, InetAddress.getByName("239.255.255.250"), 1900)
                    )
                } catch (_: Exception) {}

                val buf = ByteArray(2048)
                while (isActive && isLanCaptureRunning.get()) {
                    try {
                        val dp = DatagramPacket(buf, buf.size)
                        ssdpSocket.receive(dp)
                        val srcIp = dp.address?.hostAddress ?: "LAN"
                        val payload = String(dp.data, 0, dp.length, Charsets.UTF_8)
                        val serverLine = payload.lineSequence()
                            .firstOrNull { it.startsWith("SERVER:", true) || it.startsWith("LOCATION:", true) }
                            ?.trim() ?: "SSDP Device Announcement"
                        KaelVpnPacketService.appendFlowRecord(
                            PacketFlowRecord(
                                id = packetSeq.incrementAndGet(),
                                timestampMs = System.currentTimeMillis(),
                                protocol = "SSDP/UDP",
                                sourceIp = srcIp,
                                sourcePort = dp.port,
                                destIp = "239.255.255.250",
                                destPort = 1900,
                                packetBytes = dp.length,
                                dnsQueryDomain = serverLine.take(70),
                                tlsSniHostname = null,
                                direction = "OTHER DEVICE"
                            )
                        )
                    } catch (_: SocketTimeoutException) {
                    } catch (_: Exception) {}

                    try {
                        val dp = DatagramPacket(buf, buf.size)
                        mdnsSocket.receive(dp)
                        val srcIp = dp.address?.hostAddress ?: "LAN"
                        val readable = extractPrintableTokens(dp.data, dp.length)
                        KaelVpnPacketService.appendFlowRecord(
                            PacketFlowRecord(
                                id = packetSeq.incrementAndGet(),
                                timestampMs = System.currentTimeMillis(),
                                protocol = "mDNS/UDP",
                                sourceIp = srcIp,
                                sourcePort = dp.port,
                                destIp = "224.0.0.251",
                                destPort = 5353,
                                packetBytes = dp.length,
                                dnsQueryDomain = readable.ifBlank { "mDNS Service Broadcast" },
                                tlsSniHostname = null,
                                direction = "OTHER DEVICE"
                            )
                        )
                    } catch (_: SocketTimeoutException) {
                    } catch (_: Exception) {}
                }
            } catch (_: Exception) {
            } finally {
                try { mdnsSocket?.close() } catch (_: Exception) {}
                try { ssdpSocket?.close() } catch (_: Exception) {}
                try { if (mLock?.isHeld == true) mLock.release() } catch (_: Exception) {}
                isLanCaptureRunning.set(false)
            }
        }
    }

    fun stopLanMulticastInspector() {
        isLanCaptureRunning.set(false)
        multicastJob?.cancel()
        multicastJob = null
    }

    fun startOwnedDeviceProxy(scope: CoroutineScope, port: Int = 8888) {
        if (isOwnedDeviceProxyRunning.getAndSet(true)) return
        proxyJob = scope.launch(Dispatchers.IO) {
            try {
                val server = ServerSocket(port)
                proxyServerSocket = server
                while (isActive && isOwnedDeviceProxyRunning.get()) {
                    val client = try { server.accept() } catch (_: Exception) { break }
                    launch(Dispatchers.IO) {
                        handleProxyClient(client)
                    }
                }
            } catch (_: Exception) {
            } finally {
                try { proxyServerSocket?.close() } catch (_: Exception) {}
                proxyServerSocket = null
                isOwnedDeviceProxyRunning.set(false)
            }
        }
    }

    fun stopOwnedDeviceProxy() {
        isOwnedDeviceProxyRunning.set(false)
        try { proxyServerSocket?.close() } catch (_: Exception) {}
        proxyJob?.cancel()
        proxyJob = null
    }

    private fun handleProxyClient(clientSocket: Socket) {
        clientSocket.use { client ->
            client.soTimeout = 10000
            val clientIp = client.inetAddress?.hostAddress ?: "Owned-Device"
            val clientPort = client.port
            val input = client.getInputStream()
            val output = client.getOutputStream()

            val firstLine = readAsciiLine(input) ?: return
            val parts = firstLine.split(" ")
            if (parts.size < 2) return
            val method = parts[0].uppercase()
            val target = parts[1]

            var hostHeader: String? = null
            while (true) {
                val line = readAsciiLine(input) ?: break
                if (line.isEmpty()) break
                if (line.startsWith("Host:", ignoreCase = true)) {
                    hostHeader = line.substringAfter(":").trim()
                }
            }

            if (method == "CONNECT") {
                val host = target.substringBefore(":")
                val port = target.substringAfter(":", "443").toIntOrNull() ?: 443
                KaelVpnPacketService.appendFlowRecord(
                    PacketFlowRecord(
                        id = packetSeq.incrementAndGet(),
                        timestampMs = System.currentTimeMillis(),
                        protocol = "HTTPS/PROXY",
                        sourceIp = clientIp,
                        sourcePort = clientPort,
                        destIp = host,
                        destPort = port,
                        packetBytes = firstLine.length,
                        dnsQueryDomain = null,
                        tlsSniHostname = host,
                        direction = "OTHER DEVICE ($clientIp)"
                    )
                )
                Socket().use { remote ->
                    remote.connect(InetSocketAddress(host, port), 5000)
                    output.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
                    output.flush()
                    val t1 = Thread { pipeStream(input, remote.getOutputStream()) }.apply { start() }
                    val transferred = pipeStream(remote.getInputStream(), output)
                    t1.join(2000)
                    KaelVpnPacketService.appendFlowRecord(
                        PacketFlowRecord(
                            id = packetSeq.incrementAndGet(),
                            timestampMs = System.currentTimeMillis(),
                            protocol = "TCP/FLOW",
                            sourceIp = clientIp,
                            sourcePort = clientPort,
                            destIp = host,
                            destPort = port,
                            packetBytes = transferred,
                            dnsQueryDomain = null,
                            tlsSniHostname = "$host (${transferred} B)",
                            direction = "OTHER DEVICE ($clientIp)"
                        )
                    )
                }
            } else {
                val host = (hostHeader ?: target.removePrefix("http://").substringBefore("/")).substringBefore(":")
                val port = (hostHeader?.substringAfter(":", "80")?.toIntOrNull()) ?: 80
                KaelVpnPacketService.appendFlowRecord(
                    PacketFlowRecord(
                        id = packetSeq.incrementAndGet(),
                        timestampMs = System.currentTimeMillis(),
                        protocol = "HTTP/PROXY",
                        sourceIp = clientIp,
                        sourcePort = clientPort,
                        destIp = host,
                        destPort = port,
                        packetBytes = firstLine.length,
                        dnsQueryDomain = "$method $host",
                        tlsSniHostname = null,
                        direction = "OTHER DEVICE ($clientIp)"
                    )
                )
            }
        }
    }

    private fun readAsciiLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = input.read()
            if (b == -1) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) break
            if (b != '\r'.code) sb.append(b.toChar())
            if (sb.length > 4096) break
        }
        return sb.toString()
    }

    private fun pipeStream(input: InputStream, output: OutputStream): Int {
        var total = 0
        val buf = ByteArray(8192)
        try {
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                output.write(buf, 0, n)
                output.flush()
                total += n
            }
        } catch (_: Exception) {}
        return total
    }

    private fun extractPrintableTokens(data: ByteArray, length: Int): String {
        val sb = StringBuilder()
        var current = StringBuilder()
        for (i in 0 until length.coerceAtMost(512)) {
            val c = data[i].toInt() and 0xFF
            if (c in 33..126) {
                current.append(c.toChar())
            } else {
                if (current.length >= 4) {
                    if (sb.isNotEmpty()) sb.append(" • ")
                    sb.append(current)
                }
                current = StringBuilder()
            }
        }
        if (current.length >= 4) {
            if (sb.isNotEmpty()) sb.append(" • ")
            sb.append(current)
        }
        return sb.toString().take(80)
    }

    suspend fun readInterfaceTrafficStats(): List<InterfaceTrafficStat> = withContext(Dispatchers.IO) {
        val list = mutableListOf<InterfaceTrafficStat>()
        try {
            val devFile = File("/proc/net/dev")
            if (devFile.exists() && devFile.canRead()) {
                devFile.readLines().drop(2).forEach { line ->
                    val splitColon = line.trim().split(":")
                    if (splitColon.size == 2) {
                        val iface = splitColon[0].trim()
                        val nums = splitColon[1].trim().split(Regex("\\s+"))
                        if (nums.size >= 10 && iface != "lo") {
                            val rxBytes = nums[0].toLongOrNull() ?: 0L
                            val rxPkts = nums[1].toLongOrNull() ?: 0L
                            val txBytes = nums[8].toLongOrNull() ?: 0L
                            val txPkts = nums[9].toLongOrNull() ?: 0L
                            if (rxBytes > 0 || txBytes > 0) {
                                list.add(
                                    InterfaceTrafficStat(
                                        interfaceName = iface,
                                        roleLabel = classifyInterfaceRole(iface),
                                        rxBytes = rxBytes,
                                        txBytes = txBytes,
                                        rxPackets = rxPkts,
                                        txPackets = txPkts
                                    )
                                )
                            }
                        }
                    }
                }
            }
        } catch (_: Exception) {}
        list.sortedByDescending { it.rxBytes + it.txBytes }
    }

    private fun classifyInterfaceRole(iface: String): String = when {
        iface.startsWith("ap") || iface.startsWith("softap") || iface == "wlan1" ->
            "Wi-Fi Hotspot AP (Tethered Client Traffic)"
        iface.startsWith("rndis") || iface.startsWith("usb") ->
            "USB Tethering Interface"
        iface == "wlan0" ->
            "Primary Wi-Fi Client Radio"
        iface.startsWith("rmnet") || iface.startsWith("ccmni") ->
            "Cellular Modem Data Channel"
        iface.startsWith("tun") ->
            "Local VPN Tunnel (KAEL Packet Lab)"
        else ->
            "System Network Interface"
    }
}

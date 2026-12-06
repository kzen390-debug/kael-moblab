package ai.kael.moblab.security

import ai.kael.moblab.model.HotspotClientRecord
import ai.kael.moblab.model.InterfaceTrafficStat
import ai.kael.moblab.model.PacketFlowRecord
import android.content.Context
import android.net.wifi.WifiManager
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.BufferedReader
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.*
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class HotspotAndLanSecurityMonitor(private val context: Context? = null) {

    private val packetSeq = AtomicLong(50000)
    private var multicastJob: Job? = null
    private var proxyJob: Job? = null
    private var proxyServerSocket: ServerSocket? = null
    val isLanCaptureRunning = AtomicBoolean(false)
    val isOwnedDeviceProxyRunning = AtomicBoolean(false)

    /**
     * Full Active Wi-Fi & Hotspot Device Scanner:
     * 1. Reads kernel neighbor table (`ip neigh` and `/proc/net/arp`).
     * 2. Detects active Wi-Fi and Hotspot `/24` subnets from `NetworkInterface`.
     * 3. Runs a fast concurrent 254-host sweep across the active `/24` subnet using ICMP + TCP port probes
     *    (80, 443, 53, 8009 Cast, 62078 Apple, 445 SMB, 22 SSH) to discover every connected Wi-Fi device
     *    even on Android 11+ where `/proc/net/arp` is restricted.
     */
    suspend fun scanHotspotAndSubnetClients(): List<HotspotClientRecord> = withContext(Dispatchers.IO) {
        val clients = linkedMapOf<String, HotspotClientRecord>()

        // 1. Query `ip neigh`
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

        // 2. Query `/proc/net/arp` when available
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

        // 3. Active /24 Subnet Sweep for all local Wi-Fi & Hotspot interfaces
        val localSubnets = findActiveIPv4Subnets()
        val semaphore = Semaphore(48)

        for ((ifaceName, myIp) in localSubnets) {
            val prefix = myIp.substringBeforeLast(".", "")
            if (prefix.isBlank()) continue
            val isHotspotIface = ifaceName.startsWith("ap") || ifaceName.startsWith("softap") || ifaceName == "wlan1" || ifaceName.startsWith("rndis")

            // Add this phone itself first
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
                    it.observedTrafficNote.contains("Router", ignoreCase = true) -> 1
                    else -> 2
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

        val quickPorts = intArrayOf(53, 80, 443, 8009, 62078, 445, 22)
        for (port in quickPorts) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, port), 110)
                    reachable = true
                    openRole = when (port) {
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

    /**
     * Captures live LAN Multicast & Broadcast packets (mDNS UDP 5353 & SSDP UDP 1900)
     * transmitted by OTHER devices connected to the same Wi-Fi or Hotspot.
     */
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
                // 1. mDNS Multicast Socket (224.0.0.251:5353)
                mdnsSocket = MulticastSocket(5353).apply {
                    reuseAddress = true
                    soTimeout = 1200
                    joinGroup(InetAddress.getByName("224.0.0.251"))
                }

                // 2. Send an SSDP M-SEARCH discovery query so Wi-Fi devices announce themselves immediately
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
                    // Read SSDP replies from other devices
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

                    // Read mDNS broadcast packets from other devices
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

    /**
     * Opt-In Owned-Device Diagnostic Proxy (Port 8888):
     * When enabled, any other device owned by the user (on Hotspot or Wi-Fi) can set its
     * Wi-Fi Proxy to `<this-phone-ip>:8888`. All HTTP/HTTPS traffic from that owned device
     * routes through this phone and logs live packet headers, domain names, and byte counts.
     */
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

            // Consume headers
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

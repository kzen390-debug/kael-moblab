package ai.kael.moblab.security

import ai.kael.moblab.model.HotspotClientRecord
import ai.kael.moblab.model.HotspotInterfaceStatus
import ai.kael.moblab.model.InterfaceTrafficStat
import android.net.TrafficStats
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

class HotspotAndLanSecurityMonitor {

    private data class ActiveSubnet(
        val interfaceName: String,
        val localIp: String,
        val subnetPrefix: String,
        val isHotspot: Boolean
    )

    private fun isHotspotInterfaceName(name: String): Boolean {
        val n = name.lowercase()
        return n.startsWith("ap") ||
            n.startsWith("softap") ||
            n.startsWith("swlan") ||
            n == "wlan1" ||
            n == "wlan2" ||
            n.startsWith("rndis") ||
            n.startsWith("usb") ||
            n.startsWith("bt-pan")
    }

    private fun isPrivateIpv4(ip: String): Boolean {
        return ip.startsWith("192.168.") ||
            ip.startsWith("10.") ||
            (ip.startsWith("172.") && (ip.split(".").getOrNull(1)?.toIntOrNull() in 16..31))
    }

    private fun discoverActiveSubnets(): List<ActiveSubnet> {
        val subnets = mutableListOf<ActiveSubnet>()
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return emptyList()
            while (interfaces.hasMoreElements()) {
                val nif = interfaces.nextElement()
                if (!nif.isUp || nif.isLoopback) continue
                val name = nif.name ?: continue
                if (name.startsWith("tun") || name.startsWith("rmnet") || name.startsWith("ccmni") || name.startsWith("dummy")) {
                    continue
                }
                val isHotspot = isHotspotInterfaceName(name)
                val isWifiClient = name.lowercase() == "wlan0"
                if (!isHotspot && !isWifiClient) continue

                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        val ip = addr.hostAddress ?: continue
                        if (isPrivateIpv4(ip)) {
                            val parts = ip.split(".")
                            if (parts.size == 4) {
                                val prefix = "${parts[0]}.${parts[1]}.${parts[2]}"
                                subnets.add(ActiveSubnet(name, ip, prefix, isHotspot))
                            }
                        }
                    }
                }
            }
        } catch (_: Exception) {}
        return subnets.sortedByDescending { it.isHotspot }
    }

    /**
     * Detects whether the phone's Wi-Fi Hotspot / Tethering interface is currently UP on Android 11-15
     * using Java NetworkInterface enumeration (which works without root or SELinux ARP access).
     */
    suspend fun detectHotspotStatus(): HotspotInterfaceStatus = withContext(Dispatchers.IO) {
        val subnets = discoverActiveSubnets()
        val hotspotSubnets = subnets.filter { it.isHotspot }
        val primary = hotspotSubnets.firstOrNull() ?: subnets.firstOrNull()
        HotspotInterfaceStatus(
            isHotspotActive = hotspotSubnets.isNotEmpty(),
            activeHotspotInterfaces = hotspotSubnets.map { it.interfaceName }.distinct(),
            hotspotGatewayIp = hotspotSubnets.firstOrNull()?.localIp,
            activeLanSubnetPrefix = primary?.subnetPrefix,
            detectionMethod = if (hotspotSubnets.isNotEmpty()) {
                "Detected via active network interface (${hotspotSubnets.joinToString { it.interfaceName }})"
            } else if (primary != null) {
                "Local Wi-Fi subnet (${primary.interfaceName}: ${primary.subnetPrefix}.0/24)"
            } else {
                "No active Hotspot or Wi-Fi LAN interface detected"
            }
        )
    }

    /**
     * Discovers devices connected to the phone's Hotspot or local Wi-Fi subnet.
     * Uses `ip neigh` and `/proc/net/arp` when readable, and automatically falls back
     * to a fast bounded parallel subnet reachability check on Android 11-15 where SELinux restricts ARP.
     */
    suspend fun scanHotspotAndSubnetClients(): List<HotspotClientRecord> = withContext(Dispatchers.IO) {
        val clients = linkedMapOf<String, HotspotClientRecord>()
        val activeSubnets = discoverActiveSubnets()
        val ownIps = activeSubnets.map { it.localIp }.toSet()

        // 1. Query `ip neigh` via OS tool (works on older Android / permissive builds)
        try {
            val proc = Runtime.getRuntime().exec(arrayOf("ip", "neigh"))
            BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                reader.lineSequence().forEach { line ->
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.size >= 4) {
                        val ip = parts[0]
                        if (ip.contains(":") || ip in ownIps) return@forEach
                        val devIdx = parts.indexOf("dev")
                        val lladdrIdx = parts.indexOf("lladdr")
                        val iface = if (devIdx >= 0 && devIdx + 1 < parts.size) parts[devIdx + 1] else "unknown"
                        val mac = if (lladdrIdx >= 0 && lladdrIdx + 1 < parts.size) parts[lladdrIdx + 1] else "Hidden by Android 11+ privacy"
                        val state = parts.lastOrNull() ?: "OBSERVED"
                        val isHotspotIface = isHotspotInterfaceName(iface)
                        clients[ip] = HotspotClientRecord(
                            ipAddress = ip,
                            macAddress = mac,
                            interfaceName = iface,
                            reachabilityState = state,
                            rttMs = null,
                            observedTrafficNote = if (isHotspotIface) {
                                "Connected to phone Hotspot ($iface)"
                            } else {
                                "Device on local Wi-Fi subnet ($iface)"
                            }
                        )
                    }
                }
            }
        } catch (_: Exception) {}

        // 2. Fallback to /proc/net/arp when readable
        try {
            val arpFile = File("/proc/net/arp")
            if (arpFile.exists() && arpFile.canRead()) {
                arpFile.readLines().drop(1).forEach { line ->
                    val cols = line.trim().split(Regex("\\s+"))
                    if (cols.size >= 6) {
                        val ip = cols[0]
                        val mac = cols[3]
                        val iface = cols[5]
                        if (ip !in clients && ip !in ownIps && mac != "00:00:00:00:00:00") {
                            clients[ip] = HotspotClientRecord(
                                ipAddress = ip,
                                macAddress = mac,
                                interfaceName = iface,
                                reachabilityState = "ARP_CACHE",
                                rttMs = null,
                                observedTrafficNote = if (isHotspotInterfaceName(iface)) {
                                    "Connected to phone Hotspot ($iface)"
                                } else {
                                    "Device in local ARP table ($iface)"
                                }
                            )
                        }
                    }
                }
            }
        } catch (_: Exception) {}

        // 3. Android 11-15 fallback: fast bounded parallel reachability sweep on active Hotspot / Wi-Fi /24 subnet
        val targetSubnets = activeSubnets.take(2)
        if (targetSubnets.isNotEmpty()) {
            coroutineScope {
                for (subnet in targetSubnets) {
                    val hostOctets = (1..254).map { "${subnet.subnetPrefix}.$it" }
                        .filter { it !in ownIps && it !in clients }

                    hostOctets.chunked(32).forEach { batch ->
                        val discovered = batch.map { candidateIp ->
                            async(Dispatchers.IO) {
                                try {
                                    val addr = InetAddress.getByName(candidateIp)
                                    val t0 = System.nanoTime()
                                    val reachable = addr.isReachable(280)
                                    if (reachable) {
                                        val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                                        val host = try {
                                            addr.canonicalHostName.takeIf { it != candidateIp }
                                        } catch (_: Exception) {
                                            null
                                        }
                                        HotspotClientRecord(
                                            ipAddress = candidateIp,
                                            macAddress = "Hidden by Android 11+ privacy",
                                            interfaceName = subnet.interfaceName,
                                            reachabilityState = "REACHABLE",
                                            rttMs = rtt,
                                            observedTrafficNote = if (subnet.isHotspot) {
                                                "Connected to phone Hotspot (${subnet.interfaceName})"
                                            } else {
                                                "Active device on local Wi-Fi (${subnet.interfaceName})"
                                            },
                                            hostname = host
                                        )
                                    } else {
                                        null
                                    }
                                } catch (_: Exception) {
                                    null
                                }
                            }
                        }.awaitAll().filterNotNull()

                        discovered.forEach { rec ->
                            clients[rec.ipAddress] = rec
                        }
                    }
                }
            }
        }

        // 4. Measure RTT & resolve hostname for any ARP/neigh entries that didn't have RTT yet
        clients.values.map { item ->
            if (item.rttMs != null) {
                item
            } else {
                val (rtt, host) = try {
                    val addr = InetAddress.getByName(item.ipAddress)
                    val t0 = System.nanoTime()
                    val reachable = addr.isReachable(350)
                    val elapsed = if (reachable) ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L) else null
                    val h = try {
                        addr.canonicalHostName.takeIf { it != item.ipAddress }
                    } catch (_: Exception) {
                        null
                    }
                    elapsed to h
                } catch (_: Exception) {
                    null to null
                }
                item.copy(rttMs = rtt, hostname = item.hostname ?: host)
            }
        }.sortedWith(compareByDescending<HotspotClientRecord> { isHotspotInterfaceName(it.interfaceName) }.thenBy { it.ipAddress })
    }

    /**
     * Reads per-interface RX/TX byte and packet counters from `/proc/net/dev`,
     * falling back to Android TrafficStats on Android 11-15 where `/proc/net/dev` is restricted.
     */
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

        // Fallback to Android TrafficStats when /proc/net/dev is blocked by SELinux
        if (list.isEmpty()) {
            try {
                val mobRx = TrafficStats.getMobileRxBytes().coerceAtLeast(0L)
                val mobTx = TrafficStats.getMobileTxBytes().coerceAtLeast(0L)
                val mobRxPkts = TrafficStats.getMobileRxPackets().coerceAtLeast(0L)
                val mobTxPkts = TrafficStats.getMobileTxPackets().coerceAtLeast(0L)
                val totRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                val totTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                val totRxPkts = TrafficStats.getTotalRxPackets().coerceAtLeast(0L)
                val totTxPkts = TrafficStats.getTotalTxPackets().coerceAtLeast(0L)

                if (mobRx > 0 || mobTx > 0) {
                    list.add(
                        InterfaceTrafficStat(
                            interfaceName = "mobile",
                            roleLabel = "Mobile Data (SIM)",
                            rxBytes = mobRx,
                            txBytes = mobTx,
                            rxPackets = mobRxPkts,
                            txPackets = mobTxPkts
                        )
                    )
                }
                val wifiRx = (totRx - mobRx).coerceAtLeast(0L)
                val wifiTx = (totTx - mobTx).coerceAtLeast(0L)
                val wifiRxPkts = (totRxPkts - mobRxPkts).coerceAtLeast(0L)
                val wifiTxPkts = (totTxPkts - mobTxPkts).coerceAtLeast(0L)
                if (wifiRx > 0 || wifiTx > 0) {
                    list.add(
                        InterfaceTrafficStat(
                            interfaceName = "wifi/local",
                            roleLabel = "Wi-Fi & Local Interfaces",
                            rxBytes = wifiRx,
                            txBytes = wifiTx,
                            rxPackets = wifiRxPkts,
                            txPackets = wifiTxPkts
                        )
                    )
                }
            } catch (_: Exception) {}
        }

        list.sortedByDescending { it.rxBytes + it.txBytes }
    }

    private fun classifyInterfaceRole(iface: String): String = when {
        iface.startsWith("ap") || iface.startsWith("softap") || iface.startsWith("swlan") || iface == "wlan1" || iface == "wlan2" ->
            "Wi-Fi Hotspot AP"
        iface.startsWith("rndis") || iface.startsWith("usb") ->
            "USB Tethering Interface"
        iface == "wlan0" ->
            "Primary Wi-Fi Radio"
        iface.startsWith("rmnet") || iface.startsWith("ccmni") ->
            "Cellular Modem Data"
        iface.startsWith("tun") ->
            "Local VPN Tunnel (KAEL)"
        else ->
            "System Network Interface"
    }
}

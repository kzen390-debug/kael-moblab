package ai.kael.moblab.security

import ai.kael.moblab.model.HotspotClientRecord
import ai.kael.moblab.model.InterfaceTrafficStat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress

class HotspotAndLanSecurityMonitor {

    /**
     * Reads connected hotspot / local subnet neighbors from `ip neigh` and `/proc/net/arp`,
     * and measures reachability RTT on user-authorized local interfaces (e.g. ap0, wlan1, wlan0, rndis0).
     */
    suspend fun scanHotspotAndSubnetClients(): List<HotspotClientRecord> = withContext(Dispatchers.IO) {
        val clients = linkedMapOf<String, HotspotClientRecord>()

        // 1. Query `ip neigh` via OS tool
        try {
            val proc = Runtime.getRuntime().exec(arrayOf("ip", "neigh"))
            BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                reader.lineSequence().forEach { line ->
                    // Format: 192.168.43.105 dev ap0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.size >= 4) {
                        val ip = parts[0]
                        val devIdx = parts.indexOf("dev")
                        val lladdrIdx = parts.indexOf("lladdr")
                        val iface = if (devIdx >= 0 && devIdx + 1 < parts.size) parts[devIdx + 1] else "unknown"
                        val mac = if (lladdrIdx >= 0 && lladdrIdx + 1 < parts.size) parts[lladdrIdx + 1] else "Restricted by Android 11+ SELinux"
                        val state = parts.lastOrNull() ?: "OBSERVED"
                        val isHotspotIface = iface.startsWith("ap") || iface.startsWith("softap") || iface.startsWith("wlan1") || iface.startsWith("rndis")
                        clients[ip] = HotspotClientRecord(
                            ipAddress = ip,
                            macAddress = mac,
                            interfaceName = iface,
                            reachabilityState = state,
                            rttMs = null,
                            observedTrafficNote = if (isHotspotIface) {
                                "Connected to phone Hotspot interface ($iface)"
                            } else {
                                "Neighbor on local Wi-Fi subnet ($iface)"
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
                        if (ip !in clients && mac != "00:00:00:00:00:00") {
                            clients[ip] = HotspotClientRecord(
                                ipAddress = ip,
                                macAddress = mac,
                                interfaceName = iface,
                                reachabilityState = "ARP_CACHE",
                                rttMs = null,
                                observedTrafficNote = "Entry in /proc/net/arp ($iface)"
                            )
                        }
                    }
                }
            }
        } catch (_: Exception) {}

        // 3. Measure quick ICMP/TCP echo reachability on discovered neighbors
        clients.values.map { item ->
            val rtt = try {
                val t0 = System.nanoTime()
                val reachable = InetAddress.getByName(item.ipAddress).isReachable(350)
                if (reachable) (System.nanoTime() - t0) / 1_000_000L else null
            } catch (_: Exception) {
                null
            }
            item.copy(rttMs = rtt)
        }
    }

    /**
     * Reads per-interface RX/TX byte and packet counters from `/proc/net/dev`
     * so the user can monitor total traffic flowing through Hotspot (`ap0`/`wlan1`/`rndis0`),
     * Wi-Fi (`wlan0`), Cellular (`rmnet_data*`), and VPN (`tun0`).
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

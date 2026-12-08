package ai.kael.moblab.security

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.TimeUnit

data class Neighbour(
    val ip: String,
    val mac: String?,
    val interfaceName: String = "wlan0",
    val state: String = "ACTIVE"
)

/**
 * Neighbour discovery across both Android sources.
 *
 * /proc/net/arp is EACCES on API 29+; `ip neigh` is the working path.
 * Columns: [0] IP  [1] HW type  [2] Flags  [3] HW address  [4] Mask  [5] Device
 */
object NeighbourTable {

    private val IPV4 = Regex("\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}")
    private val MAC = Regex("([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
    private val BOGUS = setOf("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")

    suspend fun snapshot(limit: Int = 254): List<Neighbour> = withContext(Dispatchers.IO) {
        val merged = LinkedHashMap<String, Neighbour>()
        for (n in fromProc() + fromIpNeigh()) {
            // Enrich an existing MAC-less entry even at the cap.
            if (n.ip !in merged && merged.size >= limit) break
            val existing = merged[n.ip]
            merged[n.ip] = if (existing?.mac == null) n else existing
        }
        merged.values.toList()
    }

    internal fun parseProcLines(lines: List<String>): List<Neighbour> =
        lines.drop(1).mapNotNull { line ->
            val f = line.trim().split(Regex("\\s+"))
            val ip = f.getOrNull(0)?.takeIf { it.matches(IPV4) } ?: return@mapNotNull null
            if (f.getOrNull(2) == "0x0") return@mapNotNull null // incomplete entry
            val mac = f.getOrNull(3)?.lowercase()?.takeIf { it.matches(MAC) && it !in BOGUS }
            val iface = f.getOrNull(5)?.takeIf { it.isNotBlank() } ?: "wlan0"
            Neighbour(ip = ip, mac = mac, interfaceName = iface, state = "ACTIVE")
        }

    private fun fromProc(): List<Neighbour> = runCatching {
        parseProcLines(File("/proc/net/arp").readLines())
    }.getOrDefault(emptyList())

    internal suspend fun fromIpNeigh(
        timeoutMs: Long = 2_000L,
        spawn: () -> Process = {
            ProcessBuilder("/system/bin/ip", "neigh").redirectErrorStream(true).start()
        }
    ): List<Neighbour> = coroutineScope {
        withContext(Dispatchers.IO) {
            runCatching {
                val p = spawn()
                // readLines() blocks until EOF; watchdog destroys the process to unblock it.
                val watchdog = launch {
                    delay(timeoutMs)
                    if (p.isAlive) p.destroyForcibly()
                }
                val lines = try {
                    p.inputStream.bufferedReader().use { it.readLines() }
                } finally {
                    watchdog.cancel()
                    if (!p.waitFor(500, TimeUnit.MILLISECONDS)) p.destroyForcibly()
                }
                lines.filterNot { it.contains("FAILED") || it.contains("INCOMPLETE") }
                    .mapNotNull { line ->
                        val parts = line.trim().split(Regex("\\s+"))
                        val ip = parts.getOrNull(0)?.takeIf { it.matches(IPV4) } ?: return@mapNotNull null
                        val devIdx = parts.indexOf("dev")
                        val iface = if (devIdx >= 0 && devIdx + 1 < parts.size) parts[devIdx + 1] else "wlan0"
                        val mac = MAC.find(line)?.value?.lowercase()?.takeIf { it !in BOGUS }
                        val state = parts.lastOrNull()?.takeIf { it.isNotBlank() } ?: "ACTIVE"
                        Neighbour(ip = ip, mac = mac, interfaceName = iface, state = state)
                    }
            }.getOrDefault(emptyList())
        }
    }
}

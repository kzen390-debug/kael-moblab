package ai.kael.moblab.security

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Raised only when the `su` binary itself is absent. Never from a pipe error. */
class SuBinaryMissing(cause: Throwable) : IOException("su not on PATH", cause)

/**
 * Three-state root model for UI and tool dispatch.
 * Never collapses "root present, binary missing" into "unrooted".
 */
sealed interface RootStatus {
    data class Unrooted(val reason: String) : RootStatus
    data class RootedPartial(
        val availableBinaries: Set<String>,
        val missingBinaries: Set<String>
    ) : RootStatus
    data class RootedReady(val availableBinaries: Set<String>) : RootStatus
}

sealed interface RootExecResult {
    data class Ok(val output: String) : RootExecResult
    data class FallbackToUnrooted(val reason: String) : RootExecResult
    data class MissingBinary(val binary: String, val hint: String) : RootExecResult
    data class Unimplemented(val tier: String, val reason: String) : RootExecResult
}

object RootCapabilityProbe {

    private const val PROBE_TIMEOUT_MS = 3_000L
    private const val PID_READ_TIMEOUT_MS = 3_000L
    private const val MAX_CAPTURE_DURATION_MS = 120_000L
    private const val CACHE_TTL_MS = 30_000L

    private val REQUIRED_BINARIES = setOf("tcpdump", "iw")
    private val SAFE_IFACE = Regex("^[a-zA-Z0-9._-]{1,16}$")

    // Classic pcap needs 24-byte global header + >=16-byte packet header (40 bytes).
    // Pcapng Section Header Block is at least 28 bytes.
    private val PCAP_MAGICS = listOf(
        byteArrayOf(0xD4.toByte(), 0xC3.toByte(), 0xB2.toByte(), 0xA1.toByte()) to 40L,
        byteArrayOf(0xA1.toByte(), 0xB2.toByte(), 0xC3.toByte(), 0xD4.toByte()) to 40L,
        byteArrayOf(0x4D.toByte(), 0x3C.toByte(), 0xB2.toByte(), 0xA1.toByte()) to 40L,
        byteArrayOf(0xA1.toByte(), 0xB2.toByte(), 0x3C.toByte(), 0x4D.toByte()) to 40L,
        byteArrayOf(0x0A.toByte(), 0x0D.toByte(), 0x0D.toByte(), 0x0A.toByte()) to 28L
    )

    @Volatile private var cachedStatus: RootStatus? = null
    @Volatile private var cachedAtMs: Long = 0L

    data class CmdOutcome(val exitCode: Int, val output: String, val timedOut: Boolean)

    suspend fun probeCached(
        timeoutMs: Long = PROBE_TIMEOUT_MS,
        exec: suspend (String, Long) -> CmdOutcome = ::runSuCommand
    ): RootStatus {
        val now = System.currentTimeMillis()
        cachedStatus?.let { if (now - cachedAtMs < CACHE_TTL_MS) return it }
        return probe(timeoutMs, exec).also {
            cachedStatus = it
            cachedAtMs = now
        }
    }

    fun invalidate() {
        cachedStatus = null
        cachedAtMs = 0L
    }

    suspend fun probe(
        timeoutMs: Long = PROBE_TIMEOUT_MS,
        exec: suspend (String, Long) -> CmdOutcome = ::runSuCommand
    ): RootStatus {
        val idRes = try {
            exec("id", timeoutMs)
        } catch (_: SuBinaryMissing) {
            return RootStatus.Unrooted("no su binary on PATH — install Magisk or SuperSU")
        } catch (io: IOException) {
            return RootStatus.Unrooted("su pipe error: ${io.message ?: "io failure"}")
        }

        if (idRes.timedOut) return RootStatus.Unrooted("su prompt not answered within ${timeoutMs}ms")
        if (idRes.exitCode != 0) return RootStatus.Unrooted("su denied (exit=${idRes.exitCode})")
        if (!idRes.output.contains("uid=0")) return RootStatus.Unrooted("su returned uid != 0")

        val available = mutableSetOf<String>()
        val missing = mutableSetOf<String>()
        for (bin in REQUIRED_BINARIES) {
            val check = try {
                exec("command -v $bin || which $bin", timeoutMs)
            } catch (_: Throwable) {
                CmdOutcome(-1, "", false)
            }
            if (!check.timedOut && check.exitCode == 0 && check.output.isNotBlank()) {
                available += bin
            } else {
                missing += bin
            }
        }

        return if (missing.isEmpty()) {
            RootStatus.RootedReady(available)
        } else {
            RootStatus.RootedPartial(available, missing)
        }
    }

    suspend fun scanWifiIw(
        iface: String,
        status: RootStatus? = null,
        timeoutMs: Long = PROBE_TIMEOUT_MS,
        exec: suspend (String, Long) -> CmdOutcome = ::runSuCommand
    ): RootExecResult {
        if (!SAFE_IFACE.matches(iface)) {
            return RootExecResult.FallbackToUnrooted("Invalid interface name: $iface")
        }
        when (val resolved = status ?: probeCached(timeoutMs, exec)) {
            is RootStatus.Unrooted -> return RootExecResult.FallbackToUnrooted(resolved.reason)
            is RootStatus.RootedPartial -> if ("iw" in resolved.missingBinaries) {
                return RootExecResult.MissingBinary(
                    binary = "iw",
                    hint = "Root is active, but `iw` is not installed. Falling back to Android WifiManager."
                )
            }
            is RootStatus.RootedReady -> Unit
        }

        val res = try {
            exec("iw dev $iface scan", timeoutMs)
        } catch (t: Throwable) {
            return RootExecResult.FallbackToUnrooted("iw scan failed: ${t.message ?: "unknown"}")
        }
        return when {
            res.timedOut -> RootExecResult.FallbackToUnrooted("iw scan timed out after ${timeoutMs}ms")
            res.exitCode != 0 -> {
                val busy = res.output.contains("busy", true) || res.output.contains("EBUSY")
                RootExecResult.FallbackToUnrooted(
                    if (busy) "iw scan refused: $iface is busy (associated). Disconnect or pick a second interface."
                    else "iw scan failed (exit=${res.exitCode})"
                )
            }
            else -> RootExecResult.Ok(res.output)
        }
    }

    internal fun isPcap(f: File): Boolean {
        if (!f.exists()) return false
        val magic = ByteArray(4)
        val read = runCatching { FileInputStream(f).use { it.read(magic) } }.getOrDefault(-1)
        if (read != 4) return false
        val minLength = PCAP_MAGICS.firstOrNull { magic.contentEquals(it.first) }?.second ?: return false
        return f.length() >= minLength
    }

    internal fun sendSigInt(pid: String?, proc: Process?, spawn: (String) -> Process) {
        if (!pid.isNullOrBlank() && pid.all(Char::isDigit)) {
            val delivered = runCatching { spawn("kill -2 $pid").waitFor(1, TimeUnit.SECONDS) }
                .getOrDefault(false)
            if (!delivered) runCatching { proc?.destroy() }
        } else {
            runCatching { proc?.destroy() }
        }
    }

    suspend fun capturePcap(
        iface: String,
        outputFile: File,
        durationMs: Long = 15_000L,
        status: RootStatus? = null,
        pidReadTimeoutMs: Long = PID_READ_TIMEOUT_MS,
        spawn: (String) -> Process = { cmd ->
            ProcessBuilder("su", "-c", cmd).redirectErrorStream(true).start()
        }
    ): RootExecResult = withContext(Dispatchers.IO) {
        if (!SAFE_IFACE.matches(iface)) {
            return@withContext RootExecResult.FallbackToUnrooted("Invalid interface name: $iface")
        }
        when (val resolved = status ?: probeCached()) {
            is RootStatus.Unrooted -> return@withContext RootExecResult.FallbackToUnrooted(resolved.reason)
            is RootStatus.RootedPartial -> if ("tcpdump" in resolved.missingBinaries) {
                return@withContext RootExecResult.MissingBinary(
                    binary = "tcpdump",
                    hint = "Root is active, but `tcpdump` is missing on this ROM. Install a static ARM64 tcpdump binary to enable raw pcap capture."
                )
            }
            is RootStatus.RootedReady -> Unit
        }

        val boundedMs = durationMs.coerceIn(1_000L, MAX_CAPTURE_DURATION_MS)
        outputFile.parentFile?.mkdirs()
        val logFile = File(outputFile.parentFile, outputFile.name + ".log")
        val q = { s: String -> s.replace("'", "'\\''") }
        val out = q(outputFile.absolutePath)
        val log = q(logFile.absolutePath)
        val cmd = "umask 022; tcpdump -i $iface -U -w '$out' 2>'$log' & echo \$!; wait; chmod 644 '$out' '$log' 2>/dev/null"

        var proc: Process? = null
        var childPid: String? = null
        try {
            proc = spawn(cmd)
            val pidTimedOut = AtomicBoolean(false)
            val pidWatchdog = launch {
                delay(pidReadTimeoutMs)
                if (proc.isAlive) {
                    pidTimedOut.set(true)
                    proc.destroyForcibly()
                }
            }
            childPid = try {
                proc.inputStream.bufferedReader().readLine()?.trim()
                    ?.takeIf { it.isNotEmpty() && it.all(Char::isDigit) }
            } finally {
                pidWatchdog.cancel()
            }

            if (pidTimedOut.get()) {
                return@withContext RootExecResult.FallbackToUnrooted(
                    "su stalled before tcpdump started (${pidReadTimeoutMs}ms)"
                )
            }

            delay(boundedMs)
            sendSigInt(childPid, proc, spawn)
            proc.waitFor(2, TimeUnit.SECONDS)
            if (proc.isAlive) proc.destroyForcibly()

            if (isPcap(outputFile)) {
                RootExecResult.Ok("Captured ${outputFile.length()} bytes to ${outputFile.name}")
            } else {
                val tail = runCatching {
                    logFile.takeIf { it.exists() }?.readText()?.takeLast(200)
                }.getOrNull()
                RootExecResult.FallbackToUnrooted(
                    "tcpdump wrote no usable pcap" + if (!tail.isNullOrBlank()) ": $tail" else ""
                )
            }
        } catch (ce: CancellationException) {
            sendSigInt(childPid, proc, spawn)
            proc?.destroyForcibly()
            throw ce
        } catch (t: Throwable) {
            proc?.destroyForcibly()
            RootExecResult.FallbackToUnrooted("tcpdump failed: ${t.message ?: "unknown error"}")
        }
    }

    /** Tier 3 placeholder — explicitly listed as unimplemented, never silently omitted. */
    fun deauthFrame(iface: String, bssid: String): RootExecResult =
        RootExecResult.Unimplemented(
            tier = "Tier 3",
            reason = "802.11 deauthentication (iw/nexmon) is not implemented in this build."
        )

    internal suspend fun runSuCommand(
        command: String,
        timeoutMs: Long = PROBE_TIMEOUT_MS,
        spawn: (String) -> Process = { cmd ->
            ProcessBuilder("su", "-c", cmd).redirectErrorStream(true).start()
        }
    ): CmdOutcome = coroutineScope {
        withContext(Dispatchers.IO) {
            val timedOut = AtomicBoolean(false)
            val p = try {
                spawn(command)
            } catch (io: IOException) {
                throw SuBinaryMissing(io)
            }

            try {
                val watchdog = launch {
                    delay(timeoutMs)
                    if (p.isAlive) {
                        timedOut.set(true)
                        p.destroyForcibly()
                    }
                }
                val text = try {
                    p.inputStream.bufferedReader().use { it.readText() }
                } finally {
                    watchdog.cancel()
                    if (!p.waitFor(500, TimeUnit.MILLISECONDS)) p.destroyForcibly()
                }
                val code = if (timedOut.get()) -1 else runCatching { p.exitValue() }.getOrDefault(-1)
                CmdOutcome(code, text.trim(), timedOut.get())
            } catch (ce: CancellationException) {
                p.destroyForcibly()
                throw ce
            } catch (t: Throwable) {
                p.destroyForcibly()
                CmdOutcome(-1, t.message ?: "", timedOut.get())
            }
        }
    }
}

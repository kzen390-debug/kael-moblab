package ai.kael.moblab.security

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets

private val PmkidCardColor = Color(0xFF111B2C)
private const val PMKID_CANDIDATE_LIMIT = 100_000

private sealed interface ImportedAuditTarget {
    val label: String
    val ssidText: String
    val accessPointMac: String
    val clientMac: String

    data class Pmkid(val capture: WifiPmkidCapture) : ImportedAuditTarget {
        override val label = "WPA*01 PMKID"
        override val ssidText get() = capture.ssidText
        override val accessPointMac get() = capture.accessPointMac
        override val clientMac get() = capture.clientMac
    }

    data class Eapol(val record: Wpa02Record) : ImportedAuditTarget {
        override val label = "WPA*02 EAPOL (${record.algorithm})"
        override val ssidText get() = record.ssidText
        override val accessPointMac get() = record.accessPointMac
        override val clientMac get() = record.clientMac
    }
}

@Composable
internal fun WifiPmkidAuditCard(context: Context) {
    val scope = rememberCoroutineScope()
    var wordlistUri by remember { mutableStateOf<Uri?>(null) }
    var targets by remember { mutableStateOf<List<ImportedAuditTarget>>(emptyList()) }
    var selectedTargetIndex by remember { mutableStateOf(0) }
    var captureName by remember { mutableStateOf("No capture selected") }
    var wordlistName by remember { mutableStateOf("No wordlist selected") }
    var permissionConfirmed by remember { mutableStateOf(false) }
    var isRunning by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(0) }
    var elapsedMillis by remember { mutableStateOf(0L) }
    var auditStartedAtMillis by remember { mutableStateOf(0L) }
    var result by remember { mutableStateOf<WifiPmkidAuditResult?>(null) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var showRecoveredPassphrase by remember { mutableStateOf(false) }
    var auditJob by remember { mutableStateOf<Job?>(null) }
    val selectedTarget = targets.getOrNull(selectedTargetIndex)

    val capturePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        targets = emptyList()
        selectedTargetIndex = 0
        result = null
        errorMessage = null
        progress = 0
        elapsedMillis = 0L
        showRecoveredPassphrase = false
        captureName = uri?.lastPathSegment?.substringAfterLast('/') ?: "No capture selected"
        if (uri != null) {
            scope.launch {
                try {
                    val (parsed, firstReject) = withContext(Dispatchers.IO) {
                        val input = context.contentResolver.openInputStream(uri)
                            ?: error("Could not open the selected capture file.")
                        val out = ArrayList<ImportedAuditTarget>()
                        var rejectMsg: String? = null
                        input.bufferedReader(StandardCharsets.UTF_8).use { reader ->
                            for (line in reader.lineSequence()) {
                                if (out.size >= WifiPmkidAuditor.MAX_CAPTURE_RECORDS) break
                                val trimmed = line.trim()
                                if (trimmed.isEmpty()) continue
                                if (WifiPmkidAuditor.isWpa3Sae(trimmed)) {
                                    if (rejectMsg == null) rejectMsg = "WPA3-SAE records are not supported."
                                    continue
                                }
                                val pmkidCap = WifiPmkidAuditor.parseCaptureLine(trimmed)
                                if (pmkidCap != null) {
                                    out += ImportedAuditTarget.Pmkid(pmkidCap)
                                    continue
                                }
                                if (trimmed.startsWith("WPA*02*")) {
                                    when (val p = WifiPmkidAuditor.parseWpa02Line(trimmed)) {
                                        is Wpa02Parse.Ok -> out += ImportedAuditTarget.Eapol(p.record)
                                        is Wpa02Parse.Bad -> if (rejectMsg == null) rejectMsg = p.message
                                    }
                                }
                            }
                        }
                        out to rejectMsg
                    }
                    targets = parsed
                    if (parsed.isEmpty()) {
                        errorMessage = firstReject
                            ?: "No supported WPA*01 PMKID or WPA*02 EAPOL records were found."
                    }
                } catch (error: Exception) {
                    errorMessage = error.localizedMessage ?: "Could not read the selected capture file."
                }
            }
        }
    }

    val wordlistPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        wordlistUri = uri
        wordlistName = uri?.lastPathSegment?.substringAfterLast('/') ?: "No wordlist selected"
        result = null
        errorMessage = null
        progress = 0
        elapsedMillis = 0L
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = PmkidCardColor)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                "OFFLINE WI-FI PASSWORD AUDITOR (WPA*01 / WPA*02)",
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.Bold
            )
            Text(
                "Test a local wordlist offline against imported Hashcat 22000 WPA*01 (PMKID) or WPA*02 (4-way EAPOL) captures. Nothing is transmitted.",
                color = MaterialTheme.colorScheme.onSurface
            )
            Button(
                onClick = { capturePicker.launch(arrayOf("*/*")) },
                enabled = !isRunning,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Import .hc22000 capture (WPA*01 / WPA*02)")
            }
            Text(captureName, color = Color(0xFF9AAAC0))
            if (targets.isNotEmpty()) {
                Text(
                    "${targets.size} supported record(s) loaded - select target below (max 500).",
                    color = Color(0xFF9AAAC0)
                )
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 240.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    itemsIndexed(targets) { index, candidate ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(enabled = !isRunning) {
                                    selectedTargetIndex = index
                                    result = null
                                    errorMessage = null
                                    progress = 0
                                    elapsedMillis = 0L
                                    showRecoveredPassphrase = false
                                }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            RadioButton(
                                selected = selectedTargetIndex == index,
                                onClick = {
                                    if (!isRunning) {
                                        selectedTargetIndex = index
                                        result = null
                                        errorMessage = null
                                        progress = 0
                                        elapsedMillis = 0L
                                        showRecoveredPassphrase = false
                                    }
                                },
                                enabled = !isRunning
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    "${index + 1}. ${candidate.ssidText} [${candidate.label}]",
                                    color = MaterialTheme.colorScheme.onSurface,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    "AP ${candidate.accessPointMac} - Client ${candidate.clientMac}",
                                    color = Color(0xFF9AAAC0),
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }
                }
            }
            Button(
                onClick = { wordlistPicker.launch(arrayOf("*/*")) },
                enabled = !isRunning,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Choose local wordlist")
            }
            Text(wordlistName, color = Color(0xFF9AAAC0))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = permissionConfirmed,
                    onCheckedChange = { permissionConfirmed = it },
                    enabled = !isRunning
                )
                Text(
                    "I own this network or have explicit permission to audit this capture.",
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        val auditTarget = selectedTarget ?: return@Button
                        val selectedWordlist = wordlistUri ?: return@Button
                        result = null
                        errorMessage = null
                        progress = 0
                        elapsedMillis = 0L
                        auditStartedAtMillis = SystemClock.elapsedRealtime()
                        showRecoveredPassphrase = false
                        isRunning = true
                        auditJob = scope.launch {
                            val currentJob = currentCoroutineContext()[Job]
                            try {
                                val input = withContext(Dispatchers.IO) {
                                    context.contentResolver.openInputStream(selectedWordlist)
                                        ?: error("Could not open the selected wordlist.")
                                }
                                val auditResult = BufferedReader(InputStreamReader(input, StandardCharsets.UTF_8)).use { reader ->
                                    val onProg: (Int) -> Unit = { tested ->
                                        progress = tested
                                        elapsedMillis = (SystemClock.elapsedRealtime() - auditStartedAtMillis).coerceAtLeast(0L)
                                    }
                                    val cancelCheck: () -> Boolean = { currentJob?.isActive == false }
                                    when (auditTarget) {
                                        is ImportedAuditTarget.Pmkid -> WifiPmkidAuditor.auditAsync(
                                            capture = auditTarget.capture,
                                            candidates = reader.lineSequence(),
                                            maxCandidates = PMKID_CANDIDATE_LIMIT,
                                            isCancelled = cancelCheck,
                                            onProgress = onProg
                                        )
                                        is ImportedAuditTarget.Eapol -> WifiPmkidAuditor.auditWpa02(
                                            record = auditTarget.record,
                                            candidates = reader.lineSequence(),
                                            maxCandidates = PMKID_CANDIDATE_LIMIT,
                                            isCancelled = cancelCheck,
                                            onProgress = onProg
                                        )
                                    }
                                }
                                elapsedMillis = (SystemClock.elapsedRealtime() - auditStartedAtMillis).coerceAtLeast(0L)
                                result = auditResult
                            } catch (_: CancellationException) {
                                result = WifiPmkidAuditResult(WifiPmkidAuditStatus.CANCELLED, null, progress, 0)
                            } catch (error: Exception) {
                                errorMessage = error.localizedMessage ?: "The offline audit could not be completed."
                            } finally {
                                elapsedMillis = (SystemClock.elapsedRealtime() - auditStartedAtMillis).coerceAtLeast(0L)
                                isRunning = false
                                auditJob = null
                            }
                        }
                    },
                    enabled = selectedTarget != null && wordlistUri != null && permissionConfirmed && !isRunning
                ) {
                    Text("Start offline audit")
                }
                if (isRunning) {
                    TextButton(onClick = { auditJob?.cancel() }) { Text("Stop") }
                }
            }

            if (isRunning) {
                LinearProgressIndicator(
                    progress = { (progress / PMKID_CANDIDATE_LIMIT.toFloat()).coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth()
                )
                val metrics = WifiPmkidAuditMetrics.calculate(progress, elapsedMillis)
                Text("Candidates tested: $progress / $PMKID_CANDIDATE_LIMIT", color = Color(0xFF9AAAC0))
                Text(
                    "Elapsed: ${metrics.elapsedMillis / 1000}s | Average: ${metrics.candidatesPerSecond} candidates/s",
                    color = Color(0xFF9AAAC0),
                    style = MaterialTheme.typography.bodySmall
                )
            }

            errorMessage?.let { Text(it, color = MaterialTheme.colorScheme.error) }

            result?.let { audit ->
                when (audit.status) {
                    WifiPmkidAuditStatus.MATCH_FOUND -> {
                        Text("MATCH FOUND", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)
                        Text(
                            if (showRecoveredPassphrase) audit.recoveredPassphrase.orEmpty() else "************",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.SemiBold
                        )
                        TextButton(onClick = { showRecoveredPassphrase = !showRecoveredPassphrase }) {
                            Text(if (showRecoveredPassphrase) "Hide result" else "Reveal recovered passphrase")
                        }
                    }
                    WifiPmkidAuditStatus.NO_MATCH -> Text("No match in the selected wordlist.", color = MaterialTheme.colorScheme.onSurface)
                    WifiPmkidAuditStatus.CANDIDATE_LIMIT_REACHED -> Text("Candidate limit reached ($PMKID_CANDIDATE_LIMIT entries).", color = MaterialTheme.colorScheme.onSurface)
                    WifiPmkidAuditStatus.CANCELLED -> Text("Audit stopped.", color = MaterialTheme.colorScheme.onSurface)
                    WifiPmkidAuditStatus.UNSUPPORTED_PROTOCOL -> Text(
                        audit.note ?: "Unsupported Wi-Fi protocol (WPA3-SAE is not supported).",
                        color = MaterialTheme.colorScheme.error
                    )
                }
                val metrics = WifiPmkidAuditMetrics.calculate(audit.testedCandidates, elapsedMillis)
                Text(
                    "Tested ${audit.testedCandidates} candidates; skipped ${audit.skippedCandidates} invalid-length entries.",
                    color = Color(0xFF9AAAC0)
                )
                Text(
                    "Session time: ${metrics.elapsedMillis / 1000}s | Average rate: ${metrics.candidatesPerSecond} candidates/s",
                    color = Color(0xFF9AAAC0),
                    style = MaterialTheme.typography.bodySmall
                )
            }

            Text(
                "Supports offline Hashcat 22000 WPA*01 (PMKID) and WPA*02 (EAPOL KDV 1/2) on Dispatchers.Default up to $PMKID_CANDIDATE_LIMIT entries. WPA3-SAE, live capture, monitor-mode activation, and deauthentication are not implemented.",
                color = Color(0xFF9AAAC0)
            )
        }
    }
}

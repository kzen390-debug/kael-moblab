package ai.kael.moblab.security

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.clickable
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.RadioButton
import androidx.compose.material3.MaterialTheme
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

@Composable
internal fun WifiPmkidAuditCard(context: Context) {
    val scope = rememberCoroutineScope()
    var wordlistUri by remember { mutableStateOf<Uri?>(null) }
    var captures by remember { mutableStateOf<List<WifiPmkidCapture>>(emptyList()) }
    var selectedCaptureIndex by remember { mutableStateOf(0) }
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
    val selectedCapture = captures.getOrNull(selectedCaptureIndex)

    val capturePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        captures = emptyList()
        selectedCaptureIndex = 0
        result = null
        errorMessage = null
        progress = 0
        elapsedMillis = 0L
        showRecoveredPassphrase = false
        captureName = uri?.lastPathSegment?.substringAfterLast('/') ?: "No capture selected"
        if (uri != null) {
            scope.launch {
                try {
                    val parsed = withContext(Dispatchers.IO) {
                        val input = context.contentResolver.openInputStream(uri)
                            ?: error("Could not open the selected capture file.")
                        input.bufferedReader(StandardCharsets.UTF_8).use { reader ->
                            WifiPmkidAuditor.parseCaptureLines(reader.lineSequence())
                        }
                    }
                    captures = parsed
                    if (parsed.isEmpty()) {
                        errorMessage = "No supported WPA*01 PMKID records were found. WPA*02 EAPOL and WPA3 records are not supported."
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
                "OFFLINE WI-FI PASSWORD GUESSER",
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.Bold
            )
            Text(
                "Try a local wordlist against an imported WPA2-Personal PMKID record. Each candidate is verified offline; nothing is sent to a Wi-Fi network.",
                color = MaterialTheme.colorScheme.onSurface
            )
            Button(
                onClick = { capturePicker.launch(arrayOf("*/*")) },
                enabled = !isRunning,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Import .hc22000 / PMKID capture")
            }
            Text(captureName, color = Color(0xFF9AAAC0))
            if (captures.isNotEmpty()) {
                Text(
                    "${captures.size} supported PMKID record(s) loaded â select the target below. Import is limited to the first 500 valid records.",
                    color = Color(0xFF9AAAC0)
                )
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 240.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    itemsIndexed(captures) { index, candidate ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(enabled = !isRunning) {
                                    selectedCaptureIndex = index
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
                                selected = selectedCaptureIndex == index,
                                onClick = {
                                    if (!isRunning) {
                                        selectedCaptureIndex = index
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
                                    "${index + 1}. ${candidate.ssidText}",
                                    color = MaterialTheme.colorScheme.onSurface,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    "AP ${candidate.accessPointMac}  â¢  Client ${candidate.clientMac}",
                                    color = Color(0xFF9AAAC0),
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }
                }
                selectedCapture?.let { target ->
                    Text(
                        "Selected target: ${target.ssidText}  â¢  AP ${target.accessPointMac}",
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.SemiBold
                    )
                    if (isRunning) {
                        Text("TARGET LOCKED — this capture cannot be changed until the audit stops.", color = Color(0xFFFFC56D), style = MaterialTheme.typography.bodySmall)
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
                        val auditTarget = selectedCapture ?: return@Button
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
                                val auditResult = withContext(Dispatchers.IO) {
                                    val input = context.contentResolver.openInputStream(selectedWordlist)
                                        ?: error("Could not open the selected wordlist.")
                                    BufferedReader(InputStreamReader(input, StandardCharsets.UTF_8)).use { reader ->
                                        WifiPmkidAuditor.audit(
                                            capture = auditTarget,
                                            candidates = reader.lineSequence(),
                                            maxCandidates = PMKID_CANDIDATE_LIMIT,
                                            isCancelled = { currentJob?.isActive == false },
                                            onProgress = { tested ->
                                                progress = tested
                                                elapsedMillis = (SystemClock.elapsedRealtime() - auditStartedAtMillis).coerceAtLeast(0L)
                                            }
                                        )
                                    }
                                }
                                elapsedMillis = (SystemClock.elapsedRealtime() - auditStartedAtMillis).coerceAtLeast(0L)
                                result = auditResult
                            } catch (cancelled: CancellationException) {
                                result = WifiPmkidAuditResult(
                                    WifiPmkidAuditStatus.CANCELLED,
                                    null,
                                    progress,
                                    0
                                )
                            } catch (error: Exception) {
                                errorMessage = error.localizedMessage ?: "The offline audit could not be completed."
                            } finally {
                                elapsedMillis = (SystemClock.elapsedRealtime() - auditStartedAtMillis).coerceAtLeast(0L)
                                isRunning = false
                                auditJob = null
                            }
                        }
                    },
                    enabled = selectedCapture != null && wordlistUri != null && permissionConfirmed && !isRunning
                ) {
                    Text("Start offline audit")
                }
                if (isRunning) {
                    TextButton(onClick = { auditJob?.cancel() }) {
                        Text("Stop")
                    }
                }
            }

            if (isRunning) {
                LinearProgressIndicator(
                    progress = { (progress / PMKID_CANDIDATE_LIMIT.toFloat()).coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth()
                )
                val metrics = WifiPmkidAuditMetrics.calculate(progress, elapsedMillis)
                Text(
                    "Candidates tested: $progress / $PMKID_CANDIDATE_LIMIT",
                    color = Color(0xFF9AAAC0)
                )
                Text(
                    "Elapsed: ${metrics.elapsedMillis / 1000}s  •  Average: ${metrics.candidatesPerSecond} candidates/s",
                    color = Color(0xFF9AAAC0),
                    style = MaterialTheme.typography.bodySmall
                )
            }

            errorMessage?.let {
                Text(it, color = MaterialTheme.colorScheme.error)
            }

            result?.let { audit ->
                when (audit.status) {
                    WifiPmkidAuditStatus.MATCH_FOUND -> {
                        Text("MATCH FOUND", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)
                        Text(
                            if (showRecoveredPassphrase) audit.recoveredPassphrase.orEmpty() else "â¢â¢â¢â¢â¢â¢â¢â¢â¢â¢â¢â¢",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.SemiBold
                        )
                        TextButton(onClick = { showRecoveredPassphrase = !showRecoveredPassphrase }) {
                            Text(if (showRecoveredPassphrase) "Hide result" else "Reveal recovered passphrase")
                        }
                    }
                    WifiPmkidAuditStatus.NO_MATCH -> {
                        Text("No match in the selected wordlist.", color = MaterialTheme.colorScheme.onSurface)
                    }
                    WifiPmkidAuditStatus.CANDIDATE_LIMIT_REACHED -> {
                        Text("Candidate limit reached. No match was found in the first $PMKID_CANDIDATE_LIMIT entries.", color = MaterialTheme.colorScheme.onSurface)
                    }
                    WifiPmkidAuditStatus.CANCELLED -> {
                        Text("Audit stopped.", color = MaterialTheme.colorScheme.onSurface)
                    }
                    WifiPmkidAuditStatus.UNSUPPORTED_PROTOCOL -> {
                        Text(
                            audit.note ?: "Unsupported Wi-Fi protocol (WPA3-SAE is not supported).",
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
                val metrics = WifiPmkidAuditMetrics.calculate(audit.testedCandidates, elapsedMillis)
                Text(
                    "Tested ${audit.testedCandidates} candidates; skipped ${audit.skippedCandidates} invalid-length entries.",
                    color = Color(0xFF9AAAC0)
                )
                Text(
                    "Session time: ${metrics.elapsedMillis / 1000}s  •  Average rate: ${metrics.candidatesPerSecond} candidates/s",
                    color = Color(0xFF9AAAC0),
                    style = MaterialTheme.typography.bodySmall
                )
            }

            Text(
                "PMKID-only in this version. WPA*02 handshake records, WPA3-SAE, live capture, monitor-mode activation and deauthentication are not implemented. Up to $PMKID_CANDIDATE_LIMIT wordlist entries are checked per run.",
                color = Color(0xFF9AAAC0)
            )
        }
    }
}

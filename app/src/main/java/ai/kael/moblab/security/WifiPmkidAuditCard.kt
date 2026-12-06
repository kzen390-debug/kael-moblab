package ai.kael.moblab.security

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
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
    var captureUri by remember { mutableStateOf<Uri?>(null) }
    var wordlistUri by remember { mutableStateOf<Uri?>(null) }
    var capture by remember { mutableStateOf<WifiPmkidCapture?>(null) }
    var captureName by remember { mutableStateOf("No capture selected") }
    var wordlistName by remember { mutableStateOf("No wordlist selected") }
    var permissionConfirmed by remember { mutableStateOf(false) }
    var isRunning by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(0) }
    var result by remember { mutableStateOf<WifiPmkidAuditResult?>(null) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var showRecoveredPassphrase by remember { mutableStateOf(false) }
    var auditJob by remember { mutableStateOf<Job?>(null) }

    val capturePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        captureUri = uri
        capture = null
        result = null
        errorMessage = null
        showRecoveredPassphrase = false
        captureName = uri?.lastPathSegment?.substringAfterLast('/') ?: "No capture selected"
        if (uri != null) {
            scope.launch {
                try {
                    val parsed = withContext(Dispatchers.IO) {
                        context.contentResolver.openInputStream(uri)?.bufferedReader(StandardCharsets.UTF_8)?.use { reader ->
                            reader.lineSequence()
                                .mapNotNull(WifiPmkidAuditor::parseCaptureLine)
                                .firstOrNull()
                        }
                    }
                    capture = parsed
                    if (parsed == null) {
                        errorMessage = "No supported WPA*01 PMKID record was found. WPA*02 EAPOL and WPA3 records are not supported by this first version."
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
            capture?.let {
                Text(
                    "Target: ${it.ssidText}  •  AP ${it.accessPointMac}",
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.SemiBold
                )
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
                        val selectedCapture = capture ?: return@Button
                        val selectedWordlist = wordlistUri ?: return@Button
                        result = null
                        errorMessage = null
                        progress = 0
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
                                            capture = selectedCapture,
                                            candidates = reader.lineSequence(),
                                            maxCandidates = PMKID_CANDIDATE_LIMIT,
                                            isCancelled = { currentJob?.isActive == false },
                                            onProgress = { tested -> progress = tested }
                                        )
                                    }
                                }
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
                                isRunning = false
                                auditJob = null
                            }
                        }
                    },
                    enabled = capture != null && wordlistUri != null && permissionConfirmed && !isRunning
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
                Text(
                    "Candidates tested: $progress / $PMKID_CANDIDATE_LIMIT",
                    color = Color(0xFF9AAAC0)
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
                            if (showRecoveredPassphrase) audit.recoveredPassphrase.orEmpty() else "••••••••••••",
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
                }
                Text(
                    "Tested ${audit.testedCandidates} candidates; skipped ${audit.skippedCandidates} invalid-length entries.",
                    color = Color(0xFF9AAAC0)
                )
            }

            Text(
                "PMKID-only in this version. WPA*02 handshake records, WPA3-SAE, live capture, monitor-mode activation and deauthentication are not implemented. Up to $PMKID_CANDIDATE_LIMIT wordlist entries are checked per run.",
                color = Color(0xFF9AAAC0)
            )
        }
    }
}

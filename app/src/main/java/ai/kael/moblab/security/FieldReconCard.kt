package ai.kael.moblab.security

import ai.kael.moblab.model.WifiSnapshot
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

private val ReconCardBg = Color(0xFF111B2C)
private val ReconMuted = Color(0xFF9AAAC0)
private val ReconConsoleBg = Color(0xFF08101C)

@Composable
internal fun FieldReconCard(
    context: Context,
    wifiSnapshot: WifiSnapshot
) {
    val scope = rememberCoroutineScope()
    val defaultHost = remember(wifiSnapshot.gatewayIp) {
        wifiSnapshot.gatewayIp.takeIf { it.isNotBlank() && it != "N/A" } ?: "192.168.1.1"
    }
    var targetHost by remember(defaultHost) { mutableStateOf(defaultHost) }
    var portSpec by remember { mutableStateOf("22,53,80,443,8080,8443") }
    var dnsDomain by remember { mutableStateOf("example.com") }
    var statusText by remember { mutableStateOf("Ready. Active recon runs bounded unrooted probes.") }
    var lastOutput by remember { mutableStateOf("") }
    var lastReport by remember { mutableStateOf<WrittenReport?>(null) }
    var isRunning by remember { mutableStateOf(false) }
    var activeJob by remember { mutableStateOf<Job?>(null) }
    val findings = remember { mutableStateListOf<SecurityFinding>() }

    DisposableEffect(Unit) {
        onDispose { activeJob?.cancel() }
    }

    fun launchRecon(label: String, block: suspend () -> FieldReconOutcome) {
        activeJob?.cancel()
        isRunning = true
        statusText = "$label…"
        activeJob = scope.launch {
            try {
                when (val outcome = block()) {
                    is FieldReconOutcome.Ok -> {
                        statusText = "${outcome.finding.severity} • ${outcome.finding.summary}"
                        lastOutput = outcome.rawOutput
                        findings.add(outcome.finding)
                        while (findings.size > FieldReconRunner.MAX_FINDINGS_BUFFER) {
                            findings.removeAt(0)
                        }
                    }
                    is FieldReconOutcome.Unavailable -> {
                        statusText = outcome.uiMessage
                        lastOutput = outcome.uiMessage
                    }
                    is FieldReconOutcome.ReportWritten -> {
                        lastReport = outcome.report
                        statusText = "Report saved: ${outcome.report.htmlFile.name}"
                        lastOutput = "JSON: ${outcome.report.jsonFile.name}\nHTML: ${outcome.report.htmlFile.name}"
                    }
                }
            } catch (_: CancellationException) {
                statusText = "Stopped."
            } finally {
                isRunning = false
                activeJob = null
            }
        }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = ReconCardBg)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                "ACTIVE FIELD RECON & EVIDENCE",
                color = MaterialTheme.colorScheme.primary,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                "LAN host sweep, bounded TCP port/TLS banner scan, direct UDP/53 DNS intel, passive Evil-Twin check, and JSON/HTML export.",
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 12.sp
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = { launchRecon("Sweeping LAN") { FieldReconRunner.runLanSweep(context) } },
                    enabled = !isRunning,
                    modifier = Modifier.weight(1f)
                ) { Text("LAN Sweep", fontSize = 12.sp) }
                Button(
                    onClick = { launchRecon("Checking Evil-Twin") { FieldReconRunner.runEvilTwin(wifiSnapshot.nearbyAps) } },
                    enabled = !isRunning,
                    modifier = Modifier.weight(1f)
                ) { Text("Evil-Twin", fontSize = 12.sp) }
            }

            OutlinedTextField(
                value = targetHost,
                onValueChange = { targetHost = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Target IPv4 host") }
            )
            OutlinedTextField(
                value = portSpec,
                onValueChange = { portSpec = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Ports (e.g. 22,80,443,8000-8080)") }
            )
            Button(
                onClick = { launchRecon("Scanning ports") { FieldReconRunner.runPortScan(targetHost, portSpec) } },
                enabled = !isRunning,
                modifier = Modifier.fillMaxWidth()
            ) { Text("Run TCP Port + Banner Scan") }

            OutlinedTextField(
                value = dnsDomain,
                onValueChange = { dnsDomain = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("DNS domain (UDP/53 resolver intel)") }
            )
            Button(
                onClick = { launchRecon("Querying DNS") { FieldReconRunner.runDnsIntel(context, dnsDomain) } },
                enabled = !isRunning,
                modifier = Modifier.fillMaxWidth()
            ) { Text("Run DNS Intel") }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = {
                        launchRecon("Exporting report") {
                            FieldReconRunner.exportReport(
                                filesDir = context.filesDir,
                                title = "KAEL MobLab Field Recon",
                                findings = findings.toList()
                            )
                        }
                    },
                    enabled = !isRunning,
                    modifier = Modifier.weight(1f)
                ) { Text("Export (${findings.size})", fontSize = 12.sp) }

                if (isRunning) {
                    TextButton(onClick = { activeJob?.cancel() }) {
                        Text("Stop")
                    }
                } else if (lastReport != null) {
                    TextButton(onClick = {
                        lastReport?.let { rep ->
                            runCatching {
                                val intent = ReportWriter.buildShareIntent(context, rep.htmlFile)
                                context.startActivity(Intent.createChooser(intent, "Share KAEL Report"))
                            }
                        }
                    }) {
                        Text("Share HTML")
                    }
                }
            }

            if (isRunning) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            Text(statusText, color = MaterialTheme.colorScheme.primary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)

            if (lastOutput.isNotBlank()) {
                Text(
                    text = lastOutput,
                    color = Color(0xFFE2E8F0),
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(ReconConsoleBg)
                        .padding(10.dp)
                )
            }

            Text(
                "Unrooted limits: TCP connect only (max 4,096 ports, 32 concurrent), UDP/53 via active LinkProperties resolver. Client isolation may hide LAN peers.",
                color = ReconMuted,
                fontSize = 11.sp
            )
        }
    }
}

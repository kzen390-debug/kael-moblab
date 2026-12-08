package ai.kael.moblab.security

import ai.kael.moblab.model.WifiSnapshot
import android.content.Context
import android.content.Intent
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

private val ReconCardColor = Color(0xFF111B2C)
private val ReconMuted = Color(0xFF9AAAC0)

@Composable
internal fun FieldReconCard(
    context: Context,
    wifiSnapshot: WifiSnapshot
) {
    val scope = rememberCoroutineScope()
    var targetHost by remember(wifiSnapshot.gatewayIp) {
        mutableStateOf(
            wifiSnapshot.gatewayIp.takeIf { it.isNotBlank() && it != "N/A" } ?: "192.168.1.1"
        )
    }
    var portSpec by remember { mutableStateOf("22,53,80,443,8080,8443") }
    var dnsDomain by remember { mutableStateOf("example.com") }
    var activeJob by remember { mutableStateOf<Job?>(null) }
    var statusText by remember { mutableStateOf("Ready. Select an active recon check below.") }
    var outputText by remember { mutableStateOf("") }
    var lastReport by remember { mutableStateOf<WrittenReport?>(null) }
    val findings = remember { mutableStateListOf<SecurityFinding>() }

    fun launchExclusive(label: String, block: suspend () -> FieldReconOutcome) {
        activeJob?.cancel()
        statusText = "Running $label..."
        activeJob = scope.launch {
            try {
                when (val res = block()) {
                    is FieldReconOutcome.Ok -> {
                        if (findings.size >= FieldReconRunner.MAX_FINDINGS_BUFFER) findings.removeAt(0)
                        findings.add(res.finding)
                        statusText = "${res.finding.category} [${res.finding.severity}]: ${res.finding.summary}"
                        outputText = res.rawOutput
                    }
                    is FieldReconOutcome.Unavailable -> {
                        statusText = res.uiMessage
                        outputText = ""
                    }
                    is FieldReconOutcome.ReportWritten -> {
                        lastReport = res.report
                        statusText = "Saved ${res.report.jsonFile.name} and ${res.report.htmlFile.name}"
                    }
                }
            } catch (_: CancellationException) {
                statusText = "Stopped."
            } finally {
                activeJob = null
            }
        }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = ReconCardColor)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                "FIELD RECON & EVIDENCE",
                color = MaterialTheme.colorScheme.primary,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                "Active LAN TCP/TLS banner scan, UDP/53 DNS intel, Evil-Twin detection, and report export.",
                color = ReconMuted,
                fontSize = 12.sp
            )

            OutlinedTextField(
                value = targetHost,
                onValueChange = { targetHost = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Target LAN IPv4 host") }
            )
            OutlinedTextField(
                value = portSpec,
                onValueChange = { portSpec = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Ports (e.g. 22,80,443,8000-8080)") }
            )
            OutlinedTextField(
                value = dnsDomain,
                onValueChange = { dnsDomain = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Domain for UDP/53 DNS intel") }
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { launchExclusive("LAN sweep") { FieldReconRunner.runLanSweep(context) } },
                    enabled = activeJob == null,
                    modifier = Modifier.weight(1f)
                ) { Text("LAN Sweep") }
                Button(
                    onClick = { launchExclusive("Port scan") { FieldReconRunner.runPortScan(targetHost, portSpec) } },
                    enabled = activeJob == null,
                    modifier = Modifier.weight(1f)
                ) { Text("Port Scan") }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { launchExclusive("DNS intel") { FieldReconRunner.runDnsIntel(context, dnsDomain) } },
                    enabled = activeJob == null,
                    modifier = Modifier.weight(1f)
                ) { Text("DNS Intel") }
                Button(
                    onClick = { launchExclusive("Evil-Twin") { FieldReconRunner.runEvilTwin(wifiSnapshot.nearbyAps) } },
                    enabled = activeJob == null,
                    modifier = Modifier.weight(1f)
                ) { Text("Evil-Twin") }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        launchExclusive("Report export") {
                            FieldReconRunner.exportReport(context.filesDir, "KAEL Field Recon", findings.toList())
                        }
                    },
                    enabled = activeJob == null && findings.isNotEmpty(),
                    modifier = Modifier.weight(1f)
                ) { Text("Export Report (${findings.size})") }
                if (activeJob != null) {
                    TextButton(onClick = { activeJob?.cancel() }) { Text("Stop") }
                }
            }

            if (activeJob != null) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            Text(statusText, color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp)

            if (outputText.isNotBlank()) {
                Text(
                    text = outputText,
                    color = ReconMuted,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace
                )
            }

            lastReport?.let { rep ->
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = {
                        val intent = ReportWriter.buildShareIntent(context, rep.htmlFile)
                        runCatching { context.startActivity(Intent.createChooser(intent, "Share HTML Report")) }
                    }) { Text("Share HTML") }
                    TextButton(onClick = {
                        val intent = ReportWriter.buildShareIntent(context, rep.jsonFile)
                        runCatching { context.startActivity(Intent.createChooser(intent, "Share JSON Report")) }
                    }) { Text("Share JSON") }
                }
            }
        }
    }
}

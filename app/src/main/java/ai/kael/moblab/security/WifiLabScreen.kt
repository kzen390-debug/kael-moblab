package ai.kael.moblab.security

import ai.kael.moblab.model.WifiSnapshot
import ai.kael.moblab.ui.LiveMonitorSection
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.usb.UsbManager
import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale

private val WifiLabCard = Color(0xFF111B2C)
private val WifiLabMuted = Color(0xFF9AAAC0)

@Composable
fun WifiLabScreen(wifiSnapshot: WifiSnapshot) {
    val context = LocalContext.current
    val hardwareAssessment = remember(context) { readWifiHardwareAssessment(context) }
    var passphrase by remember { mutableStateOf("") }
    var showPassphrase by remember { mutableStateOf(false) }
    var auditResult by remember { mutableStateOf<WifiPasswordAuditResult?>(null) }
    var targetSsid by remember {
        mutableStateOf(
            wifiSnapshot.currentSsid.takeIf {
                wifiSnapshot.isConnected && it.isNotBlank() && it != "<unknown ssid>"
            } ?: ""
        )
    }
    var observedSecurity by remember {
        mutableStateOf(wifiSnapshot.securityPosture.ifBlank { "Unknown" })
    }
    var permissionConfirmed by remember { mutableStateOf(false) }
    var securityAudit by remember { mutableStateOf<WifiSecurityAuditResult?>(null) }
    val routerChecks = remember { mutableStateListOf(false, false, false, false, false) }
    val checklist = listOf(
        "WPA3-Personal enabled where supported",
        "WPS disabled on the router",
        "Router firmware is up to date",
        "Router admin password is not the default",
        "Guest Wi-Fi is isolated from trusted devices"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("KAEL WiFiLab", color = MaterialTheme.colorScheme.onBackground, fontSize = 23.sp, fontWeight = FontWeight.Bold)
            Text("Authorized Wi-Fi security assessment and router hardening", color = WifiLabMuted, fontSize = 13.sp)
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(22.dp),
            colors = CardDefaults.cardColors(containerColor = WifiLabCard)
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("CURRENT WI-FI", color = MaterialTheme.colorScheme.primary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                Text(
                    wifiSnapshot.currentSsid.takeIf { wifiSnapshot.isConnected && it.isNotBlank() && it != "<unknown ssid>" } ?: "Network name unavailable",
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    "${wifiSnapshot.bandLabel}  •  ${wifiSnapshot.rssiDbm?.let { "$it dBm" } ?: "RSSI unavailable"}",
                    color = WifiLabMuted,
                    fontSize = 12.sp
                )
                Text(
                    wifiSnapshot.securityPosture.ifBlank { "Router security details are not exposed by Android." },
                    color = WifiLabMuted,
                    fontSize = 12.sp
                )
            }
        }

        NearbyWifiScannerCard(context)

        LiveMonitorSection(context = context, wifiSnapshot = wifiSnapshot)

        FieldReconCard(context = context, wifiSnapshot = wifiSnapshot)

        FieldReconCard(context = context, wifiSnapshot = wifiSnapshot)

        WifiHardwareDiagnosticsCard(hardwareAssessment)

        WifiPmkidAuditCard(context)

        WifiConnectionTestCard(context)

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(22.dp),
            colors = CardDefaults.cardColors(containerColor = WifiLabCard)
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("AUTHORIZED WI-FI AUDIT", color = MaterialTheme.colorScheme.primary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                Text(
                    "Select a detected access point below, then confirm that you have permission to assess it.",
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.SemiBold
                )
                if (wifiSnapshot.nearbyAps.isEmpty()) {
                    Text("No nearby scan results are available yet. Open Find Signal / Wi-Fi and run Scan Again.", color = WifiLabMuted, fontSize = 12.sp)
                } else {
                    Text("DETECTED NETWORKS", color = MaterialTheme.colorScheme.primary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    wifiSnapshot.nearbyAps.take(12).forEach { ap ->
                        TextButton(
                            onClick = {
                                targetSsid = ap.ssid
                                observedSecurity = ap.securitySummary
                                securityAudit = null
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(ap.ssid.ifBlank { "Hidden network" }, color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.SemiBold)
                                Text(
                                    "${ap.bandLabel} • Ch ${ap.channelNumber} • ${ap.rssiDbm} dBm • ${ap.securitySummary}",
                                    color = WifiLabMuted,
                                    fontSize = 11.sp
                                )
                            }
                        }
                    }
                }
                OutlinedTextField(
                    value = targetSsid,
                    onValueChange = { targetSsid = it; securityAudit = null },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("Target network name (SSID)") }
                )
                OutlinedTextField(
                    value = observedSecurity,
                    onValueChange = { observedSecurity = it; securityAudit = null },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("Observed security") }
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(
                        checked = permissionConfirmed,
                        onCheckedChange = { permissionConfirmed = it; securityAudit = null }
                    )
                    Text(
                        "I own this network or have explicit permission to assess it.",
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 12.sp
                    )
                }
                Button(
                    onClick = {
                        securityAudit = WifiSecurityAuditor.audit(
                            targetSsid = targetSsid,
                            observedSecurity = observedSecurity,
                            permissionConfirmed = permissionConfirmed
                        )
                    },
                    enabled = targetSsid.isNotBlank() && permissionConfirmed,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Run authorized audit")
                }
                Text(
                    "This posture check is read-only. Offline PMKID wordlist auditing is a separate tool above; no live network login attempts are made.",
                    color = WifiLabMuted,
                    fontSize = 11.sp
                )
            }
        }

        securityAudit?.let { report ->
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(22.dp),
                colors = CardDefaults.cardColors(containerColor = WifiLabCard)
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                    Text("SECURITY AUDIT REPORT", color = MaterialTheme.colorScheme.primary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    Text(report.targetSsid, color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.SemiBold)
                    Text(report.summary, color = WifiLabMuted, fontSize = 12.sp)
                    report.findings.forEach { finding ->
                        val status = when (finding.status) {
                            WifiAuditStatus.PASS -> "PASS"
                            WifiAuditStatus.REVIEW -> "REVIEW"
                            WifiAuditStatus.UNKNOWN -> "NOT VERIFIED"
                            WifiAuditStatus.BLOCKED -> "BLOCKED"
                        }
                        Text("$status  •  ${finding.title}", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                        Text(finding.detail, color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp)
                    }
                }
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(22.dp),
            colors = CardDefaults.cardColors(containerColor = WifiLabCard)
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("WI-FI PASSPHRASE CHECK", color = MaterialTheme.colorScheme.primary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                Text("Check resistance to common offline guessing patterns", color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.SemiBold)
                OutlinedTextField(
                    value = passphrase,
                    onValueChange = { passphrase = it; auditResult = null },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("Your Wi-Fi passphrase") },
                    visualTransformation = if (showPassphrase) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        TextButton(onClick = { showPassphrase = !showPassphrase }) {
                            Text(if (showPassphrase) "Hide" else "Show")
                        }
                    }
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Button(onClick = { auditResult = WifiPasswordAuditor.audit(passphrase) }, enabled = passphrase.isNotBlank()) {
                        Text("Analyze locally")
                    }
                    TextButton(onClick = { passphrase = ""; auditResult = null; showPassphrase = false }) {
                        Text("Clear")
                    }
                }
                Text(
                    "The passphrase stays in this screen's memory only. It is not saved, uploaded, or used to connect to a network.",
                    color = WifiLabMuted,
                    fontSize = 11.sp
                )
            }
        }

        auditResult?.let { result ->
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(22.dp),
                colors = CardDefaults.cardColors(containerColor = WifiLabCard)
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("ASSESSMENT", color = MaterialTheme.colorScheme.primary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(result.rating, color = MaterialTheme.colorScheme.onSurface, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                        Text("${result.score}/100", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)
                    }
                    LinearProgressIndicator(
                        progress = { result.score / 100f },
                        modifier = Modifier.fillMaxWidth(),
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        "Theoretical entropy ceiling: ${String.format(Locale.US, "%.1f", result.theoreticalEntropyBits)} bits",
                        color = WifiLabMuted,
                        fontSize = 12.sp
                    )
                    result.findings.forEach { finding ->
                        Text("•  $finding", color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                    }
                    Text(
                        "This is a heuristic upper-bound estimate, not a real crack-time prediction. Human-chosen passwords can be much easier to guess than the theoretical number suggests.",
                        color = WifiLabMuted,
                        fontSize = 11.sp
                    )
                }
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(22.dp),
            colors = CardDefaults.cardColors(containerColor = WifiLabCard)
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("ROUTER HARDENING CHECKLIST", color = MaterialTheme.colorScheme.primary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                Text("Mark the settings you have verified in your router admin page.", color = WifiLabMuted, fontSize = 12.sp)
                checklist.forEachIndexed { index, label ->
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        Checkbox(checked = routerChecks[index], onCheckedChange = { routerChecks[index] = it })
                        Text(label, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                    }
                }
                Text("${routerChecks.count { it }} of ${checklist.size} checks confirmed", color = WifiLabMuted, fontSize = 12.sp)
            }
        }

        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun WifiHardwareDiagnosticsCard(assessment: WifiHardwareAssessment) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = WifiLabCard)
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("WIRELESS HARDWARE COMPATIBILITY", color = MaterialTheme.colorScheme.primary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            Text("Chipset: ${assessment.chipsetLabel}", color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.SemiBold)
            Text("AmWF built-in path: ${assessment.amwfBuiltInPathNote}", color = WifiLabMuted, fontSize = 12.sp)
            Text("USB host: ${if (assessment.usbHostStatus == WifiCapabilityStatus.AVAILABLE) "Available" else "Not exposed by Android"}", color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp)
            Text("USB devices attached: ${assessment.connectedUsbDeviceCount}", color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp)
            Text("USB Wi-Fi driver: ${capabilityLabel(assessment.usbAdapterDriverStatus)}", color = WifiLabMuted, fontSize = 12.sp)
            Text("Monitor mode / raw capture: ${capabilityLabel(assessment.monitorModeStatus)}", color = WifiLabMuted, fontSize = 12.sp)
            Text("Root access: Not checked; KAEL has not requested privileged access.", color = WifiLabMuted, fontSize = 11.sp)
            Text(assessment.nextStep, color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp)
        }
    }
}

private fun capabilityLabel(status: WifiCapabilityStatus): String = when (status) {
    WifiCapabilityStatus.AVAILABLE -> "Available"
    WifiCapabilityStatus.NOT_AVAILABLE -> "Unavailable"
    WifiCapabilityStatus.NOT_DETECTED -> "No device detected"
    WifiCapabilityStatus.NOT_COMPATIBLE -> "Not compatible"
    WifiCapabilityStatus.NOT_VERIFIED -> "Not verified"
}

private fun readWifiHardwareAssessment(context: Context): WifiHardwareAssessment {
    val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
    val connectedCount = try {
        usbManager?.deviceList?.size ?: 0
    } catch (_: SecurityException) {
        0
    }
    val socManufacturer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) Build.SOC_MANUFACTURER.orEmpty() else ""
    val socModel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) Build.SOC_MODEL.orEmpty() else ""
    return WifiHardwareCompatibility.assess(
        socManufacturer = socManufacturer,
        socModel = socModel,
        hardware = Build.HARDWARE.orEmpty(),
        board = Build.BOARD.orEmpty(),
        device = Build.DEVICE.orEmpty(),
        usbHostAvailable = context.packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST),
        connectedUsbDeviceCount = connectedCount
    )
}



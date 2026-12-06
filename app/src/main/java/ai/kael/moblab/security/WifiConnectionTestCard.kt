package ai.kael.moblab.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiNetworkSpecifier
import android.os.Build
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp

@Composable
fun WifiConnectionTestCard(context: Context) {
    var ssid by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }
    var useWpa3 by remember { mutableStateOf(false) }
    var authorized by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("Enter a network you own or are authorized to test.") }
    var activeCallback by remember { mutableStateOf<ConnectivityManager.NetworkCallback?>(null) }
    val connectivityManager = remember(context) {
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    }

    DisposableEffect(connectivityManager, activeCallback) {
        onDispose {
            activeCallback?.let {
                runCatching { connectivityManager.unregisterNetworkCallback(it) }
            }
        }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF111B2C))
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                "ONE-TIME WI-FI CONNECTION TEST",
                color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.labelLarge
            )
            Text(
                "Test one passphrase you enter yourself. Android displays its own connection approval. KAEL does not cycle through passwords or retry automatically.",
                color = MaterialTheme.colorScheme.onSurface
            )
            OutlinedTextField(
                value = ssid,
                onValueChange = { ssid = it; status = "Ready when you are." },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Network name (SSID)") }
            )
            OutlinedTextField(
                value = passphrase,
                onValueChange = { passphrase = it; status = "Ready when you are." },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                label = { Text("One passphrase to test") }
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = !useWpa3, onClick = { useWpa3 = false })
                Text("WPA2-Personal")
                RadioButton(selected = useWpa3, onClick = { useWpa3 = true })
                Text("WPA3-Personal")
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = authorized, onCheckedChange = { authorized = it })
                Text("I own this network or have explicit permission to test it.")
            }
            Text(
                status,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodySmall
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    enabled = authorized && activeCallback == null &&
                        WifiConnectionTestInput.validate(ssid, passphrase, Build.VERSION.SDK_INT) == null,
                    onClick = {
                        val validation = WifiConnectionTestInput.validate(ssid, passphrase, Build.VERSION.SDK_INT)
                        if (validation != null) {
                            status = validation
                        } else if (!authorized) {
                            status = "Confirm authorization before testing this network."
                        } else {
                            try {
                                val specifierBuilder = WifiNetworkSpecifier.Builder().setSsid(ssid.trim())
                                if (useWpa3) {
                                    specifierBuilder.setWpa3Passphrase(passphrase)
                                } else {
                                    specifierBuilder.setWpa2Passphrase(passphrase)
                                }
                                val request = NetworkRequest.Builder()
                                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                                    .setNetworkSpecifier(specifierBuilder.build())
                                    .build()
                                val callback = object : ConnectivityManager.NetworkCallback() {
                                    override fun onAvailable(network: Network) {
                                        status = "Android reports the requested Wi-Fi network is available. This confirms the connection request, not internet access."
                                    }

                                    override fun onUnavailable() {
                                        status = "Android could not complete the connection request. This does not prove the passphrase alone was incorrect."
                                        activeCallback = null
                                    }

                                    override fun onLost(network: Network) {
                                        status = "The requested Wi-Fi connection was lost."
                                        activeCallback = null
                                    }
                                }
                                activeCallback = callback
                                status = "Waiting for Android's connection approval…"
                                connectivityManager.requestNetwork(request, callback, 20_000)
                            } catch (error: SecurityException) {
                                status = "Android denied the connection request: permission or platform policy blocked it."
                                activeCallback = null
                            } catch (error: IllegalArgumentException) {
                                status = "This network request is not supported by this Android device."
                                activeCallback = null
                            }
                        }
                    }
                ) {
                    Text("Request connection")
                }
                Button(
                    enabled = activeCallback != null,
                    onClick = {
                        activeCallback?.let { callback ->
                            runCatching { connectivityManager.unregisterNetworkCallback(callback) }
                        }
                        activeCallback = null
                        status = "Connection request stopped."
                    }
                ) {
                    Text("Stop")
                }
            }
            Text(
                "Supported: WPA2/WPA3-Personal on Android 10+. Enterprise, open networks, and automated password lists are not supported. The passphrase is not saved or uploaded.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}

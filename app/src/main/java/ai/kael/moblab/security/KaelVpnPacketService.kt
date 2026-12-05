package ai.kael.moblab.security

import ai.kael.moblab.model.PacketFlowRecord
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class KaelVpnPacketService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var workerThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopCapture()
            stopSelf()
            return START_NOT_STICKY
        }
        startForegroundNotification()
        startCapture()
        return START_STICKY
    }

    private fun startForegroundNotification() {
        val channelId = "kael_packet_lab_vpn"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                channelId,
                "KAEL Packet Lab VPN Inspector",
                NotificationManager.IMPORTANCE_LOW
            )
            nm?.createNotificationChannel(channel)
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, channelId)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notification = builder
            .setContentTitle("KAEL Packet Lab Active")
            .setContentText("Inspecting local packet headers & DNS metadata")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .build()
        startForeground(1001, notification)
    }

    private fun startCapture() {
        if (isRunning.getAndSet(true)) return
        workerThread = Thread({
            try {
                val builder = Builder()
                    .setSession("KAEL Packet Lab")
                    .setMtu(1500)
                    .addAddress("10.215.173.1", 32)
                    .addDnsServer("1.1.1.1")
                    // Route DNS queries through the diagnostic TUN interface so normal browsing stays online
                    .addRoute("1.1.1.1", 32)
                    .addRoute("8.8.8.8", 32)

                vpnInterface = builder.establish()
                val fd = vpnInterface?.fileDescriptor ?: return@Thread
                val input = FileInputStream(fd)
                val packet = ByteArray(32767)

                while (isRunning.get()) {
                    val length = input.read(packet)
                    if (length > 0) {
                        parseIpPacket(packet, length)
                    } else {
                        Thread.sleep(15)
                    }
                }
            } catch (_: Exception) {
            } finally {
                isRunning.set(false)
            }
        }, "KaelPacketLabThread").also { it.start() }
    }

    private fun stopCapture() {
        isRunning.set(false)
        try {
            vpnInterface?.close()
        } catch (_: Exception) {}
        vpnInterface = null
        workerThread?.interrupt()
        workerThread = null
    }

    override fun onDestroy() {
        stopCapture()
        super.onDestroy()
    }

    private fun parseIpPacket(buf: ByteArray, length: Int) {
        if (length < 20) return
        val version = (buf[0].toInt() ushr 4) and 0x0F
        if (version != 4) return

        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (length < ihl) return

        val protocolNum = buf[9].toInt() and 0xFF
        val srcIp = "${buf[12].toInt() and 0xFF}.${buf[13].toInt() and 0xFF}.${buf[14].toInt() and 0xFF}.${buf[15].toInt() and 0xFF}"
        val dstIp = "${buf[16].toInt() and 0xFF}.${buf[17].toInt() and 0xFF}.${buf[18].toInt() and 0xFF}.${buf[19].toInt() and 0xFF}"

        var srcPort = 0
        var dstPort = 0
        var dnsDomain: String? = null
        var tlsSni: String? = null

        val protoLabel = when (protocolNum) {
            6 -> "TCP"
            17 -> "UDP"
            1 -> "ICMP"
            else -> "IP($protocolNum)"
        }

        if ((protocolNum == 6 || protocolNum == 17) && length >= ihl + 4) {
            srcPort = ((buf[ihl].toInt() and 0xFF) shl 8) or (buf[ihl + 1].toInt() and 0xFF)
            dstPort = ((buf[ihl + 2].toInt() and 0xFF) shl 8) or (buf[ihl + 3].toInt() and 0xFF)
        }

        if (protocolNum == 17 && (dstPort == 53 || srcPort == 53) && length > ihl + 20) {
            dnsDomain = extractDnsQName(buf, ihl + 8 + 12, length)
        } else if (protocolNum == 6 && dstPort == 443 && length > ihl + 20) {
            val tcpHeaderLen = ((buf[ihl + 12].toInt() ushr 4) and 0x0F) * 4
            val payloadOffset = ihl + tcpHeaderLen
            if (length > payloadOffset + 43) {
                tlsSni = extractTlsSni(buf, payloadOffset, length)
            }
        }

        val record = PacketFlowRecord(
            id = seqId.incrementAndGet(),
            timestampMs = System.currentTimeMillis(),
            protocol = protoLabel,
            sourceIp = srcIp,
            sourcePort = srcPort,
            destIp = dstIp,
            destPort = dstPort,
            packetBytes = length,
            dnsQueryDomain = dnsDomain,
            tlsSniHostname = tlsSni,
            direction = "OUTBOUND"
        )
        appendFlowRecord(record)
    }

    private fun extractDnsQName(buf: ByteArray, startOffset: Int, totalLen: Int): String? {
        val parts = mutableListOf<String>()
        var idx = startOffset
        while (idx < totalLen) {
            val labelLen = buf[idx].toInt() and 0xFF
            if (labelLen == 0) break
            if (labelLen > 63 || idx + 1 + labelLen > totalLen) return null
            val label = String(buf, idx + 1, labelLen, Charsets.US_ASCII)
            parts.add(label)
            idx += 1 + labelLen
        }
        return parts.takeIf { it.isNotEmpty() }?.joinToString(".")
    }

    private fun extractTlsSni(buf: ByteArray, offset: Int, totalLen: Int): String? {
        // Check TLS Handshake (0x16) and ClientHello (0x01)
        if (buf[offset].toInt() != 0x16) return null
        if (offset + 5 >= totalLen || buf[offset + 5].toInt() != 0x01) return null
        return try {
            val bb = ByteBuffer.wrap(buf, offset, totalLen - offset)
            val ascii = String(buf, offset, (totalLen - offset).coerceAtMost(512), Charsets.ISO_8859_1)
            val regex = Regex("[a-zA-Z0-9-]+(\\.[a-zA-Z0-9-]+)+")
            regex.find(ascii)?.value
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        const val ACTION_START = "ai.kael.moblab.VPN_START"
        const val ACTION_STOP = "ai.kael.moblab.VPN_STOP"

        val isRunning = AtomicBoolean(false)
        private val seqId = AtomicLong(0)
        private val _flows = MutableStateFlow<List<PacketFlowRecord>>(emptyList())
        val flows: StateFlow<List<PacketFlowRecord>> = _flows

        fun appendFlowRecord(record: PacketFlowRecord) {
            val current = _flows.value
            _flows.value = (listOf(record) + current).take(250)
        }

        fun clearFlows() {
            _flows.value = emptyList()
        }
    }
}

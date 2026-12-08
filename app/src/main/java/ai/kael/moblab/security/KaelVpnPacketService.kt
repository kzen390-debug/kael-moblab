package ai.kael.moblab.security

import ai.kael.moblab.model.PacketFlowRecord
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import java.net.InetSocketAddress
import android.os.Build
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class KaelVpnPacketService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var workerThread: Thread? = null
    private var dnsExecutor: ExecutorService? = null
    private val writeLock = Any()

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
            .setContentTitle("KAEL Traffic Inspector Active")
            .setContentText("Logging local phone DNS lookups while keeping internet online")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(1001, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1001, notification)
        }
    }

    private fun startCapture() {
        if (isRunning.getAndSet(true)) return
        _isRunningFlow.value = true
        dnsExecutor = Executors.newFixedThreadPool(4)

        workerThread = Thread({
            try {
                val builder = Builder()
                    .setSession("KAEL Traffic Inspector")
                    .setMtu(1500)
                    .addAddress("10.215.173.1", 32)
                    .addDnsServer("1.1.1.1")
                    .addDnsServer("8.8.8.8")
                    // Route only DNS resolver IPs through the local TUN so normal browsing stays fast & online
                    .addRoute("1.1.1.1", 32)
                    .addRoute("8.8.8.8", 32)

                vpnInterface = builder.establish()
                val fd = vpnInterface?.fileDescriptor ?: return@Thread
                val input = FileInputStream(fd)
                val output = FileOutputStream(fd)
                val packet = ByteArray(32767)

                while (isRunning.get()) {
                    val length = input.read(packet)
                    if (length > 0) {
                        val copy = packet.copyOf(length)
                        parseAndForwardIpPacket(copy, length, output)
                    } else {
                        Thread.sleep(15)
                    }
                }
            } catch (_: Exception) {
            } finally {
                isRunning.set(false)
                _isRunningFlow.value = false
            }
        }, "KaelPacketLabThread").also { it.start() }
    }

    private fun stopCapture() {
        isRunning.set(false)
        _isRunningFlow.value = false
        try {
            vpnInterface?.close()
        } catch (_: Exception) {}
        vpnInterface = null
        workerThread?.interrupt()
        workerThread = null
        try {
            dnsExecutor?.shutdownNow()
        } catch (_: Exception) {}
        dnsExecutor = null
    }

    override fun onDestroy() {
        stopCapture()
        super.onDestroy()
    }

    private fun parseAndForwardIpPacket(buf: ByteArray, length: Int, tunOutput: FileOutputStream) {
        if (length < 20) return
        val version = (buf[0].toInt() ushr 4) and 0x0F
        if (version != 4) return

        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (length < ihl) return

        val protocolNum = buf[9].toInt() and 0xFF
        val srcIpBytes = buf.copyOfRange(12, 16)
        val dstIpBytes = buf.copyOfRange(16, 20)
        val srcIp = "${srcIpBytes[0].toInt() and 0xFF}.${srcIpBytes[1].toInt() and 0xFF}.${srcIpBytes[2].toInt() and 0xFF}.${srcIpBytes[3].toInt() and 0xFF}"
        val dstIp = "${dstIpBytes[0].toInt() and 0xFF}.${dstIpBytes[1].toInt() and 0xFF}.${dstIpBytes[2].toInt() and 0xFF}.${dstIpBytes[3].toInt() and 0xFF}"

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

        if (protocolNum == 17 && dstPort == 53 && length > ihl + 8) {
            val dnsPayloadOffset = ihl + 8
            if (length > dnsPayloadOffset + 12) {
                dnsDomain = extractDnsQName(buf, dnsPayloadOffset + 12, length)
            }
            // Forward UDP/53 DNS query upstream via protected socket so internet browsing works seamlessly
            val dnsPayload = buf.copyOfRange(dnsPayloadOffset, length)
            dnsExecutor?.execute {
                forwardUdpDnsAndReply(
                    srcIpBytes = srcIpBytes,
                    srcPort = srcPort,
                    dstIpBytes = dstIpBytes,
                    dstPort = dstPort,
                    dnsQuery = dnsPayload,
                    tunOutput = tunOutput
                )
            }
        } else if (protocolNum == 6 && dstPort == 443 && length > ihl + 20) {
            val tcpHeaderLen = ((buf[ihl + 12].toInt() ushr 4) and 0x0F) * 4
            val payloadOffset = ihl + tcpHeaderLen
            if (length > payloadOffset + 43) {
                tlsSni = Sniffer.parseTlsSni(buf, payloadOffset, length)
            }
        }
        val cm = getSystemService(ConnectivityManager::class.java)
        if (srcPort > 0 && dstPort > 0) {
            runCatching {
                Sniffer.resolveOwnerUid(
                    cm = cm,
                    protocol = protocolNum,
                    local = InetSocketAddress(InetAddress.getByAddress(srcIpBytes), srcPort),
                    remote = InetSocketAddress(InetAddress.getByAddress(dstIpBytes), dstPort)
                )
            }
        }

        val record = PacketFlowRecord(
            id = seqId.incrementAndGet(),
            timestampMs = System.currentTimeMillis(),
            protocol = if (dnsDomain != null) "DNS" else protoLabel,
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

    private fun forwardUdpDnsAndReply(
        srcIpBytes: ByteArray,
        srcPort: Int,
        dstIpBytes: ByteArray,
        dstPort: Int,
        dnsQuery: ByteArray,
        tunOutput: FileOutputStream
    ) {
        var socket: DatagramSocket? = null
        try {
            socket = DatagramSocket()
            if (!protect(socket)) return
            socket.soTimeout = 2500

            val upstreamAddr = InetAddress.getByAddress(dstIpBytes)
            val reqPacket = DatagramPacket(dnsQuery, dnsQuery.size, upstreamAddr, dstPort)
            socket.send(reqPacket)

            val respBuf = ByteArray(4096)
            val respPacket = DatagramPacket(respBuf, respBuf.size)
            socket.receive(respPacket)

            val dnsResponse = respBuf.copyOf(respPacket.length)
            val ipUdpPacket = buildIpv4UdpPacket(
                srcIp = dstIpBytes,
                srcPort = dstPort,
                dstIp = srcIpBytes,
                dstPort = srcPort,
                payload = dnsResponse
            )
            synchronized(writeLock) {
                if (isRunning.get()) {
                    tunOutput.write(ipUdpPacket)
                }
            }
        } catch (_: Exception) {
        } finally {
            try {
                socket?.close()
            } catch (_: Exception) {}
        }
    }

    private fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val ipHeaderLen = 20
        val udpHeaderLen = 8
        val totalLen = ipHeaderLen + udpHeaderLen + payload.size
        val pkt = ByteArray(totalLen)

        // IPv4 Header
        pkt[0] = 0x45.toByte() // Version 4, IHL 5
        pkt[1] = 0x00
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[4] = 0x00
        pkt[5] = 0x00
        pkt[6] = 0x40.toByte() // Don't Fragment
        pkt[7] = 0x00
        pkt[8] = 64.toByte()   // TTL
        pkt[9] = 17.toByte()   // UDP
        pkt[10] = 0x00
        pkt[11] = 0x00
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)

        // Compute IPv4 Header Checksum
        var sum = 0
        var i = 0
        while (i < ipHeaderLen) {
            val word = ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val checksum = sum.inv() and 0xFFFF
        pkt[10] = ((checksum ushr 8) and 0xFF).toByte()
        pkt[11] = (checksum and 0xFF).toByte()

        // UDP Header
        val udpLen = udpHeaderLen + payload.size
        pkt[20] = ((srcPort ushr 8) and 0xFF).toByte()
        pkt[21] = (srcPort and 0xFF).toByte()
        pkt[22] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[23] = (dstPort and 0xFF).toByte()
        pkt[24] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[25] = (udpLen and 0xFF).toByte()
        pkt[26] = 0x00 // UDP checksum optional for IPv4
        pkt[27] = 0x00

        System.arraycopy(payload, 0, pkt, 28, payload.size)
        return pkt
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



    companion object {
        const val ACTION_START = "ai.kael.moblab.VPN_START"
        const val ACTION_STOP = "ai.kael.moblab.VPN_STOP"

        val isRunning = AtomicBoolean(false)
        private val _isRunningFlow = MutableStateFlow(false)
        val isRunningFlow: StateFlow<Boolean> = _isRunningFlow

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

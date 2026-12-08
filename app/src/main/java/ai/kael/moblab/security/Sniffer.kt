package ai.kael.moblab.security

import android.net.ConnectivityManager
import android.os.Build
import java.net.InetSocketAddress

object Sniffer {
    /**
     * Resolves the owning local app UID for a 4-tuple.
     * Guarded behind API 29 (Build.VERSION_CODES.Q) to preserve minSdk 28 compatibility.
     */
    fun resolveOwnerUid(
        cm: ConnectivityManager?,
        protocol: Int,
        local: InetSocketAddress,
        remote: InetSocketAddress
    ): Int {
        if (cm == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        return runCatching { cm.getConnectionOwnerUid(protocol, local, remote) }.getOrDefault(-1)
    }

    /** Parses RFC 6066 SNI extension (type 0x0000) from a TLS ClientHello record. */
    fun parseTlsSni(buf: ByteArray, offset: Int, limit: Int): String? {
        if (offset + 43 >= limit || buf[offset].toInt() != 0x16 || buf[offset + 5].toInt() != 0x01) return null
        var pos = offset + 43
        if (pos >= limit) return null
        pos += 1 + (buf[pos].toInt() and 0xFF) // session ID
        if (pos + 2 > limit) return null
        pos += 2 + (((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)) // cipher suites
        if (pos + 1 > limit) return null
        pos += 1 + (buf[pos].toInt() and 0xFF) // compression methods
        if (pos + 2 > limit) return null
        val extLen = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
        val extEnd = (pos + 2 + extLen).coerceAtMost(limit)
        pos += 2
        while (pos + 4 <= extEnd) {
            val type = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
            val len = ((buf[pos + 2].toInt() and 0xFF) shl 8) or (buf[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + len > extEnd) break
            if (type == 0x0000 && len > 5) {
                val nameLen = ((buf[pos + 3].toInt() and 0xFF) shl 8) or (buf[pos + 4].toInt() and 0xFF)
                if (pos + 5 + nameLen <= extEnd) {
                    return String(buf, pos + 5, nameLen, Charsets.US_ASCII)
                }
            }
            pos += len
        }
        return null
    }
}

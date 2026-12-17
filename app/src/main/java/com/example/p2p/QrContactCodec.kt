package com.example.p2p

import android.graphics.Bitmap
import android.graphics.Color
import com.example.data.local.LocalIdentityEntity
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder

data class ParsedPeerQr(
    val nodeId: String,
    val displayName: String,
    val ipAddress: String?,
    val port: Int,
    val onionAddress: String,
    val publicKeyHex: String,
    val fingerprint: String,
    val isParanoidQr: Boolean
)

/**
 * Encodes and parses AetherMesh QR Contact Cards in both Normal (LAN + Onion)
 * and Ultra-Paranoid (Onion-Only, IP stripped) modes.
 */
object QrContactCodec {

    private fun enc(value: String): String = URLEncoder.encode(value, "UTF-8")
    private fun dec(value: String): String = URLDecoder.decode(value, "UTF-8")

    fun buildContactUri(
        identity: LocalIdentityEntity,
        lanIp: String,
        listenPort: Int,
        realOnionAddress: String?,
        paranoidQr: Boolean
    ): String {
        val onion = realOnionAddress?.takeIf { it.endsWith(".onion") } ?: identity.onionAddress
        val params = linkedMapOf(
            "v" to "1",
            "mode" to if (paranoidQr) "paranoid" else "normal",
            "id" to identity.nodeId,
            "name" to identity.displayName,
            "onion" to onion,
            "port" to if (paranoidQr) "42420" else listenPort.toString(),
            "pk" to identity.publicKeyHex,
            "fp" to identity.fingerprint
        )
        // Never embed clearnet LAN/public IP inside Paranoid QR cards
        if (!paranoidQr && lanIp.isNotBlank()) {
            params["ip"] = lanIp
        }
        val query = params.entries.joinToString("&") { "${enc(it.key)}=${enc(it.value)}" }
        return "aethermesh://peer?$query"
    }

    fun parseContactUri(raw: String): ParsedPeerQr? {
        val trimmed = raw.trim()
        // QR payloads are untrusted input and are scanned before a TCP HELLO is sent.
        if (trimmed.isEmpty() || trimmed.length > MAX_CONTACT_URI_LENGTH) return null

        return runCatching {
            val uri = URI(trimmed)
            when (uri.scheme?.lowercase()) {
                "aethermesh" -> {
                    if (uri.authority != "peer") return null
                    val queryParams = parseQuery(uri.rawQuery)
                    if (queryParams["v"] != "1") return null
                    val nodeId = queryParams["id"]?.takeIf { it.isNotBlank() } ?: return null
                    val name = queryParams["name"]?.takeIf { it.isNotBlank() } ?: "Peer ${nodeId.take(6)}"
                    val mode = queryParams["mode"] ?: "normal"
                    if (mode != "normal" && mode != "paranoid") return null
                    val ip = queryParams["ip"]?.takeIf { it.isNotBlank() }
                    if (ip != null && !isUsableIpv4Literal(ip)) return null
                    val port = queryParams["port"]?.toIntOrNull()?.takeIf(::isValidPort) ?: return null
                    val onion = queryParams["onion"]?.takeIf(::isValidOnionV3Address) ?: return null
                    val pk = queryParams["pk"]?.takeIf { it.isNotBlank() } ?: nodeId
                    val fp = queryParams["fp"] ?: ""
                    ParsedPeerQr(
                        nodeId = nodeId,
                        displayName = name,
                        ipAddress = ip,
                        port = port,
                        onionAddress = onion,
                        publicKeyHex = pk,
                        fingerprint = fp,
                        isParanoidQr = mode == "paranoid" || ip == null
                    )
                }
                "aether" -> {
                    // Legacy format: accept numeric IPv4 or .onion only; never trigger DNS lookup.
                    val nodeId = uri.userInfo?.takeIf { it.isNotBlank() } ?: return null
                    val host = uri.host?.takeIf { it.isNotBlank() } ?: return null
                    val port = when {
                        uri.port == -1 -> 42420
                        isValidPort(uri.port) -> uri.port
                        else -> return null
                    }
                    val isOnion = isValidOnionV3Address(host)
                    if (!isOnion && !isUsableIpv4Literal(host)) return null
                    ParsedPeerQr(
                        nodeId = nodeId,
                        displayName = "Peer ${nodeId.take(6)}",
                        ipAddress = if (isOnion) null else host,
                        port = port,
                        onionAddress = if (isOnion) host else "${nodeId.take(16).lowercase()}.onion",
                        publicKeyHex = nodeId,
                        fingerprint = "",
                        isParanoidQr = isOnion
                    )
                }
                else -> null
            }
        }.getOrNull()
    }

    private fun isValidPort(port: Int): Boolean = port in 1..65_535

    /** Only accept Tor v3 hostname syntax; arbitrary DNS names must never reach the SOCKS dialer. */
    private fun isValidOnionV3Address(host: String): Boolean {
        val suffix = ".onion"
        if (host.length != 56 + suffix.length || !host.endsWith(suffix, ignoreCase = true)) return false
        return host.substring(0, 56).all { it in 'a'..'z' || it in '2'..'7' }
    }

    /** Numeric-only validation: do not use InetAddress.getByName(), which may perform DNS. */
    private fun isUsableIpv4Literal(host: String): Boolean {
        val octets = host.split('.')
        if (octets.size != 4) return false
        val values = octets.map { part ->
            if (part.isEmpty() || part.length > 3 || (part.length > 1 && part[0] == '0') ||
                part.any { it !in '0'..'9' }
            ) return false
            part.toIntOrNull()?.takeIf { it in 0..255 } ?: return false
        }
        // These addresses cannot identify a remote peer and can target local/system services.
        return values[0] != 0 && values[0] != 127 && values[0] < 224 &&
            !(values[0] == 169 && values[1] == 254) &&
            values != listOf(255, 255, 255, 255)
    }

    private const val MAX_CONTACT_URI_LENGTH = 2_048

    private fun parseQuery(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val result = linkedMapOf<String, String>()
        for (pair in rawQuery.split("&")) {
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val key = dec(pair.substring(0, idx))
                val value = dec(pair.substring(idx + 1))
                require(key !in result) { "Duplicate QR parameter" }
                result[key] = value
            }
        }
        return result
    }

    fun generateQrBitmap(payload: String, sizePx: Int = 640): Bitmap {
        val hints = mapOf(
            EncodeHintType.MARGIN to 2,
            EncodeHintType.CHARACTER_SET to "UTF-8"
        )
        val matrix = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val width = matrix.width
        val height = matrix.height
        val pixels = IntArray(width * height)
        for (y in 0 until height) {
            val offset = y * width
            for (x in 0 until width) {
                pixels[offset + x] = if (matrix[x, y]) Color.BLACK else Color.WHITE
            }
        }
        return Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888).apply {
            setPixels(pixels, 0, width, 0, 0, width, height)
        }
    }
}

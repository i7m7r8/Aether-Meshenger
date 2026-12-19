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
    val isParanoidQr: Boolean,
    val publicIp: String? = null,
    val publicPort: Int = 0,
    val bundleSig: String = ""
)

object QrContactCodec {

    private fun enc(value: String): String = URLEncoder.encode(value, "UTF-8")
    private fun dec(value: String): String = URLDecoder.decode(value, "UTF-8")

    fun buildContactUri(
        identity: LocalIdentityEntity,
        lanIp: String,
        listenPort: Int,
        realOnionAddress: String?,
        paranoidQr: Boolean,
        publicIp: String? = null,
        publicPort: Int = 0,
        bundleSig: String = ""
    ): String {
        val onion = realOnionAddress?.takeIf { it.endsWith(".onion") } ?: identity.onionAddress
        val params = linkedMapOf(
            "v" to "2",
            "mode" to if (paranoidQr) "paranoid" else "normal",
            "id" to identity.nodeId,
            "name" to identity.displayName,
            "onion" to onion,
            "port" to EndpointPolicy.LISTEN_PORT.toString(), // v1.1.9: QR LAN port canonical
            "pk" to identity.publicBundle,
            "fp" to identity.fingerprint
        )
        if (bundleSig.isNotBlank()) params["bsig"] = bundleSig
        if (!paranoidQr) {
            // Only advertise a usable LAN IP (never VPN/CGNAT/loopback).
            if (EndpointPolicy.isWifiLanIp(lanIp)) params["ip"] = lanIp
            if (!publicIp.isNullOrBlank() && publicPort > 0) {
                params["pub"] = "$publicIp:$publicPort"
            }
        }
        val query = params.entries.joinToString("&") { "${enc(it.key)}=${enc(it.value)}" }
        return "aethermesh://peer?$query"
    }

    fun parseContactUri(raw: String): ParsedPeerQr? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null

        return runCatching {
            val uri = URI(trimmed)
            when (uri.scheme?.lowercase()) {
                "aethermesh" -> {
                    if (uri.authority != "peer") return null
                    val queryParams = parseQuery(uri.rawQuery)
                    // Canonicalize valid ids; legacy/non-40hex ids parse
                    // through and are rejected visibly at add time.
                    val nodeId = NodeIdPolicy.canonical(queryParams["id"])
                        ?: queryParams["id"]?.trim()?.lowercase()?.takeIf { it.isNotBlank() }
                        ?: return null
                    val name = queryParams["name"]?.takeIf { it.isNotBlank() } ?: "Peer ${nodeId.take(6)}"
                    val mode = queryParams["mode"] ?: "normal"
                    val ip = queryParams["ip"]?.takeIf { it.isNotBlank() }
                    // v1.1.9: a LAN QR port is always canonical 42420,
                    // whatever ephemeral port an older build emitted.
                    val port = if (EndpointPolicy.isUsableLanIp(ip)) {
                        EndpointPolicy.LISTEN_PORT
                    } else {
                        queryParams["port"]?.toIntOrNull() ?: EndpointPolicy.LISTEN_PORT
                    }
                    val pubParts = queryParams["pub"]?.split(":")
                    val pubIp = pubParts?.getOrNull(0)?.takeIf { it.isNotBlank() }
                    val pubPort = pubParts?.getOrNull(1)?.toIntOrNull() ?: 0
                    val onion = queryParams["onion"]?.takeIf { it.isNotBlank() } ?: ""
                    // pk carries the v2 public-key bundle (Ed25519+X25519+ML-KEM-768);
                    // repository verifies nodeId binding before trusting it.
                    val pk = queryParams["pk"]?.takeIf { it.isNotBlank() } ?: ""
                    val fp = queryParams["fp"] ?: ""
                    ParsedPeerQr(
                        nodeId = nodeId,
                        displayName = name,
                        ipAddress = ip ?: pubIp,
                        port = if (ip != null) port else if (pubPort > 0) pubPort else port,
                        onionAddress = onion,
                        publicKeyHex = pk,
                        fingerprint = fp,
                        isParanoidQr = mode == "paranoid" || (ip == null && pubIp == null),
                        publicIp = pubIp,
                        publicPort = pubPort,
                        bundleSig = queryParams["bsig"] ?: ""
                    )
                }
                "aether" -> {
                    val nodeId = NodeIdPolicy.canonical(uri.userInfo)
                        ?: uri.userInfo?.trim()?.lowercase()?.takeIf { it.isNotBlank() }
                        ?: return null
                    val host = uri.host?.takeIf { it.isNotBlank() } ?: return null
                    val isOnion = host.endsWith(".onion", ignoreCase = true)
                    val port = when {
                        EndpointPolicy.isUsableLanIp(host) -> EndpointPolicy.LISTEN_PORT
                        uri.port > 0 -> uri.port
                        else -> EndpointPolicy.LISTEN_PORT
                    }
                    ParsedPeerQr(
                        nodeId = nodeId,
                        displayName = "Peer ${nodeId.take(6)}",
                        ipAddress = if (isOnion) null else host,
                        port = port,
                        onionAddress = if (isOnion) host else "",
                        publicKeyHex = "",
                        fingerprint = "",
                        isParanoidQr = isOnion
                    )
                }
                else -> null
            }
        }.getOrNull()
    }

    private fun parseQuery(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val result = linkedMapOf<String, String>()
        for (pair in rawQuery.split("&")) {
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val key = dec(pair.substring(0, idx))
                val value = dec(pair.substring(idx + 1))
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

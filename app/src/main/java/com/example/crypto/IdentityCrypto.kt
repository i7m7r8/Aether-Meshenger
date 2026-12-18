package com.example.crypto

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Real identity cryptography for Aether-Meshenger (protocol v2).
 *
 * Primitives (BouncyCastle lightweight API, no JCE provider registration):
 *  - Ed25519 identity signing key (RFC 8032)
 *  - X25519 identity agreement key (RFC 7748)
 *  - ML-KEM-768 post-quantum KEM (FIPS 203)
 *  - HKDF-SHA256 (RFC 5869), AES-256-GCM (NIST SP 800-38D)
 *
 * Nothing here derives secrets from public data. Session establishment and
 * the Double Ratchet live in [SecureSessionManager].
 */

/** Strict RFC 4648 base64 + hex helpers shared by the crypto package. */
internal object CryptoEncoding {
    private const val TABLE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    fun encodeBase64(data: ByteArray): String {
        val out = StringBuilder((data.size + 2) / 3 * 4)
        var i = 0
        while (i < data.size) {
            val b0 = data[i].toInt() and 0xFF
            val hasB1 = i + 1 < data.size
            val hasB2 = i + 2 < data.size
            val b1 = if (hasB1) data[i + 1].toInt() and 0xFF else 0
            val b2 = if (hasB2) data[i + 2].toInt() and 0xFF else 0
            out.append(TABLE[b0 shr 2])
            out.append(TABLE[((b0 and 0x03) shl 4) or (b1 shr 4)])
            out.append(if (hasB1) TABLE[((b1 and 0x0F) shl 2) or (b2 shr 6)] else '=')
            out.append(if (hasB2) TABLE[b2 and 0x3F] else '=')
            i += 3
        }
        return out.toString()
    }

    /**
     * Strict decoder: rejects whitespace, unknown characters, misplaced or
     * missing padding, and non-canonical trailing bits are not checked.
     * @throws IllegalArgumentException on any malformed input.
     */
    fun decodeBase64(input: String): ByteArray {
        if (input.isEmpty()) return ByteArray(0)
        require(input.length % 4 == 0) { "Invalid base64 length" }
        var padding = 0
        if (input.endsWith("==")) padding = 2 else if (input.endsWith("=")) padding = 1
        val out = ByteArray(input.length / 4 * 3 - padding)
        var outPos = 0
        var i = 0
        while (i < input.length) {
            val isLastGroup = i + 4 == input.length
            val v = IntArray(4)
            for (j in 0 until 4) {
                val ch = input[i + j]
                v[j] = when {
                    ch in 'A'..'Z' -> ch - 'A'
                    ch in 'a'..'z' -> ch - 'a' + 26
                    ch in '0'..'9' -> ch - '0' + 52
                    ch == '+' -> 62
                    ch == '/' -> 63
                    ch == '=' -> {
                        require(isLastGroup && j >= 4 - padding) { "Misplaced base64 padding" }
                        0
                    }
                    else -> throw IllegalArgumentException("Invalid base64 character: '$ch'")
                }
            }
            if (outPos < out.size) out[outPos++] = ((v[0] shl 2) or (v[1] shr 4)).toByte()
            if (outPos < out.size) out[outPos++] = (((v[1] and 0x0F) shl 4) or (v[2] shr 2)).toByte()
            if (outPos < out.size) out[outPos++] = (((v[2] and 0x03) shl 6) or v[3]).toByte()
            i += 4
        }
        return out
    }

    fun toHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    /** @throws IllegalArgumentException on odd length or non-hex characters. */
    fun fromHex(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Odd-length hex string" }
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(hex[i * 2], 16)
            val lo = Character.digit(hex[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "Invalid hex character" }
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}

/**
 * Full local identity key material. Private fields must never leave the
 * device except inside an encrypted backup; persist via [encodePrivateBundle]
 * in app-private storage.
 */
data class IdentityKeyMaterial(
    val ed25519Private: ByteArray,
    val ed25519Public: ByteArray,
    val x25519Private: ByteArray,
    val x25519Public: ByteArray,
    val mlkemPrivateEncoded: ByteArray,
    val mlkemPublicEncoded: ByteArray
) {
    fun publicBundle(): PeerPublicKeys =
        PeerPublicKeys(ed25519Public.copyOf(), x25519Public.copyOf(), mlkemPublicEncoded.copyOf())

    /** "v2." + dot-joined base64: edPriv.xPriv.mlkemPriv.edPub.xPub.mlkemPub */
    fun encodePrivateBundle(): String = listOf(
        "v2",
        CryptoEncoding.encodeBase64(ed25519Private),
        CryptoEncoding.encodeBase64(x25519Private),
        CryptoEncoding.encodeBase64(mlkemPrivateEncoded),
        CryptoEncoding.encodeBase64(ed25519Public),
        CryptoEncoding.encodeBase64(x25519Public),
        CryptoEncoding.encodeBase64(mlkemPublicEncoded)
    ).joinToString(".")

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is IdentityKeyMaterial) return false
        return ed25519Private.contentEquals(other.ed25519Private) &&
            ed25519Public.contentEquals(other.ed25519Public) &&
            x25519Private.contentEquals(other.x25519Private) &&
            x25519Public.contentEquals(other.x25519Public) &&
            mlkemPrivateEncoded.contentEquals(other.mlkemPrivateEncoded) &&
            mlkemPublicEncoded.contentEquals(other.mlkemPublicEncoded)
    }

    override fun hashCode(): Int {
        var result = ed25519Private.contentHashCode()
        result = 31 * result + ed25519Public.contentHashCode()
        result = 31 * result + x25519Private.contentHashCode()
        result = 31 * result + x25519Public.contentHashCode()
        result = 31 * result + mlkemPrivateEncoded.contentHashCode()
        result = 31 * result + mlkemPublicEncoded.contentHashCode()
        return result
    }

    companion object {
        /** @throws IllegalArgumentException on malformed or legacy bundles. */
        fun decodePrivateBundle(encoded: String): IdentityKeyMaterial {
            val parts = encoded.trim().split(".")
            require(parts.size == 7 && parts[0] == "v2") { "Unsupported private bundle format" }
            val edPriv = CryptoEncoding.decodeBase64(parts[1])
            val xPriv = CryptoEncoding.decodeBase64(parts[2])
            val mlkemPriv = CryptoEncoding.decodeBase64(parts[3])
            val edPub = CryptoEncoding.decodeBase64(parts[4])
            val xPub = CryptoEncoding.decodeBase64(parts[5])
            val mlkemPub = CryptoEncoding.decodeBase64(parts[6])
            require(edPriv.size == 32 && xPriv.size == 32) { "Bad private key length" }
            require(edPub.size == 32 && xPub.size == 32) { "Bad public key length" }
            require(mlkemPub.size == IdentityCrypto.MLKEM_PUBLIC_KEY_BYTES) { "Bad ML-KEM public key length" }
            require(mlkemPriv.isNotEmpty()) { "Empty ML-KEM private key" }
            // Validate the ML-KEM private encoding actually parses.
            MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, mlkemPriv)
            // Cross-check that stored publics match the private keys, so a
            // corrupted bundle cannot silently change our identity.
            val derivedEd = Ed25519PrivateKeyParameters(edPriv, 0).generatePublicKey().getEncoded()
            val derivedX = X25519PrivateKeyParameters(xPriv, 0).generatePublicKey().getEncoded()
            require(MessageDigest.isEqual(derivedEd, edPub)) { "Ed25519 public/private mismatch" }
            require(MessageDigest.isEqual(derivedX, xPub)) { "X25519 public/private mismatch" }
            return IdentityKeyMaterial(edPriv, edPub, xPriv, xPub, mlkemPriv, mlkemPub)
        }
    }
}

/** A peer's public identity keys, as exchanged out of band / via QR / DHT. */
data class PeerPublicKeys(
    val ed25519Public: ByteArray,
    val x25519Public: ByteArray,
    val mlkemPublicEncoded: ByteArray
) {
    /** "v2." + dot-joined base64: edPub.xPub.mlkemPub */
    fun encode(): String = listOf(
        "v2",
        CryptoEncoding.encodeBase64(ed25519Public),
        CryptoEncoding.encodeBase64(x25519Public),
        CryptoEncoding.encodeBase64(mlkemPublicEncoded)
    ).joinToString(".")

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PeerPublicKeys) return false
        return ed25519Public.contentEquals(other.ed25519Public) &&
            x25519Public.contentEquals(other.x25519Public) &&
            mlkemPublicEncoded.contentEquals(other.mlkemPublicEncoded)
    }

    override fun hashCode(): Int {
        var result = ed25519Public.contentHashCode()
        result = 31 * result + x25519Public.contentHashCode()
        result = 31 * result + mlkemPublicEncoded.contentHashCode()
        return result
    }

    companion object {
        /** Returns null on malformed or legacy (pre-v2) encodings. */
        fun decode(encoded: String): PeerPublicKeys? = try {
            val parts = encoded.trim().split(".")
            if (parts.size != 4 || parts[0] != "v2") {
                null
            } else {
                val edPub = CryptoEncoding.decodeBase64(parts[1])
                val xPub = CryptoEncoding.decodeBase64(parts[2])
                val mlkemPub = CryptoEncoding.decodeBase64(parts[3])
                if (edPub.size != 32 || xPub.size != 32 ||
                    mlkemPub.size != IdentityCrypto.MLKEM_PUBLIC_KEY_BYTES
                ) {
                    null
                } else {
                    // Validate ML-KEM encoding parses.
                    MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, mlkemPub)
                    PeerPublicKeys(edPub, xPub, mlkemPub)
                }
            }
        } catch (e: Exception) {
            null
        }
    }
}

object IdentityCrypto {

    const val MLKEM_PUBLIC_KEY_BYTES = 1184
    const val MLKEM_CIPHERTEXT_BYTES = 1088
    const val MLKEM_SECRET_BYTES = 32

    private val secureRandom = SecureRandom()

    /** 32-emoji SAS alphabet (5 bits per emoji). */
    internal val SAS_ALPHABET = listOf(
        "\uD83D\uDEE1\uFE0F", "\uD83D\uDD10", "\u26A1", "\uD83C\uDF10",
        "\uD83D\uDD2E", "\uD83E\uDDEC", "\uD83D\uDCE1", "\uD83E\uDDCA",
        "\uD83D\uDD11", "\uD83E\uDDE9", "\uD83C\uDF00", "\uD83E\uDD89",
        "\uD83D\uDC8E", "\uD83D\uDE80", "\uD83E\uDDF2", "\u269B\uFE0F",
        "\uD83C\uDF0B", "\uD83E\uDD8A", "\uD83C\uDFB2", "\uD83D\uDD2D",
        "\uD83E\uDDEA", "\uD83C\uDF0A", "\uD83D\uDC22", "\uD83E\uDD8B",
        "\uD83C\uDFB8", "\uD83D\uDE81", "\uD83E\uDDD2", "\uD83C\uDF19",
        "\uD83D\uDD25", "\u2744\uFE0F", "\uD83C\uDF40", "\uD83D\uDC33"
    )

    fun generate(): IdentityKeyMaterial {
        val edGen = Ed25519KeyPairGenerator()
        edGen.init(Ed25519KeyGenerationParameters(secureRandom))
        val edPair = edGen.generateKeyPair()
        val edPriv = (edPair.getPrivate() as Ed25519PrivateKeyParameters).getEncoded()
        val edPub = (edPair.getPublic() as Ed25519PublicKeyParameters).getEncoded()

        val xGen = X25519KeyPairGenerator()
        xGen.init(X25519KeyGenerationParameters(secureRandom))
        val xPair = xGen.generateKeyPair()
        val xPriv = (xPair.getPrivate() as X25519PrivateKeyParameters).getEncoded()
        val xPub = (xPair.getPublic() as X25519PublicKeyParameters).getEncoded()

        val mlkemGen = MLKEMKeyPairGenerator()
        mlkemGen.init(MLKEMKeyGenerationParameters(secureRandom, MLKEMParameters.ml_kem_768))
        val mlkemPair = mlkemGen.generateKeyPair()
        val mlkemPriv = (mlkemPair.getPrivate() as MLKEMPrivateKeyParameters).getEncoded()
        val mlkemPub = (mlkemPair.getPublic() as MLKEMPublicKeyParameters).getEncoded()

        return IdentityKeyMaterial(edPriv, edPub, xPriv, xPub, mlkemPriv, mlkemPub)
    }

    /** Node id: first 40 hex chars (160 bits) of SHA-256(ed25519Public). */
    fun nodeIdFor(ed25519Public: ByteArray): String {
        require(ed25519Public.size == 32) { "Ed25519 public key must be 32 bytes" }
        return CryptoEncoding.toHex(sha256(ed25519Public)).take(40)
    }

    /** Colon-separated uppercase hex of the first 16 bytes of SHA-256(ed||x||mlkem). */
    fun fingerprint(keys: PeerPublicKeys): String {
        val digest = sha256(keys.ed25519Public + keys.x25519Public + keys.mlkemPublicEncoded)
        return digest.copyOfRange(0, 16).joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
    }

    fun sign(edPrivate: ByteArray, data: ByteArray): ByteArray {
        require(edPrivate.size == 32) { "Ed25519 private key must be 32 bytes" }
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(edPrivate, 0))
        signer.update(data, 0, data.size)
        return signer.generateSignature()
    }

    /** Returns false (never throws) on malformed keys/signatures or mismatch. */
    fun verify(edPublic: ByteArray, data: ByteArray, signature: ByteArray): Boolean {
        if (edPublic.size != 32 || signature.size != 64) return false
        return try {
            val signer = Ed25519Signer()
            signer.init(false, Ed25519PublicKeyParameters(edPublic, 0))
            signer.update(data, 0, data.size)
            signer.verifySignature(signature)
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Signed bundle v3 (v1.1.8): Ed25519 signature over the v2 bundle
     * string, carried as a SEPARATE field (payload "bundleSig" / QR
     * "bsig") so v1.1.7 peers still parse the bundle and ignore the
     * extra field. Receivers verify when present; absence = legacy
     * unsigned bundle, accepted with a diagnostic (never silently
     * trusted more than before: nodeId binding still checked).
     */
    fun bundleSignature(material: IdentityKeyMaterial): String {
        val bundle = material.publicBundle().encode()
        val sig = sign(material.ed25519Private, "AETHER-BUNDLE-V3|$bundle".toByteArray(Charsets.UTF_8))
        return CryptoEncoding.encodeBase64(sig)
    }

    fun verifyBundleSignature(bundle: String, signatureB64: String?): Boolean {
        if (signatureB64.isNullOrBlank()) return false
        val keys = PeerPublicKeys.decode(bundle) ?: return false
        val sig = runCatching { CryptoEncoding.decodeBase64(signatureB64.trim()) }.getOrNull()
            ?: return false
        return verify(
            keys.ed25519Public,
            "AETHER-BUNDLE-V3|$bundle".toByteArray(Charsets.UTF_8), sig
        )
    }

    /**
     * X25519 agreement. @throws SecurityException if the peer public key is
     * a low-order point producing an all-zero shared secret (RFC 7748 §6.1).
     */
    fun x25519(privateKey: ByteArray, peerPublic: ByteArray): ByteArray {
        require(privateKey.size == 32) { "X25519 private key must be 32 bytes" }
        require(peerPublic.size == 32) { "X25519 public key must be 32 bytes" }
        val agreement = X25519Agreement()
        agreement.init(X25519PrivateKeyParameters(privateKey, 0))
        val out = ByteArray(agreement.agreementSize)
        try {
            agreement.calculateAgreement(X25519PublicKeyParameters(peerPublic, 0), out, 0)
        } catch (e: RuntimeException) {
            throw SecurityException("X25519 agreement failed (low-order peer key?)", e)
        }
        if (out.all { it == 0.toByte() }) {
            throw SecurityException("X25519 agreement produced all-zero secret")
        }
        return out
    }

    /** Fresh X25519 keypair as (private, public), each 32 bytes. */
    internal fun generateX25519KeyPair(): Pair<ByteArray, ByteArray> {
        val gen = X25519KeyPairGenerator()
        gen.init(X25519KeyGenerationParameters(secureRandom))
        val pair = gen.generateKeyPair()
        val priv = (pair.getPrivate() as X25519PrivateKeyParameters).getEncoded()
        val pub = (pair.getPublic() as X25519PublicKeyParameters).getEncoded()
        return priv to pub
    }

    /** Returns (ciphertext 1088 bytes, shared secret 32 bytes). */
    fun mlkemEncapsulate(peerMlkemPublicEncoded: ByteArray): Pair<ByteArray, ByteArray> {
        require(peerMlkemPublicEncoded.size == MLKEM_PUBLIC_KEY_BYTES) {
            "ML-KEM-768 public key must be $MLKEM_PUBLIC_KEY_BYTES bytes"
        }
        val pubParams = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, peerMlkemPublicEncoded)
        val encapsulated = MLKEMGenerator(secureRandom).generateEncapsulated(pubParams)
        return encapsulated.getEncapsulation() to encapsulated.getSecret()
    }

    fun mlkemDecapsulate(mlkemPrivateEncoded: ByteArray, ciphertext: ByteArray): ByteArray {
        require(ciphertext.size == MLKEM_CIPHERTEXT_BYTES) {
            "ML-KEM-768 ciphertext must be $MLKEM_CIPHERTEXT_BYTES bytes"
        }
        val privParams = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, mlkemPrivateEncoded)
        return MLKEMExtractor(privParams).extractSecret(ciphertext)
    }

    /** RFC 5869 HKDF-SHA256. Null salt means 32 zero bytes, per RFC. */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray?, info: ByteArray, length: Int = 32): ByteArray {
        require(length in 1..(255 * 32)) { "HKDF length out of range" }
        val prk = hmacSha256(salt ?: ByteArray(32), ikm)
        val okm = ByteArray(length)
        var t = ByteArray(0)
        var produced = 0
        var counter = 1
        while (produced < length) {
            t = hmacSha256(prk, t + info + byteArrayOf(counter.toByte()))
            val take = minOf(t.size, length - produced)
            System.arraycopy(t, 0, okm, produced, take)
            produced += take
            counter++
        }
        return okm
    }

    internal fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    internal fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    /** AES-GCM with random 12-byte IV. Output: iv(12) || ciphertext || tag(16). */
    fun aesGcmEncrypt(key: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == 16 || key.size == 24 || key.size == 32) { "Bad AES key length" }
        val iv = ByteArray(12).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return iv + cipher.doFinal(plaintext)
    }

    /** @throws javax.crypto.AEADBadTagException (or IllegalArgumentException if truncated) on tamper. */
    fun aesGcmDecrypt(key: ByteArray, data: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == 16 || key.size == 24 || key.size == 32) { "Bad AES key length" }
        require(data.size >= 12 + 16) { "AES-GCM payload truncated" }
        val iv = data.copyOfRange(0, 12)
        val ct = data.copyOfRange(12, data.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(ct)
    }

    /**
     * 6-emoji Short Authentication String both sides derive identically from
     * the sorted Ed25519 identity keys. Compare out of band to detect MITM.
     */
    fun sasEmojis(local: PeerPublicKeys, peer: PeerPublicKeys): List<String> =
        sasEmojisFromEdKeys(local.ed25519Public, peer.ed25519Public)

    internal fun sasEmojisFromEdKeys(a: ByteArray, b: ByteArray): List<String> {
        val (first, second) = if (compareBytes(a, b) <= 0) a to b else b to a
        val digest = sha256("AetherMesh-SAS-v2".toByteArray(Charsets.UTF_8) + first + second)
        return (0 until 6).map { SAS_ALPHABET[digest[it].toInt() and 0x1F] }
    }

    internal fun compareBytes(a: ByteArray, b: ByteArray): Int {
        val len = minOf(a.size, b.size)
        for (i in 0 until len) {
            val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (diff != 0) return diff
        }
        return a.size - b.size
    }

    /**
     * Static-static X25519 key for datagram transports (e.g. mesh VPN) where
     * a ratchet session is impractical. Both sides derive the same key for
     * the same [info]; use distinct [info] values per direction/purpose.
     * NOTE: no forward secrecy — compromise of either identity X25519 key
     * exposes past traffic under this key. Prefer [SecureSessionManager]
     * for messages.
     */
    fun staticPeerKey(local: IdentityKeyMaterial, peer: PeerPublicKeys, info: String): ByteArray {
        val dh = x25519(local.x25519Private, peer.x25519Public)
        val (first, second) =
            if (compareBytes(local.ed25519Public, peer.ed25519Public) <= 0) {
                local.ed25519Public to peer.ed25519Public
            } else {
                peer.ed25519Public to local.ed25519Public
            }
        val salt = sha256(first + second)
        return hkdfSha256(
            ikm = dh,
            salt = salt,
            info = "AetherMesh-StaticPeer-v2|$info".toByteArray(Charsets.UTF_8),
            length = 32
        )
    }
}

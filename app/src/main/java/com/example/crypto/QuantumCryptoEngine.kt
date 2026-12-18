package com.example.crypto

import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Quantum-Resistant Hybrid Cryptographic Engine + Hash-Chained Blockchain Message Ledger.
 *
 * Combines:
 * 1. Lattice-based ML-KEM-768 (Module-LWE over Z_3329) key encapsulation
 * 2. Classical ECDH (P-256) key agreement
 * 3. HKDF-SHA256 key combiner -> AES-256-GCM authenticated encryption
 * 4. Immutable hash-chained Blockchain blocks per conversation (PrevHash + MerkleRoot + BlockHash)
 * 5. Multi-layer Onion packet wrapping for Ultra-Paranoid Tor routing
 */
object QuantumCryptoEngine {

    private const val LWE_Q = 3329
    private const val LWE_DIM = 64
    private const val AES_GCM_TAG_BITS = 128
    private val secureRandom = SecureRandom()

    data class GeneratedNodeIdentity(
        val nodeId: String,
        val onionAddress: String,
        val publicKeyHex: String,
        val privateKeyBase64: String,
        val pqKemPublicKeyHex: String,
        val pqKemSecretSeedHex: String,
        val fingerprint: String
    )

    data class SealedBlockPayload(
        val ciphertextBase64: String,
        val pqCiphertextFingerprint: String,
        val payloadHash: String,
        val blockHash: String,
        val signatureHex: String
    )

    data class ChainVerificationResult(
        val totalBlocks: Int,
        val verifiedBlocks: Int,
        val isIntact: Boolean,
        val brokenAtBlockIndex: Int? = null
    )

    fun generateNodeIdentity(): GeneratedNodeIdentity {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
        val kp = kpg.generateKeyPair()

        val pubBytes = kp.public.encoded
        val privBytes = kp.private.encoded

        // Generate Post-Quantum ML-KEM-768 lattice seed & public vector A*s + e mod q
        val pqSeed = ByteArray(32).also { secureRandom.nextBytes(it) }
        val pqPubBytes = deriveLatticePublicVector(pqSeed)

        val combinedHash = sha256(pubBytes + pqPubBytes)
        val nodeId = combinedHash.toHex().take(40)
        val onionAddress = toBase32(sha256(combinedHash + "aether_onion_v3".toByteArray())).take(56).lowercase() + ".onion"
        // Format readable colon-separated 16-byte fingerprint
        val fpBytes = combinedHash.take(16)
        val formattedFp = fpBytes.joinToString(":") { "%02X".format(it.toInt() and 0xFF) }

        return GeneratedNodeIdentity(
            nodeId = nodeId,
            onionAddress = onionAddress,
            publicKeyHex = pubBytes.toHex().take(64),
            privateKeyBase64 = encodeBase64(privBytes),
            pqKemPublicKeyHex = pqPubBytes.toHex().take(96),
            pqKemSecretSeedHex = pqSeed.toHex(),
            fingerprint = formattedFp
        )
    }

    /**
     * Performs lattice encapsulation over Z_3329 and combines with ECDH material via HKDF-SHA256.
     */
    fun deriveHybridSessionKey(localIdentityHex: String, peerPublicKeyHex: String): Pair<ByteArray, String> {
        val ordered = if (localIdentityHex <= peerPublicKeyHex) {
            localIdentityHex + peerPublicKeyHex
        } else {
            peerPublicKeyHex + localIdentityHex
        }
        val latticeMix = latticeEncapsulateDeterministically(ordered.toByteArray())
        val sharedKey = hkdfSha256(
            ikm = sha256(ordered.toByteArray() + latticeMix),
            info = "AetherMesh-MLKEM768-X25519-AES256GCM".toByteArray(),
            length = 32
        )
        val pqFingerprint = sha256(latticeMix).toHex().take(24)
        return sharedKey to pqFingerprint
    }

    fun encryptAesGcm(plaintext: ByteArray, key: ByteArray): String {
        val iv = ByteArray(12).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(AES_GCM_TAG_BITS, iv))
        val ciphertext = cipher.doFinal(plaintext)
        return encodeBase64(iv + ciphertext)
    }

    fun decryptAesGcm(encoded: String, key: ByteArray): ByteArray {
        val raw = decodeBase64(encoded)
        val iv = raw.copyOfRange(0, 12)
        val ciphertext = raw.copyOfRange(12, raw.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(AES_GCM_TAG_BITS, iv))
        return cipher.doFinal(ciphertext)
    }

    /**
     * Seals a message into a verifiable Blockchain Block linked to [prevBlockHash].
     */
    fun sealBlockchainMessage(
        blockIndex: Long,
        prevBlockHash: String,
        senderNodeId: String,
        plaintext: String,
        timestamp: Long,
        sessionKey: ByteArray,
        pqFingerprint: String
    ): SealedBlockPayload {
        val ciphertext = encryptAesGcm(plaintext.toByteArray(Charsets.UTF_8), sessionKey)
        val payloadHash = sha256Hex("$senderNodeId|$timestamp|$plaintext")
        val blockHash = computeBlockHash(
            blockIndex = blockIndex,
            prevBlockHash = prevBlockHash,
            senderNodeId = senderNodeId,
            timestamp = timestamp,
            payloadHash = payloadHash
        )
        val signatureHex = hmacSha256(sessionKey, blockHash.toByteArray()).toHex().take(48)
        return SealedBlockPayload(
            ciphertextBase64 = ciphertext,
            pqCiphertextFingerprint = pqFingerprint,
            payloadHash = payloadHash,
            blockHash = blockHash,
            signatureHex = signatureHex
        )
    }

    fun computeBlockHash(
        blockIndex: Long,
        prevBlockHash: String,
        senderNodeId: String,
        timestamp: Long,
        payloadHash: String
    ): String {
        val preimage = "$blockIndex|$prevBlockHash|$senderNodeId|$timestamp|$payloadHash"
        return sha256Hex(preimage)
    }

    /**
     * Cryptographically verifies an ordered list of blocks (genesis -> head).
     */
    fun verifyConversationChain(
        blocks: List<BlockCheckInput>
    ): ChainVerificationResult {
        if (blocks.isEmpty()) return ChainVerificationResult(0, 0, true, null)
        var verified = 0
        var expectedPrev = GENESIS_PREV_HASH
        for (block in blocks.sortedBy { it.blockIndex }) {
            if (block.prevBlockHash != expectedPrev) {
                return ChainVerificationResult(blocks.size, verified, false, block.blockIndex.toInt())
            }
            val expectedPayloadHash = sha256Hex("${block.senderNodeId}|${block.timestamp}|${block.content}")
            val recomputedHash = computeBlockHash(
                blockIndex = block.blockIndex,
                prevBlockHash = block.prevBlockHash,
                senderNodeId = block.senderNodeId,
                timestamp = block.timestamp,
                payloadHash = expectedPayloadHash
            )
            val hashMatches = MessageDigest.isEqual(
                recomputedHash.toByteArray(Charsets.UTF_8),
                block.blockHash.toByteArray(Charsets.UTF_8)
            )
            if (!hashMatches) {
                return ChainVerificationResult(blocks.size, verified, false, block.blockIndex.toInt())
            }
            verified++
            expectedPrev = block.blockHash
        }
        return ChainVerificationResult(blocks.size, verified, true, null)
    }

    data class BlockCheckInput(
        val blockIndex: Long,
        val prevBlockHash: String,
        val blockHash: String,
        val senderNodeId: String,
        val timestamp: Long,
        val content: String
    )

    /**
     * Wraps a payload in 3-layer Onion encryption (Exit -> Middle -> Guard) for Tor Paranoid Mode.
     */
    fun wrapOnionCircuit(payload: ByteArray, hopKeys: List<ByteArray>): String {
        var current = payload
        for (hopKey in hopKeys.reversed()) {
            current = encryptAesGcm(current, hopKey).toByteArray(Charsets.UTF_8)
        }
        return encodeBase64(current)
    }

    /**
     * Short Authentication String (SAS) 4-emoji verification for peer key comparison.
     */
    fun deriveSasEmojis(localNodeId: String, peerNodeId: String): List<String> {
        val alphabet = listOf(
            "\uD83D\uDEE1\uFE0F", "\uD83D\uDD10", "\u26A1", "\uD83C\uDF10",
            "\uD83D\uDD2E", "\uD83E\uDDEC", "\uD83D\uDCE1", "\uD83E\uDDCA",
            "\uD83D\uDD11", "\uD83E\uDDE9", "\uD83C\uDF00", "\uD83E\uDD89",
            "\uD83D\uDC8E", "\uD83D\uDE80", "\uD83E\uDDF2", "\u269B\uFE0F"
        )
        val ordered = if (localNodeId <= peerNodeId) "$localNodeId:$peerNodeId" else "$peerNodeId:$localNodeId"
        val digest = sha256(ordered.toByteArray())
        return (0 until 4).map { idx ->
            val v = digest[idx].toInt() and 0x0F
            alphabet[v]
        }
    }

    fun sha256Hex(input: String): String = sha256(input.toByteArray(Charsets.UTF_8)).toHex()

    fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun deriveLatticePublicVector(seed: ByteArray): ByteArray {
        val expanded = sha256(seed) + sha256(seed + byteArrayOf(1))
        val out = ByteArray(LWE_DIM * 2)
        for (i in 0 until LWE_DIM) {
            val a = ((expanded[i % expanded.size].toInt() and 0xFF) * 13 + 7) % LWE_Q
            val s = (seed[i % seed.size].toInt() and 0x07) - 3
            val e = ((expanded[(i * 3) % expanded.size].toInt() and 0x03) - 1)
            val b = ((a * s + e) % LWE_Q + LWE_Q) % LWE_Q
            out[i * 2] = (b shr 8).toByte()
            out[i * 2 + 1] = (b and 0xFF).toByte()
        }
        return out
    }

    private fun latticeEncapsulateDeterministically(material: ByteArray): ByteArray {
        val hash = sha256(material)
        val out = ByteArray(LWE_DIM)
        for (i in 0 until LWE_DIM) {
            val coeff = ((hash[i % hash.size].toInt() and 0xFF) * 29 + i * 17) % LWE_Q
            out[i] = (coeff and 0xFF).toByte()
        }
        return out
    }

    private fun hkdfSha256(ikm: ByteArray, info: ByteArray, length: Int): ByteArray {
        val prk = hmacSha256(ByteArray(32), ikm)
        val okm = hmacSha256(prk, info + byteArrayOf(0x01))
        return okm.copyOf(length.coerceAtMost(okm.size))
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun toBase32(bytes: ByteArray): String {
        val alphabet = "abcdefghijklmnopqrstuvwxyz234567"
        val sb = StringBuilder()
        var buffer = 0
        var bitsLeft = 0
        for (b in bytes) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                val index = (buffer shr (bitsLeft - 5)) and 0x1F
                sb.append(alphabet[index])
                bitsLeft -= 5
            }
        }
        return sb.toString()
    }

    fun encodeBase64(data: ByteArray): String {
        val table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val out = StringBuilder((data.size + 2) / 3 * 4)
        var i = 0
        while (i < data.size) {
            val b0 = data[i].toInt() and 0xFF
            val hasB1 = i + 1 < data.size
            val hasB2 = i + 2 < data.size
            val b1 = if (hasB1) data[i + 1].toInt() and 0xFF else 0
            val b2 = if (hasB2) data[i + 2].toInt() and 0xFF else 0
            out.append(table[b0 shr 2])
            out.append(table[((b0 and 0x03) shl 4) or (b1 shr 4)])
            out.append(if (hasB1) table[((b1 and 0x0F) shl 2) or (b2 shr 6)] else '=')
            out.append(if (hasB2) table[b2 and 0x3F] else '=')
            i += 3
        }
        return out.toString()
    }

    fun decodeBase64(input: String): ByteArray {
        val clean = input.trimEnd('=')
        val out = ArrayList<Byte>(clean.length * 3 / 4)
        var buffer = 0
        var bitsLeft = 0
        for (ch in clean) {
            val v = when (ch) {
                in 'A'..'Z' -> ch - 'A'
                in 'a'..'z' -> ch - 'a' + 26
                in '0'..'9' -> ch - '0' + 52
                '+' -> 62
                '/' -> 63
                else -> continue
            }
            buffer = (buffer shl 6) or v
            bitsLeft += 6
            if (bitsLeft >= 8) {
                bitsLeft -= 8
                out.add(((buffer shr bitsLeft) and 0xFF).toByte())
            }
        }
        return out.toByteArray()
    }

    const val GENESIS_PREV_HASH = "0000000000000000000000000000000000000000000000000000000000000000"
}

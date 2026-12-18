package com.example.crypto

import java.security.MessageDigest

/**
 * Hash-chain ledger utilities + encoding/AES-GCM helpers.
 *
 * Identity keys, PQXDH session establishment and the Double Ratchet live in
 * [IdentityCrypto] and [SecureSessionManager]. The previous simulated
 * "hybrid session key" derivation (AES key derived from public key strings,
 * homemade lattice hash presented as ML-KEM) has been removed entirely:
 * secrets are never derived from public data.
 */
object QuantumCryptoEngine {

    const val GENESIS_PREV_HASH =
        "0000000000000000000000000000000000000000000000000000000000000000"

    data class ChainVerificationResult(
        val totalBlocks: Int,
        val verifiedBlocks: Int,
        val isIntact: Boolean,
        val brokenAtBlockIndex: Int? = null
    )

    data class BlockCheckInput(
        val blockIndex: Long,
        val prevBlockHash: String,
        val blockHash: String,
        val senderNodeId: String,
        val timestamp: Long,
        val content: String,
        /** Edited/deleted/hidden: content legitimately differs from the
         *  hashed original; verify linkage only, not content hash. */
        val skipContentHash: Boolean = false
    )

    fun sha256(bytes: ByteArray): ByteArray = IdentityCrypto.sha256(bytes)

    fun sha256Hex(input: String): String =
        CryptoEncoding.toHex(sha256(input.toByteArray(Charsets.UTF_8)))

    fun encodeBase64(data: ByteArray): String = CryptoEncoding.encodeBase64(data)

    /**
     * Strict RFC 4648 decoder.
     * @throws IllegalArgumentException on whitespace, unknown characters,
     * or misplaced/missing padding (the old lenient decoder silently
     * skipped invalid characters).
     */
    fun decodeBase64(input: String): ByteArray = CryptoEncoding.decodeBase64(input)

    /**
     * AES-256-GCM encrypt; returns base64(iv || ciphertext || tag).
     * No AAD — for authenticated session messages use [SecureSessionManager].
     */
    fun encryptAesGcm(plaintext: ByteArray, key: ByteArray): String =
        encodeBase64(IdentityCrypto.aesGcmEncrypt(key, plaintext, ByteArray(0)))

    /** @throws javax.crypto.AEADBadTagException on tamper or wrong key. */
    fun decryptAesGcm(encoded: String, key: ByteArray): ByteArray =
        IdentityCrypto.aesGcmDecrypt(key, decodeBase64(encoded), ByteArray(0))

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
     * Verifies an ordered hash-chained block list (genesis -> head),
     * recomputing each payload hash and block hash.
     */
    fun verifyConversationChain(blocks: List<BlockCheckInput>): ChainVerificationResult {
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
            if (!hashMatches && !block.skipContentHash) {
                return ChainVerificationResult(blocks.size, verified, false, block.blockIndex.toInt())
            }
            verified++
            expectedPrev = block.blockHash
        }
        return ChainVerificationResult(blocks.size, verified, true, null)
    }

    /**
     * 6-emoji Short Authentication String. Inputs are public-key hex
     * strings (e.g. Ed25519 public key hex; node ids, being truncated
     * SHA-256 hex of the identity key, also work but bind fewer bits —
     * prefer [IdentityCrypto.sasEmojis] with full public keys).
     * Order-independent: both sides derive the same sequence.
     * Non-hex inputs fall back to their UTF-8 bytes.
     */
    fun deriveSasEmojis(localPublicKeyHex: String, peerPublicKeyHex: String): List<String> {
        fun decodeInput(value: String): ByteArray = try {
            CryptoEncoding.fromHex(value.trim())
        } catch (e: IllegalArgumentException) {
            value.toByteArray(Charsets.UTF_8)
        }
        return IdentityCrypto.sasEmojisFromEdKeys(
            decodeInput(localPublicKeyHex),
            decodeInput(peerPublicKeyHex)
        )
    }
}

package com.example

import com.example.crypto.IdentityCrypto
import com.example.crypto.QuantumCryptoEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.SecureRandom

class QuantumCryptoEngineTest {

    @Test
    fun aesGcmRoundTripAndTamperDetection() {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val secretMessage = "Serverless P2P payload"
        val sealed = QuantumCryptoEngine.encryptAesGcm(secretMessage.toByteArray(), key)
        val decrypted = String(QuantumCryptoEngine.decryptAesGcm(sealed, key))
        assertEquals(secretMessage, decrypted)

        // Wrong key must fail authentication, not return garbage.
        val wrongKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        try {
            QuantumCryptoEngine.decryptAesGcm(sealed, wrongKey)
            fail("Decrypting with the wrong key must throw")
        } catch (expected: Exception) {
            // AEAD tag verification failure.
        }
    }

    @Test
    fun base64StrictRoundTripAndRejection() {
        val data = ByteArray(257).also { SecureRandom().nextBytes(it) }
        val encoded = QuantumCryptoEngine.encodeBase64(data)
        assertTrue(data.contentEquals(QuantumCryptoEngine.decodeBase64(encoded)))
        assertEquals("", QuantumCryptoEngine.encodeBase64(ByteArray(0)))
        assertEquals(0, QuantumCryptoEngine.decodeBase64("").size)

        for (bad in listOf("abc", "ab=c", "ab c", "####", "YQ", "YQ==YQ==")) {
            try {
                QuantumCryptoEngine.decodeBase64(bad)
                fail("Strict decoder must reject: $bad")
            } catch (expected: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun blockchainLedgerDetectsTampering() {
        val senderNodeId = IdentityCrypto.nodeIdFor(IdentityCrypto.generate().ed25519Public)

        fun blockHash(index: Long, prev: String, timestamp: Long, content: String): String {
            val payloadHash = QuantumCryptoEngine.sha256Hex("$senderNodeId|$timestamp|$content")
            return QuantumCryptoEngine.computeBlockHash(index, prev, senderNodeId, timestamp, payloadHash)
        }

        val b1Hash = blockHash(1, QuantumCryptoEngine.GENESIS_PREV_HASH, 1000L, "Genesis message")
        val b2Hash = blockHash(2, b1Hash, 2000L, "Second message")

        val validResult = QuantumCryptoEngine.verifyConversationChain(
            listOf(
                QuantumCryptoEngine.BlockCheckInput(1, QuantumCryptoEngine.GENESIS_PREV_HASH, b1Hash, senderNodeId, 1000L, "Genesis message"),
                QuantumCryptoEngine.BlockCheckInput(2, b1Hash, b2Hash, senderNodeId, 2000L, "Second message")
            )
        )
        assertTrue(validResult.isIntact)
        assertEquals(2, validResult.verifiedBlocks)

        val tamperedResult = QuantumCryptoEngine.verifyConversationChain(
            listOf(
                QuantumCryptoEngine.BlockCheckInput(1, QuantumCryptoEngine.GENESIS_PREV_HASH, b1Hash, senderNodeId, 1000L, "Genesis message"),
                QuantumCryptoEngine.BlockCheckInput(2, b1Hash, b2Hash, senderNodeId, 2000L, "Tampered message")
            )
        )
        assertFalse(tamperedResult.isIntact)
        assertEquals(2, tamperedResult.brokenAtBlockIndex)
    }

    @Test
    fun sasEmojisAreOrderIndependent() {
        val alice = IdentityCrypto.generate()
        val bob = IdentityCrypto.generate()
        fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        val ab = QuantumCryptoEngine.deriveSasEmojis(hex(alice.ed25519Public), hex(bob.ed25519Public))
        val ba = QuantumCryptoEngine.deriveSasEmojis(hex(bob.ed25519Public), hex(alice.ed25519Public))
        assertEquals(6, ab.size)
        assertEquals(ab, ba)
        // Same sequence via the typed API.
        assertEquals(ab, IdentityCrypto.sasEmojis(alice.publicBundle(), bob.publicBundle()))
    }
}

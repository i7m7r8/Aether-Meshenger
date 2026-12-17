package com.example

import com.example.crypto.QuantumCryptoEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class QuantumCryptoEngineTest {

    @Test
    fun hybridSessionKeyAndAesGcmRoundTripWorks() {
        val alice = QuantumCryptoEngine.generateNodeIdentity()
        val bob = QuantumCryptoEngine.generateNodeIdentity()

        val (aliceKey, aliceFp) = QuantumCryptoEngine.deriveHybridSessionKey(alice.publicKeyHex, bob.publicKeyHex)
        val (bobKey, bobFp) = QuantumCryptoEngine.deriveHybridSessionKey(bob.publicKeyHex, alice.publicKeyHex)

        assertEquals(aliceFp, bobFp)
        assertTrue(aliceKey.contentEquals(bobKey))

        val secretMessage = "Serverless P2P Quantum Payload"
        val sealed = QuantumCryptoEngine.encryptAesGcm(secretMessage.toByteArray(), aliceKey)
        val decrypted = String(QuantumCryptoEngine.decryptAesGcm(sealed, bobKey))
        assertEquals(secretMessage, decrypted)
    }

    @Test
    fun blockchainLedgerDetectsTampering() {
        val alice = QuantumCryptoEngine.generateNodeIdentity()
        val (key, fp) = QuantumCryptoEngine.deriveHybridSessionKey(alice.publicKeyHex, alice.publicKeyHex)

        val b1 = QuantumCryptoEngine.sealBlockchainMessage(
            blockIndex = 1,
            prevBlockHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
            senderNodeId = alice.nodeId,
            plaintext = "Genesis message",
            timestamp = 1000L,
            sessionKey = key,
            pqFingerprint = fp
        )
        val b2 = QuantumCryptoEngine.sealBlockchainMessage(
            blockIndex = 2,
            prevBlockHash = b1.blockHash,
            senderNodeId = alice.nodeId,
            plaintext = "Second message",
            timestamp = 2000L,
            sessionKey = key,
            pqFingerprint = fp
        )

        val validResult = QuantumCryptoEngine.verifyConversationChain(
            listOf(
                QuantumCryptoEngine.BlockCheckInput(1, QuantumCryptoEngine.GENESIS_PREV_HASH, b1.blockHash, alice.nodeId, 1000L, "Genesis message"),
                QuantumCryptoEngine.BlockCheckInput(2, b1.blockHash, b2.blockHash, alice.nodeId, 2000L, "Second message")
            )
        )
        assertTrue(validResult.isIntact)
        assertEquals(2, validResult.verifiedBlocks)

        val tamperedResult = QuantumCryptoEngine.verifyConversationChain(
            listOf(
                QuantumCryptoEngine.BlockCheckInput(1, QuantumCryptoEngine.GENESIS_PREV_HASH, b1.blockHash, alice.nodeId, 1000L, "Genesis message"),
                QuantumCryptoEngine.BlockCheckInput(2, b1.blockHash, b2.blockHash, alice.nodeId, 2000L, "Tampered message")
            )
        )
        assertFalse(tamperedResult.isIntact)
        assertEquals(2, tamperedResult.brokenAtBlockIndex)
    }
}

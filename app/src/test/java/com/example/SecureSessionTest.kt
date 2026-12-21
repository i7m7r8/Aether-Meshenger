package com.example

import com.example.crypto.IdentityCrypto
import com.example.crypto.IdentityKeyMaterial
import com.example.crypto.QuantumCryptoEngine
import com.example.crypto.SecureSessionManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class SecureSessionTest {

    private class Party(val identity: IdentityKeyMaterial) {
        val nodeId: String = IdentityCrypto.nodeIdFor(identity.ed25519Public)
        val manager = SecureSessionManager(identity, nodeId)
        fun sendTo(peer: Party, text: String): String =
            manager.encrypt(peer.nodeId, peer.identity.publicBundle(), text.toByteArray())
        fun receiveFrom(peer: Party, envelope: String): String =
            String(manager.decrypt(peer.nodeId, peer.identity.publicBundle(), envelope))
    }

    private fun parties(): Pair<Party, Party> =
        Party(IdentityCrypto.generate()) to Party(IdentityCrypto.generate())

    @Test
    fun firstMessageAndReplyRoundTrip() {
        val (alice, bob) = parties()
        assertFalse(alice.manager.hasSession(bob.nodeId))

        val hello = alice.sendTo(bob, "hello bob")
        assertTrue(alice.manager.hasSession(bob.nodeId))
        assertEquals("hello bob", bob.receiveFrom(alice, hello))
        assertTrue(bob.manager.hasSession(alice.nodeId))

        val reply = bob.sendTo(alice, "hello alice")
        assertEquals("hello alice", alice.receiveFrom(bob, reply))
    }

    @Test
    fun multipleMessagesBothDirectionsWithRatchetTurns() {
        val (alice, bob) = parties()
        // Several messages on one chain, then alternating turns (each turn
        // flip exercises a DH-ratchet step).
        for (i in 0 until 5) {
            assertEquals("a$i", bob.receiveFrom(alice, alice.sendTo(bob, "a$i")))
        }
        for (i in 0 until 5) {
            assertEquals("b$i", alice.receiveFrom(bob, bob.sendTo(alice, "b$i")))
        }
        for (i in 0 until 10) {
            assertEquals("turn-a$i", bob.receiveFrom(alice, alice.sendTo(bob, "turn-a$i")))
            assertEquals("turn-b$i", alice.receiveFrom(bob, bob.sendTo(alice, "turn-b$i")))
        }
    }

    @Test
    fun outOfOrderDeliveryWithinWindow() {
        val (alice, bob) = parties()
        val envelopes = (0 until 6).map { alice.sendTo(bob, "msg-$it") }
        // Deliver shuffled: 3, 0, 5, 1, 4, 2.
        for (index in listOf(3, 0, 5, 1, 4, 2)) {
            assertEquals("msg-$index", bob.receiveFrom(alice, envelopes[index]))
        }
        // Session still works afterwards, including a turn flip.
        assertEquals("reply", alice.receiveFrom(bob, bob.sendTo(alice, "reply")))
        assertEquals("after", bob.receiveFrom(alice, alice.sendTo(bob, "after")))
    }

    @Test
    fun outOfOrderAcrossRatchetTurn() {
        val (alice, bob) = parties()
        val a1 = alice.sendTo(bob, "a1")
        val a2 = alice.sendTo(bob, "a2")
        assertEquals("a1", bob.receiveFrom(alice, a1))
        // Bob replies before a2 arrives; Alice then sends on a new chain.
        assertEquals("b1", alice.receiveFrom(bob, bob.sendTo(alice, "b1")))
        val a3 = alice.sendTo(bob, "a3")
        // a3 (new chain, pn covers a2) arrives before a2 (old chain).
        assertEquals("a3", bob.receiveFrom(alice, a3))
        assertEquals("a2", bob.receiveFrom(alice, a2))
    }

    @Test
    fun tamperedEnvelopeThrowsAndSessionSurvives() {
        val (alice, bob) = parties()
        val envelope = alice.sendTo(bob, "authentic")

        // Flip a character inside the base64 payload.
        val raw = String(QuantumCryptoEngine.decodeBase64(envelope))
        val tamperedRaw = raw.replaceFirst("a", "b")
        val tampered = if (tamperedRaw != raw) {
            QuantumCryptoEngine.encodeBase64(tamperedRaw.toByteArray())
        } else {
            envelope.dropLast(4) + "AAAA"
        }
        try {
            bob.receiveFrom(alice, tampered)
            fail("Tampered envelope must throw")
        } catch (expected: SecurityException) {
            // expected
        }
        // The genuine envelope still decrypts: failed attempts must not
        // corrupt or advance session state.
        assertEquals("authentic", bob.receiveFrom(alice, envelope))
    }

    @Test
    fun wrongPeerKeysThrow() {
        val (alice, bob) = parties()
        val eve = Party(IdentityCrypto.generate())
        val envelope = alice.sendTo(bob, "for bob only")

        // Eve's keys presented under Alice's node id.
        try {
            bob.manager.decrypt(alice.nodeId, eve.identity.publicBundle(), envelope)
            fail("Mismatched peer keys must throw")
        } catch (expected: SecurityException) {
            // expected
        }
        // Alice's envelope presented as coming from Eve.
        try {
            bob.manager.decrypt(eve.nodeId, eve.identity.publicBundle(), envelope)
            fail("Envelope signed by another identity must throw")
        } catch (expected: SecurityException) {
            // expected
        }
        // Encrypting to a node id that does not match the keys also throws.
        try {
            alice.manager.encrypt(bob.nodeId, eve.identity.publicBundle(), "x".toByteArray())
            fail("Encrypt with mismatched peer keys must throw")
        } catch (expected: SecurityException) {
            // expected
        }
    }

    @Test
    fun replayThrows() {
        val (alice, bob) = parties()
        val envelope = alice.sendTo(bob, "once only")
        assertEquals("once only", bob.receiveFrom(alice, envelope))
        try {
            bob.receiveFrom(alice, envelope)
            fail("Replayed envelope must throw")
        } catch (expected: SecurityException) {
            // expected
        }

        // Replay of an old-chain message after a turn flip also throws.
        assertEquals("reply", alice.receiveFrom(bob, bob.sendTo(alice, "reply")))
        val second = alice.sendTo(bob, "second")
        assertEquals("second", bob.receiveFrom(alice, second))
        try {
            bob.receiveFrom(alice, envelope)
            fail("Replayed old envelope must throw")
        } catch (expected: SecurityException) {
            // expected
        }
    }

    @Test
    fun simultaneousInitiationConverges() {
        val (alice, bob) = parties()
        val (lower, higher) = if (alice.nodeId < bob.nodeId) alice to bob else bob to alice

        // Both send first messages before receiving anything.
        val lowerFirst = lower.sendTo(higher, "from lower")
        val higherFirst = higher.sendTo(lower, "from higher")
        val higherSecond = higher.sendTo(lower, "from higher 2")

        // Lower side decrypts the losing initiation messages without
        // adopting that session.
        assertEquals("from higher", lower.receiveFrom(higher, higherFirst))
        assertEquals("from higher 2", lower.receiveFrom(higher, higherSecond))

        // Higher side resets and responds to the winning initiation.
        assertEquals("from lower", higher.receiveFrom(lower, lowerFirst))

        // Conversation continues on the winning session both ways.
        assertEquals("higher reply", lower.receiveFrom(higher, higher.sendTo(lower, "higher reply")))
        assertEquals("lower again", higher.receiveFrom(lower, lower.sendTo(higher, "lower again")))
        assertEquals("higher again", lower.receiveFrom(higher, higher.sendTo(lower, "higher again")))
    }

    @Test
    fun exportImportStateThenContinue() {
        val (alice, bob) = parties()
        assertEquals("one", bob.receiveFrom(alice, alice.sendTo(bob, "one")))
        assertEquals("two", alice.receiveFrom(bob, bob.sendTo(alice, "two")))

        val aliceState = alice.manager.exportState(bob.nodeId)
        val bobState = bob.manager.exportState(alice.nodeId)
        assertTrue(aliceState != null && bobState != null)
        assertNull(alice.manager.exportState("0".repeat(40)))

        // Simulate process restart: fresh managers, imported state.
        val alice2 = Party(alice.identity)
        val bob2 = Party(bob.identity)
        alice2.manager.importState(bob.nodeId, aliceState!!)
        bob2.manager.importState(alice.nodeId, bobState!!)
        assertTrue(alice2.manager.hasSession(bob.nodeId))
        assertTrue(bob2.manager.hasSession(alice.nodeId))

        assertEquals("three", bob2.receiveFrom(alice2, alice2.sendTo(bob2, "three")))
        assertEquals("four", alice2.receiveFrom(bob2, bob2.sendTo(alice2, "four")))
        assertEquals("five", bob2.receiveFrom(alice2, alice2.sendTo(bob2, "five")))
    }

    @Test
    fun exportImportPreservesSkippedKeysAndPendingInitiation() {
        val (alice, bob) = parties()
        val m1 = alice.sendTo(bob, "first")
        val m2 = alice.sendTo(bob, "second")

        // Bob receives m2 first (m1 key goes to the skipped cache), then
        // both sides restart from exported state.
        assertEquals("second", bob.receiveFrom(alice, m2))
        val alice2 = Party(alice.identity)
        val bob2 = Party(bob.identity)
        alice2.manager.importState(bob.nodeId, alice.manager.exportState(bob.nodeId)!!)
        bob2.manager.importState(alice.nodeId, bob.manager.exportState(alice.nodeId)!!)

        assertEquals("first", bob2.receiveFrom(alice2, m1))
        // Alice's pending initiation survived: Bob's reply still establishes.
        assertEquals("reply", alice2.receiveFrom(bob2, bob2.sendTo(alice2, "reply")))
        assertEquals("third", bob2.receiveFrom(alice2, alice2.sendTo(bob2, "third")))
    }

    @Test
    fun resetSessionReinitiates() {
        val (alice, bob) = parties()
        assertEquals("before", bob.receiveFrom(alice, alice.sendTo(bob, "before")))
        assertEquals("ack", alice.receiveFrom(bob, bob.sendTo(alice, "ack")))

        alice.manager.resetSession(bob.nodeId)
        assertFalse(alice.manager.hasSession(bob.nodeId))

        // Fresh initiation; Bob adopts the restarted session.
        assertEquals("after reset", bob.receiveFrom(alice, alice.sendTo(bob, "after reset")))
        assertEquals("ack 2", alice.receiveFrom(bob, bob.sendTo(alice, "ack 2")))
    }

    @Test
    fun nonInitiationMessageWithoutSessionThrows() {
        val (alice, bob) = parties()
        assertEquals("hi", bob.receiveFrom(alice, alice.sendTo(bob, "hi")))
        val reply = bob.sendTo(alice, "reply without initiation")
        // A third party with no session cannot accept a non-initiation
        // envelope even with correct peer keys.
        val carol = Party(IdentityCrypto.generate())
        try {
            carol.manager.decrypt(bob.nodeId, bob.identity.publicBundle(), reply)
            fail("Non-initiation envelope without session must throw")
        } catch (expected: SecurityException) {
            // expected
        }
    }

    @Test
    fun emptyAndLargePlaintexts() {
        val (alice, bob) = parties()
        assertEquals("", bob.receiveFrom(alice, alice.sendTo(bob, "")))
        val large = "x".repeat(100_000)
        assertEquals(large, bob.receiveFrom(alice, alice.sendTo(bob, large)))
        val unicode = "হ্যালো মেশ নেটওয়ার্ক 🔐"
        assertEquals(unicode, alice.receiveFrom(bob, bob.sendTo(alice, unicode)))
    }
}

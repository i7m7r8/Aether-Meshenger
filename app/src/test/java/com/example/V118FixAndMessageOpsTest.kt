package com.example

import com.example.crypto.IdentityCrypto
import com.example.p2p.ContactPolicy
import com.example.p2p.EndpointPolicy
import com.example.p2p.FragPolicy
import com.example.p2p.MessageOpsPolicy
import com.example.p2p.NodeIdPolicy
import com.example.p2p.PeerEndpointCandidate
import com.example.p2p.TorPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class V118FixAndMessageOpsTest {
    private val sender = "a".repeat(40)
    private val other = "b".repeat(40)
    private val ts = 1_700_000_000_000L

    @Test fun canonicalNodeId() {
        assertEquals(sender, NodeIdPolicy.canonical("  ${sender.uppercase()} "))
        assertNull(NodeIdPolicy.canonical("xyz"))
        assertNull(NodeIdPolicy.canonical(null))
    }

    @Test fun fragKeySenderScoped() {
        val a = FragPolicy.parseFrag(FragPolicy.buildFrag(sender, "f1", 0, 2, "x"))!!
        val b = FragPolicy.parseFrag(FragPolicy.buildFrag(other, "f1", 0, 2, "x"))!!
        assertEquals(sender, a.senderNodeId)
        assertNotEquals(
            FragPolicy.bufferKey(a.senderNodeId, a.fragId),
            FragPolicy.bufferKey(b.senderNodeId, b.fragId)
        )
        assertNull(FragPolicy.parseFrag("A2|FRAG|$sender|f|0|999|x"))
    }

    @Test fun contactAcceptDeclineGate() {
        assertTrue(ContactPolicy.acceptDeclineApplies("OUTGOING", "PENDING", "r1", "r1"))
        assertFalse(ContactPolicy.acceptDeclineApplies("OUTGOING", "PENDING", "r1", "r2"))
        assertFalse(ContactPolicy.acceptDeclineApplies("INCOMING", "PENDING", "r1", "r1"))
        assertFalse(ContactPolicy.acceptDeclineApplies(null, null, null, "r1"))
        assertTrue(ContactPolicy.secureSenderKnown(false, "OUTGOING", "PENDING"))
        assertFalse(ContactPolicy.secureSenderKnown(false, "INCOMING", "PENDING"))
        assertFalse(ContactPolicy.secureSenderKnown(false, "OUTGOING", "DECLINED"))
        assertTrue(ContactPolicy.addressedToMe(sender.uppercase(), sender))
        assertFalse(ContactPolicy.addressedToMe(other, sender))
        assertTrue(ContactPolicy.addressedToMe("", sender))
    }

    @Test fun paranoidQrHonoredWhenScannerNotParanoid() {
        assertTrue(TorPolicy.useOnionForContact(false, true, true, true))
        assertFalse(TorPolicy.useOnionForContact(false, false, true, true))
        assertTrue(TorPolicy.useOnionForContact(false, false, true, false))
    }

    @Test fun wifiLanIpSkipsCgnat() {
        assertTrue(EndpointPolicy.isWifiLanIp("192.168.1.5"))
        assertFalse(EndpointPolicy.isWifiLanIp("100.64.1.5"))
        assertFalse(EndpointPolicy.isWifiLanIp("8.8.8.8"))
    }

    @Test fun lanHintNotBlockedByUnprovenFreshPair() {
        val existing = PeerEndpointCandidate(
            nodeId = sender, displayName = "P", lanIp = "192.168.1.9", lanPort = 42420,
            publicIp = null, publicPort = 0, onionAddress = null, publicKeyHex = "",
            verified = true, reachable = false, lastHeardMs = ts
        )
        val hint = existing.copy(lanIp = "192.168.1.10", verified = false, reachable = false)
        val merged = EndpointPolicy.merge(existing, hint, nowMs = ts + 1_000)
        assertEquals("192.168.1.10", merged.lanIp)
    }

    @Test fun editWindowAndSenderAuth() {
        assertEquals(
            MessageOpsPolicy.Decision.APPLY,
            MessageOpsPolicy.decideEdit(true, sender, sender, ts, 0, 0, ts + 3_600_000, ts + 3_600_000)
        )
        assertEquals(
            MessageOpsPolicy.Decision.REJECT_NOT_SENDER,
            MessageOpsPolicy.decideEdit(true, sender, other, ts, 0, 0, ts + 1000, ts + 1000)
        )
        assertEquals(
            MessageOpsPolicy.Decision.REJECT_WINDOW,
            MessageOpsPolicy.decideEdit(
                true, sender, sender, ts, 0, 0,
                ts + MessageOpsPolicy.EDIT_WINDOW_MS + MessageOpsPolicy.RECEIVER_GRACE_MS + 1,
                ts + MessageOpsPolicy.EDIT_WINDOW_MS + MessageOpsPolicy.RECEIVER_GRACE_MS + 1
            )
        )
        // Receiver grace: edit at 24h+2min (sender clock) still applies.
        val at = ts + MessageOpsPolicy.EDIT_WINDOW_MS + 120_000
        assertEquals(
            MessageOpsPolicy.Decision.APPLY,
            MessageOpsPolicy.decideEdit(true, sender, sender, ts, 0, 0, at, at)
        )
        assertFalse(MessageOpsPolicy.canEditLocally(true, ts, 0, ts + MessageOpsPolicy.EDIT_WINDOW_MS + 1))
        assertTrue(MessageOpsPolicy.canEditLocally(true, ts, 0, ts + 1000))
        assertFalse(MessageOpsPolicy.canEditLocally(false, ts, 0, ts + 1000))
    }

    @Test fun editReplayMonotonicAndDeleteWins() {
        assertEquals(
            MessageOpsPolicy.Decision.REJECT_STALE,
            MessageOpsPolicy.decideEdit(true, sender, sender, ts, ts + 5000, 0, ts + 5000, ts + 6000)
        )
        assertEquals(
            MessageOpsPolicy.Decision.REJECT_DELETED,
            MessageOpsPolicy.decideEdit(true, sender, sender, ts, 0, ts + 9000, ts + 10_000, ts + 10_000)
        )
    }

    @Test fun deleteIdempotentAndPendingUnknown() {
        assertEquals(
            MessageOpsPolicy.Decision.ALREADY_DELETED,
            MessageOpsPolicy.decideDelete(true, sender, sender, ts + 1, ts + 2, ts + 2)
        )
        assertEquals(
            MessageOpsPolicy.Decision.PENDING_UNKNOWN,
            MessageOpsPolicy.decideDelete(false, null, sender, 0, ts, ts)
        )
        assertEquals(
            MessageOpsPolicy.Decision.PENDING_UNKNOWN,
            MessageOpsPolicy.decideEdit(false, null, sender, 0, 0, 0, ts, ts)
        )
        assertEquals(
            MessageOpsPolicy.Decision.REJECT_NOT_SENDER,
            MessageOpsPolicy.decideDelete(true, sender, other, 0, ts, ts)
        )
    }

    @Test fun hashChainSkipAndPreview() {
        assertTrue(MessageOpsPolicy.skipContentHash(ts, 0, false))
        assertTrue(MessageOpsPolicy.skipContentHash(0, ts, false))
        assertTrue(MessageOpsPolicy.skipContentHash(0, 0, true))
        assertFalse(MessageOpsPolicy.skipContentHash(0, 0, false))
        assertEquals(
            MessageOpsPolicy.TOMBSTONE_PREVIEW,
            MessageOpsPolicy.previewAfter("hi", ts, false)
        )
        assertEquals("", MessageOpsPolicy.previewAfter("hi", 0, true))
    }

    @Test fun signedBundleV3VerifiesAndTamperFails() {
        val material = IdentityCrypto.generate()
        val bundle = material.publicBundle().encode()
        val sig = IdentityCrypto.bundleSignature(material)
        assertTrue(IdentityCrypto.verifyBundleSignature(bundle, sig))
        val otherMaterial = IdentityCrypto.generate()
        assertFalse(
            IdentityCrypto.verifyBundleSignature(
                otherMaterial.publicBundle().encode(), sig
            )
        )
        assertFalse(IdentityCrypto.verifyBundleSignature(bundle, ""))
        assertFalse(IdentityCrypto.verifyBundleSignature(bundle, null))
    }
}

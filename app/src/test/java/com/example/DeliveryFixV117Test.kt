package com.example

import com.example.p2p.DecryptFailurePolicy
import com.example.p2p.DiagnosticsPolicy
import com.example.p2p.EndpointPolicy
import com.example.p2p.NodeIdPolicy
import com.example.p2p.OutboxRowDiag
import com.example.p2p.PeerEndpointCandidate
import com.example.p2p.TcpEndpointPolicy
import com.example.p2p.TorPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v1.1.7 regressions: endpoint lock-in (poison/stale pairs could never
 * heal), sticky Tor SOCKS/preload, blank lastError diagnostics.
 * Owner case: both phones v1.1.6, same WiFi, peer app open, contact
 * request + messages queued forever (queued=6 attempts=34,
 * endpoint=publicIp:42420, send endpoint LAN correct, lastError empty).
 */
class DeliveryFixV117Test {

    private fun candidate(
        lanIp: String? = null, lanPort: Int = 0,
        publicIp: String? = null, publicPort: Int = 0,
        verified: Boolean = false, reachable: Boolean = false,
        authIp: String? = null, authPort: Int = 0, authMs: Long = 0L,
        lastHeardMs: Long = 0L
    ) = PeerEndpointCandidate(
        nodeId = "peer1", displayName = "Peer",
        lanIp = lanIp, lanPort = lanPort,
        publicIp = publicIp, publicPort = publicPort,
        onionAddress = null, publicKeyHex = "",
        verified = verified, reachable = reachable,
        lastAuthenticatedIp = authIp, lastAuthenticatedPort = authPort,
        lastAuthenticatedMs = authMs,
        lastHeardMs = lastHeardMs
    )

    @Test
    fun poisonPublicPairCorrectedByHint() {
        // Trusted (verified+reachable) but poisoned public pair.
        val poisoned = candidate(
            publicIp = "103.199.108.104", publicPort = 42420,
            verified = true, reachable = true, lastHeardMs = 1_000L
        )
        val corrected = EndpointPolicy.merge(
            poisoned,
            candidate(publicIp = "103.199.108.104", publicPort = 54321),
            nowMs = 2_000L
        )
        assertEquals("103.199.108.104", corrected.publicIp)
        assertEquals(54321, corrected.publicPort)
        // A hint may also add the LAN pair next to poison.
        val withLan = EndpointPolicy.merge(
            poisoned,
            candidate(lanIp = "192.168.0.122", lanPort = 42420),
            nowMs = 2_000L
        )
        assertEquals("192.168.0.122", withLan.lanIp)
        assertEquals(42420, withLan.lanPort)
        // DB re-seed of poison IP with unknown port de-poisons.
        val reseeded = EndpointPolicy.merge(
            poisoned,
            candidate(publicIp = "103.199.108.104", publicPort = 0),
            nowMs = 2_000L
        )
        assertEquals("103.199.108.104", reseeded.publicIp)
        assertEquals(0, reseeded.publicPort)
        // Non-poison trusted public pair is still hint-proof.
        val good = candidate(
            publicIp = "203.0.113.7", publicPort = 54321,
            verified = true, reachable = true, lastHeardMs = 1_000L
        )
        val blocked = EndpointPolicy.merge(
            good,
            candidate(publicIp = "198.51.100.3", publicPort = 61000),
            nowMs = 2_000L
        )
        assertEquals("203.0.113.7", blocked.publicIp)
        assertEquals(54321, blocked.publicPort)
    }

    @Test
    fun staleLanCorrectedByHintFreshLanBlocked() {
        val stale = candidate(
            lanIp = "192.168.0.50", lanPort = 42420,
            verified = true, reachable = true, lastHeardMs = 1_000L
        )
        // 121s later: stale, hint corrects the LAN pair.
        val corrected = EndpointPolicy.merge(
            stale,
            candidate(lanIp = "192.168.0.122", lanPort = 42420),
            nowMs = 1_000L + 121_000L
        )
        assertEquals("192.168.0.122", corrected.lanIp)
        // 60s later: fresh, hint is blocked.
        val blocked = EndpointPolicy.merge(
            stale,
            candidate(lanIp = "192.168.0.122", lanPort = 42420),
            nowMs = 1_000L + 60_000L
        )
        assertEquals("192.168.0.50", blocked.lanIp)
    }

    @Test
    fun reachableReportCorrectsTrustedPair() {
        val trusted = candidate(
            lanIp = "192.168.0.50", lanPort = 42420,
            publicIp = "203.0.113.7", publicPort = 54321,
            verified = true, reachable = true, lastHeardMs = 1_000L
        )
        val corrected = EndpointPolicy.merge(
            trusted,
            candidate(
                lanIp = "192.168.0.122", lanPort = 42420,
                publicIp = "198.51.100.3", publicPort = 61000,
                reachable = true
            ),
            nowMs = 2_000L
        )
        assertEquals("192.168.0.122", corrected.lanIp)
        assertEquals("198.51.100.3", corrected.publicIp)
        assertEquals(61000, corrected.publicPort)
        assertTrue(corrected.reachable)
    }

    @Test
    fun authEndpointTtlAndRankPoisonPenalty() {
        val c = candidate(
            lanIp = "192.168.0.122", lanPort = 42420,
            publicIp = "203.0.113.7", publicPort = 54321,
            authIp = "198.51.100.9", authPort = 61000, authMs = 1_000L
        )
        // Fresh auth first.
        val fresh = EndpointPolicy.orderedEndpoints(c, null, 0, nowMs = 2_000L)
        assertEquals("198.51.100.9" to 61000, fresh.first())
        // Stale auth (>300s) goes last when alternatives exist.
        val stale = EndpointPolicy.orderedEndpoints(
            c, null, 0, nowMs = 1_000L + 301_000L
        )
        assertEquals("192.168.0.122" to 42420, stale.first())
        assertEquals("198.51.100.9" to 61000, stale.last())
        // Stale auth alone is still used.
        val onlyAuth = candidate(
            authIp = "198.51.100.9", authPort = 61000, authMs = 1_000L
        )
        assertEquals(
            listOf("198.51.100.9" to 61000),
            EndpointPolicy.orderedEndpoints(onlyAuth, null, 0, nowMs = 999_000L)
        )
        // Rank: known poison must not outrank unknown non-poison.
        val ranked = EndpointPolicy.rankResolvedEndpoints(
            listOf("203.0.113.7" to 42420, "198.51.100.3" to 61000),
            candidate(publicIp = "203.0.113.7", publicPort = 42420)
        )
        assertEquals("198.51.100.3" to 61000, ranked.first())
        assertEquals("203.0.113.7" to 42420, ranked.last())
        // Punch endpoints skip poison when an alternative exists.
        val punch = EndpointPolicy.punchEndpoints(
            candidate(
                lanIp = "192.168.0.122", lanPort = 42420,
                publicIp = "203.0.113.7", publicPort = 42420
            )
        )
        assertEquals(listOf("192.168.0.122" to 42420), punch)
    }

    @Test
    fun tcpRowPortNonLanUnknownIsZero() {
        assertEquals(
            0,
            TcpEndpointPolicy.rowPort("203.0.113.7", 54321, 42420, viaTcp = true)
        )
        assertEquals(
            61000,
            TcpEndpointPolicy.rowPort(
                "203.0.113.7", 54321, 42420, viaTcp = true, knownPort = 61000
            )
        )
        assertEquals(
            42420,
            TcpEndpointPolicy.rowPort("192.168.0.122", 54321, 42420, viaTcp = true)
        )
        assertTrue(EndpointPolicy.isPoisonPublicPair("203.0.113.7", 42420))
        assertFalse(EndpointPolicy.isPoisonPublicPair("192.168.0.122", 42420))
        assertFalse(EndpointPolicy.isPoisonPublicPair("203.0.113.7", 54321))
        assertFalse(EndpointPolicy.isPoisonPublicPair(null, 42420))
    }

    @Test
    fun torStickyMigrationPolicy() {
        // Migration clears sticky values only when not paranoid and
        // not yet migrated.
        assertTrue(TorPolicy.shouldClearStickyTorOnMigration(false, false))
        assertFalse(TorPolicy.shouldClearStickyTorOnMigration(true, false))
        assertFalse(TorPolicy.shouldClearStickyTorOnMigration(false, true))
        // Read normalization: stored bridge ignored pre-migration
        // outside paranoid; honored after migration / manual toggle.
        assertFalse(TorPolicy.socksBridgeNormalized(false, false, true))
        assertTrue(TorPolicy.socksBridgeNormalized(false, true, true))
        assertTrue(TorPolicy.socksBridgeNormalized(true, false, false))
        assertFalse(TorPolicy.socksBridgeNormalized(false, true, false))
        assertFalse(TorPolicy.preloadNormalized(false, false, true))
        assertTrue(TorPolicy.preloadNormalized(false, true, true))
        assertTrue(TorPolicy.preloadNormalized(true, false, false))
        assertEquals("direct-udp+tcp", TorPolicy.routeLabel(false))
        assertEquals("socks-onion", TorPolicy.routeLabel(true))
    }

    @Test
    fun diagnosticsBuilderNewestNonBlankError() {
        val rows = listOf(
            OutboxRowDiag("1", "peer1", "CONTACT_REQ", 34, 100L, "NO_ROUTE attempt=34", 1_000L),
            OutboxRowDiag("2", "peer1", "SECURE", 12, 200L, "", 2_000L, "msg1"),
            OutboxRowDiag("3", "peer1", "SECURE", 3, 300L, "  ", 3_000L),
            OutboxRowDiag("4", "other", "SECURE", 99, 50L, "OFFLINE", 4_000L)
        )
        val summary = DiagnosticsPolicy.summarize("peer1", rows)
        assertEquals(3, summary.queuedCount)
        assertEquals(34, summary.maxAttempts)
        assertEquals(100L, summary.nextRetryAt)
        // Newest row's error is blank; builder must surface the newest
        // NON-BLANK one (owner saw lastError empty).
        assertEquals("NO_ROUTE attempt=34", summary.lastError)
        assertEquals(listOf("CONTACT_REQ", "SECURE"), summary.frameTypes)
        assertFalse(summary.parked)
        assertEquals(3, summary.rowDetails.size)
        assertTrue(summary.rowDetails[0].contains("type=CONTACT_REQ"))
        assertTrue(summary.rowDetails[0].contains("attempts=34"))
        assertEquals("", DiagnosticsPolicy.newestNonBlankError(emptyList()))
        // Per-peer breadcrumb filter (full id and prefix).
        val lines = listOf(
            "100 send SECURE peer=peer1full endpoints=192.168.0.122:42420",
            "200 send SECURE peer=otherpeer endpoints=203.0.113.7:54321",
            "300 queued peer=peer1ful reason=NO_ROUTE"
        )
        assertEquals(2, DiagnosticsPolicy.breadcrumbsForPeer("peer1full", lines).size)
    }

    @Test
    fun decryptFailureCountingAndNodeIdValidation() {
        assertFalse(DecryptFailurePolicy.shouldCount("Replayed envelope"))
        assertFalse(DecryptFailurePolicy.shouldCount("Replayed initiation block"))
        assertFalse(DecryptFailurePolicy.shouldCount("Replayed or already-consumed message"))
        assertFalse(DecryptFailurePolicy.shouldCount("Envelope signature verification failed"))
        assertFalse(
            DecryptFailurePolicy.shouldCount(
                "Message for unknown session without initiation block"
            )
        )
        assertFalse(DecryptFailurePolicy.shouldCount("Malformed envelope", true))
        assertFalse(DecryptFailurePolicy.shouldCount("anything", true))
        assertTrue(DecryptFailurePolicy.shouldCount("Message too far ahead of receiving chain"))
        assertTrue(
            DecryptFailurePolicy.shouldCount(
                "Envelope decryption failed (tampered or wrong session)"
            )
        )
        assertTrue(NodeIdPolicy.isValidNodeId("0123456789abcdef0123456789abcdef01234567"))
        assertTrue(NodeIdPolicy.isValidNodeId("0123456789ABCDEF0123456789abcdef01234567"))
        assertFalse(NodeIdPolicy.isValidNodeId("0123456789abcdef"))
        assertFalse(NodeIdPolicy.isValidNodeId("zz3456789abcdef0123456789abcdef01234567"))
        assertFalse(NodeIdPolicy.isValidNodeId(""))
        assertFalse(NodeIdPolicy.isValidNodeId(null))
    }
}

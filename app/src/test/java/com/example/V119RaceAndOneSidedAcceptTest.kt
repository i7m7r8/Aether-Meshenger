package com.example

import com.example.p2p.ContactPolicy
import com.example.p2p.EndpointPolicy
import com.example.p2p.NatPolicy
import com.example.p2p.NegativeEndpointCache
import com.example.p2p.OutboxPolicy
import com.example.p2p.PeerEndpointCandidate
import com.example.p2p.PendingAckRegistry
import com.example.p2p.QrContactCodec
import com.example.p2p.RacePolicy
import com.example.p2p.TcpEndpointPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** v1.1.9: port churn, LAN canonicalization, single race, one-sided
 *  accept, lane breaker, vote ranking. */
class V119RaceAndOneSidedAcceptTest {
    private val peer = "a".repeat(40)
    private val now = 1_700_000_000_000L

    private fun candidate(
        lanIp: String? = null, lanPort: Int = 0,
        publicIp: String? = null, publicPort: Int = 0,
        authIp: String? = null, authPort: Int = 0, authMs: Long = 0L,
        heardMs: Long = now
    ) = PeerEndpointCandidate(
        nodeId = peer, displayName = "P", lanIp = lanIp, lanPort = lanPort,
        publicIp = publicIp, publicPort = publicPort, onionAddress = null,
        publicKeyHex = "", lastHeardMs = heardMs,
        lastAuthenticatedIp = authIp, lastAuthenticatedPort = authPort,
        lastAuthenticatedMs = authMs
    )

    // ---- slice 1: port churn ----
    @Test fun stunKeepaliveIntervalAndReflexiveChange() {
        assertTrue(NatPolicy.STUN_KEEPALIVE_INTERVAL_MS <= 20_000L)
        assertTrue(NatPolicy.reflexiveChanged("1.2.3.4", 1000, "1.2.3.4", 2000))
        assertFalse(NatPolicy.reflexiveChanged("1.2.3.4", 1000, "1.2.3.4", 1000))
        assertEquals(2000, NatPolicy.announcePort(2000, 42420))
        assertEquals(42420, NatPolicy.announcePort(0, 42420))
    }

    @Test fun symmetricDetectionNeedsTwoServers() {
        assertNull(NatPolicy.symmetricNat("1.2.3.4" to 1000, null))
        assertEquals(false, NatPolicy.symmetricNat("1.2.3.4" to 1000, "1.2.3.4" to 1000))
        assertEquals(true, NatPolicy.symmetricNat("1.2.3.4" to 1000, "1.2.3.4" to 2000))
    }

    @Test fun watchdogNeverRebindsOnPortMismatchAlone() {
        // UDP alive: no rebind however the ports compare.
        assertFalse(NatPolicy.watchdogShouldRebind(true, now, 0L, 45_000L))
        assertTrue(NatPolicy.watchdogShouldRebind(false, now, 0L, 45_000L))
        assertFalse(NatPolicy.watchdogShouldRebind(false, now, now - 1_000L, 45_000L))
        assertTrue(NatPolicy.nextRebindBackoffMs(45_000L) > 45_000L)
        assertEquals(300_000L, NatPolicy.nextRebindBackoffMs(300_000L))
    }

    // ---- slice 2: LAN canonicalization ----
    @Test fun sanitizeNormalizesLanPort() {
        val c = EndpointPolicy.sanitize(
            candidate(lanIp = "192.168.0.111", lanPort = 36423)
        )
        assertEquals(42420, c.lanPort)
        val reclassified = EndpointPolicy.sanitize(
            candidate(publicIp = "192.168.0.111", publicPort = 38513)
        )
        assertEquals("192.168.0.111", reclassified.lanIp)
        assertEquals(42420, reclassified.lanPort)
        assertNull(reclassified.publicIp)
    }

    @Test fun registrationAndRowPortLanCanonical() {
        val reg = TcpEndpointPolicy.registration(
            "192.168.0.111", 36423, advertisedListenPort = 0, viaTcp = false
        )
        assertEquals(42420, reg.lanPort)
        assertEquals(42420, reg.lastAuthenticatedPort)
        assertEquals(
            42420,
            TcpEndpointPolicy.rowPort("192.168.0.111", 36423, 0, viaTcp = true)
        )
        // Public source keeps its mapped port.
        val pub = TcpEndpointPolicy.registration(
            "203.0.113.7", 54321, advertisedListenPort = 42420, viaTcp = false
        )
        assertEquals(54321, pub.publicPort)
        assertEquals(54321, pub.lastAuthenticatedPort)
    }

    @Test fun synthesizedLanFirstSameSubnetDedupedByIp() {
        val c = candidate(
            lanIp = "192.168.0.111", lanPort = 36423,
            publicIp = "203.0.113.7", publicPort = 61000,
            authIp = "203.0.113.7", authPort = 61000, authMs = now
        )
        val ordered = EndpointPolicy.orderedEndpoints(
            c, "192.168.0.111", 38513, nowMs = now, localLanIp = "192.168.0.5"
        )
        assertEquals("192.168.0.111" to 42420, ordered.first())
        assertEquals(1, ordered.count { it.first == "192.168.0.111" })
        // Different subnet: LAN not synthesized first.
        val remote = EndpointPolicy.orderedEndpoints(
            c, null, 0, nowMs = now, localLanIp = "192.168.9.5"
        )
        assertEquals("203.0.113.7" to 61000, remote.first())
        assertTrue(EndpointPolicy.sameSubnet("192.168.0.111", "192.168.0.5"))
        assertFalse(EndpointPolicy.sameSubnet("192.168.0.111", "192.168.1.5"))
    }

    @Test fun qrLanPortCanonicalOnScan() {
        val parsed = QrContactCodec.parseContactUri(
            "aether://$peer@192.168.0.111:36423"
        )!!
        assertEquals(42420, parsed.port)
        val pub = QrContactCodec.parseContactUri(
            "aether://$peer@203.0.113.7:61000"
        )!!
        assertEquals(61000, pub.port)
    }

    // ---- slice 3: race policy + NACK per endpoint ----
    @Test fun raceDeadlinesAndBroadcastDelay() {
        assertEquals(10_000L, RacePolicy.deadlineMs("CONTACT_REQ"))
        assertEquals(10_000L, RacePolicy.deadlineMs("CONTACT_ACCEPT"))
        assertEquals(12_000L, RacePolicy.deadlineMs("SECURE"))
        assertEquals(4_000L, RacePolicy.PER_ATTEMPT_TIMEOUT_MS)
        assertEquals(0L, RacePolicy.broadcastDelayMs("CONTACT_REQ"))
        assertEquals(400L, RacePolicy.broadcastDelayMs("SECURE"))
        assertEquals(4, RacePolicy.DHT_RACE_CAP)
    }

    @Test fun nackIsPerEndpointNotGlobal() {
        val registry = PendingAckRegistry()
        val lease = registry.acquireLease("CONTACT:r1")
        registry.noteNackFromEndpoint("CONTACT:r1", "203.0.113.7:61000", "NOT_HANDLED")
        assertTrue(registry.nackedFrom("CONTACT:r1", "203.0.113.7", 61000))
        assertFalse(registry.nackedFrom("CONTACT:r1", "192.168.0.111", 42420))
        // Shared deferred NOT completed: LAN copy may still ACK.
        assertFalse(lease.deferred.isCompleted)
        assertTrue(registry.complete("CONTACT:r1"))
        assertTrue(lease.deferred.isCompleted)
        lease.release()
    }

    // ---- slice 4: one-sided accept ----
    @Test fun acceptAppliesAnyRequestIdOneSided() {
        assertTrue(ContactPolicy.acceptApplies("OUTGOING", "PENDING", false))
        assertTrue(ContactPolicy.acceptApplies("OUTGOING", "ACCEPTED", false))
        assertTrue(ContactPolicy.acceptApplies(null, null, hasPeerRow = true))
        assertFalse(ContactPolicy.acceptApplies(null, null, hasPeerRow = false))
        assertFalse(ContactPolicy.acceptApplies("INCOMING", "PENDING", true))
        assertFalse(ContactPolicy.acceptApplies("OUTGOING", "DECLINED", true))
        assertFalse(ContactPolicy.acceptApplies("INCOMING", "DECLINED", true))
    }

    @Test fun declineStaysStrict() {
        assertTrue(ContactPolicy.declineApplies("OUTGOING", "PENDING", "r1", "r1"))
        assertFalse(ContactPolicy.declineApplies("OUTGOING", "PENDING", "r1", "r2"))
        assertFalse(ContactPolicy.declineApplies("OUTGOING", "ACCEPTED", "r1", "r1"))
        assertFalse(ContactPolicy.declineApplies("INCOMING", "PENDING", "r1", "r1"))
    }

    @Test fun secureGateStatusBasedWithLegacyGrandfather() {
        assertTrue(ContactPolicy.secureSenderKnown(false, "INCOMING", "ACCEPTED"))
        assertTrue(ContactPolicy.secureSenderKnown(false, "OUTGOING", "PENDING"))
        assertTrue(ContactPolicy.secureSenderKnown(true, null, null)) // legacy
        assertFalse(ContactPolicy.secureSenderKnown(false, null, null))
        // Peer row beside an incoming-pending row is not trust.
        assertFalse(ContactPolicy.secureSenderKnown(true, "INCOMING", "PENDING"))
        assertFalse(ContactPolicy.secureSenderKnown(true, "OUTGOING", "DECLINED"))
    }

    // ---- slice 5: outbox lanes/priority ----
    @Test fun framePriorityAcceptFirst() {
        assertEquals(0, OutboxPolicy.framePriority("CONTACT_ACCEPT"))
        assertEquals(0, OutboxPolicy.framePriority("CONTACT_DECLINE"))
        assertEquals(1, OutboxPolicy.framePriority("CONTACT_REQ"))
        assertEquals(2, OutboxPolicy.framePriority("SECURE"))
        assertTrue(
            OutboxPolicy.framePriority("SECURE") <
                OutboxPolicy.framePriority("CALL_SIGNAL")
        )
    }

    @Test fun laneBreakerNeverSkipsContactOrOtherLane() {
        assertFalse(OutboxPolicy.breakerSkips("CONTACT", "SECURE"))
        assertFalse(OutboxPolicy.breakerSkips("SECURE", "CONTACT_ACCEPT"))
        assertFalse(OutboxPolicy.breakerSkips("CONTACT", "CONTACT_ACCEPT"))
        assertTrue(OutboxPolicy.breakerSkips("SECURE", "SECURE"))
        assertTrue(OutboxPolicy.breakerSkips("SECURE", "SECURE_PENDING"))
        assertFalse(OutboxPolicy.breakerSkips(null, "SECURE"))
        assertEquals(100L, OutboxPolicy.skippedNextRetryAt(100L, 500L))
        assertEquals(100L, OutboxPolicy.skippedNextRetryAt(500L, 100L))
    }

    // ---- slice 6: ranking ----
    @Test fun rankByVotesDescWaveCapPerIp() {
        val ip = "203.0.113.7"
        val resolved = listOf(
            ip to 11111, ip to 22222, ip to 33333, ip to 44444,
            "198.51.100.3" to 61000
        )
        val votes = mapOf(
            (ip to 11111) to 1, (ip to 22222) to 5, (ip to 33333) to 4,
            (ip to 44444) to 3, ("198.51.100.3" to 61000) to 2
        )
        val ranked = EndpointPolicy.rankResolvedEndpoints(
            resolved, null, votes = votes, nowMs = now
        )
        // Votes desc, but only 2 of the churned IP in the first wave.
        assertEquals(ip to 22222, ranked[0])
        assertEquals(ip to 33333, ranked[1])
        assertEquals("198.51.100.3" to 61000, ranked[2])
        assertEquals(ip to 44444, ranked[3])
        assertEquals(ip to 11111, ranked[4])
    }

    @Test fun rankDemotesFailedAndStaleKnownBonus() {
        val known = "203.0.113.7" to 61000
        val fresh = "198.51.100.3" to 62000
        val staleCandidate = candidate(
            publicIp = known.first, publicPort = known.second,
            heardMs = now - 600_000L
        )
        val ranked = EndpointPolicy.rankResolvedEndpoints(
            listOf(known, fresh), staleCandidate,
            votes = mapOf(known to 1, fresh to 1), nowMs = now
        )
        // Stale known bonus gated off: stable order kept, no promotion.
        assertEquals(listOf(known, fresh), ranked)
        val demoted = EndpointPolicy.rankResolvedEndpoints(
            listOf(known, fresh), null,
            votes = mapOf(known to 9, fresh to 1),
            demoted = setOf(known), nowMs = now
        )
        assertEquals(fresh, demoted.first())
    }

    @Test fun negativeCacheExpires() {
        val cache = NegativeEndpointCache(ttlMs = 300_000L)
        val endpoint = "203.0.113.7" to 61000
        cache.markFailed(listOf(endpoint), nowMs = now)
        assertTrue(cache.isDemoted(endpoint, now + 60_000L))
        assertFalse(cache.isDemoted(endpoint, now + 300_001L))
        cache.markFailed(listOf(endpoint), nowMs = now)
        cache.markSucceeded(endpoint)
        assertFalse(cache.isDemoted(endpoint, now))
    }
}

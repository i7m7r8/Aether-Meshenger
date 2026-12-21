package com.example

import com.example.p2p.DedupPolicy
import com.example.p2p.EndpointPolicy
import com.example.p2p.FragPolicy
import com.example.p2p.NackReason
import com.example.p2p.OutboxPolicy
import com.example.p2p.PeerEndpointCandidate
import com.example.p2p.PendingAckRegistry
import com.example.p2p.TcpEndpointPolicy
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** v1.1.6 regressions: TCP-ephemeral poisoning, dedup refresh, FRAG,
 *  outbox head-of-line/parking, pendingAcks lease, verified poisoning. */
class DeliveryFixV116Test {

    private fun candidate(
        lanIp: String? = null, lanPort: Int = 0,
        publicIp: String? = null, publicPort: Int = 0,
        verified: Boolean = false, reachable: Boolean = false,
        authIp: String? = null, authPort: Int = 0
    ) = PeerEndpointCandidate(
        nodeId = "peer1", displayName = "Peer",
        lanIp = lanIp, lanPort = lanPort,
        publicIp = publicIp, publicPort = publicPort,
        onionAddress = null, publicKeyHex = "",
        verified = verified, reachable = reachable,
        lastAuthenticatedIp = authIp, lastAuthenticatedPort = authPort,
        lastAuthenticatedMs = if (authIp != null) 1_000L else 0L
    )

    @Test
    fun tcpEphemeralPortNeverBecomesRoute() {
        // HELLO/CONTACT over TCP on LAN: pair ip + advertised listenPort.
        val reg = TcpEndpointPolicy.registration(
            remoteIp = "192.168.1.5", remotePort = 54321,
            advertisedListenPort = 42420, viaTcp = true
        )
        assertEquals("192.168.1.5", reg.lanIp)
        assertEquals(42420, reg.lanPort)
        assertNull(reg.publicIp)
        assertEquals(0, reg.publicPort)
        assertNull(reg.lastAuthenticatedIp)
        assertEquals(0, reg.lastAuthenticatedPort)
        // SECURE over TCP, no advertised port: keep known lanPort.
        val secure = TcpEndpointPolicy.registration(
            "192.168.1.5", 54321, advertisedListenPort = 0,
            viaTcp = true, knownLanPort = 42420
        )
        assertEquals(42420, secure.lanPort)
        // TCP from public IP: nothing recorded from ephemeral port.
        val pub = TcpEndpointPolicy.registration(
            "203.0.113.7", 54321, 42420, viaTcp = true
        )
        assertNull(pub.publicIp)
        assertNull(pub.lanIp)
        // Row port: LAN listenPort, never ephemeral.
        assertEquals(
            42420,
            TcpEndpointPolicy.rowPort("192.168.1.5", 54321, 42420, viaTcp = true)
        )
        assertEquals(
            42420,
            TcpEndpointPolicy.rowPort("192.168.1.5", 54321, 0, viaTcp = true, knownPort = 42420)
        )
        // UDP keeps authenticated source pair.
        val udp = TcpEndpointPolicy.registration("203.0.113.7", 54321, 42420, viaTcp = false)
        assertEquals("203.0.113.7", udp.publicIp)
        assertEquals(54321, udp.publicPort)
        assertEquals(54321, udp.lastAuthenticatedPort)
    }

    @Test
    fun dedupNeverRefreshesTimestamp() {
        val t0 = 1_000_000L
        assertTrue(DedupPolicy.isDuplicate(t0, t0 + 60_000))
        // Retry after window: not duplicate (old code refreshed on each
        // retry, so this stayed duplicate forever).
        assertFalse(DedupPolicy.isDuplicate(t0, t0 + DedupPolicy.WINDOW_MS + 1))
        assertFalse(DedupPolicy.isDuplicate(null, t0))
    }

    @Test
    fun fragSizesAndPipeInChunk() {
        assertEquals(1_100, FragPolicy.MAX_UDP_FRAME_CHARS)
        assertEquals(900, FragPolicy.FRAG_CHUNK_CHARS)
        val frame = "A2|SECURE|node|" + "x|y|".repeat(600) + "|sig"
        assertTrue(FragPolicy.needsFragment(frame))
        val chunks = FragPolicy.chunk(frame)
        assertTrue(chunks.all { it.length <= 900 })
        val frags = chunks.mapIndexed { idx, chunk ->
            FragPolicy.buildFrag("0123456789abcdef0123456789abcdef01234567", "frag1", idx, chunks.size, chunk)
        }
        // Every frag fits one safe datagram and parses with limit=7,
        // preserving '|' inside chunks; reassembly is exact.
        val reassembled = frags.map { line ->
            assertTrue(line.length <= 1_100)
            val parsed = FragPolicy.parseFrag(line)!!
            assertEquals("frag1", parsed.fragId)
            parsed.chunk
        }.joinToString("")
        assertEquals(frame, reassembled)
        assertNull(FragPolicy.parseFrag("A2|FRAG|n|f|5|2|chunk"))
        assertNull(FragPolicy.parseFrag("garbage"))
    }

    @Test
    fun outboxPriorityParkedTimerAndAttemptBurn() {
        assertTrue(
            OutboxPolicy.framePriority("CONTACT_REQ") <
                OutboxPolicy.framePriority("SECURE")
        )
        assertTrue(
            OutboxPolicy.framePriority("SECURE") <
                OutboxPolicy.framePriority("CALL_SIGNAL")
        )
        val now = 1_000_000L
        // Parked FAILED timer-retries at cap, not dead forever.
        assertTrue(OutboxPolicy.isDue("p1", 40, now - 1, now))
        assertFalse(OutboxPolicy.isDue("p1", 40, now + 60_000, now))
        assertTrue(OutboxPolicy.isDueParkedTimer(40, now - 1, now))
        assertEquals(now + 300_000L, OutboxPolicy.parkedNextRetryAt(now))
        // Forced retry inside backoff does not burn an attempt.
        assertFalse(OutboxPolicy.shouldBurnAttempt(true, now + 10_000, now, 3))
        assertTrue(OutboxPolicy.shouldBurnAttempt(false, now + 10_000, now, 3))
        assertTrue(OutboxPolicy.shouldBurnAttempt(true, now - 1, now, 3))
    }

    @Test
    fun pendingAckLeaseRefcount() = runBlocking {
        val registry = PendingAckRegistry()
        val a = registry.acquireLease("SEC:1")
        val b = registry.acquireLease("SEC:1")
        assertEquals(2, registry.refCount("SEC:1"))
        a.release()
        // One waiter releasing must not strand the other.
        assertTrue(registry.isPending("SEC:1"))
        assertEquals(1, registry.refCount("SEC:1"))
        val waiter = async { withTimeoutOrNull(2_000) { b.deferred.await() } }
        delay(50)
        assertTrue(registry.complete("SEC:1", 42L))
        assertEquals(42L, waiter.await())
        b.release()
        // NACK reason recorded for diagnostics / grace window.
        val c = registry.acquireLease("SEC:2")
        registry.noteNack("SEC:2", NackReason.UNKNOWN_SENDER.name)
        assertEquals("UNKNOWN_SENDER", registry.nackReason("SEC:2"))
        assertTrue(registry.isPending("SEC:2"))
        registry.fail("SEC:2", NackReason.UNKNOWN_SENDER.name)
        assertTrue(c.deferred.await() <= 0)
        c.release()
        assertEquals(NackReason.VERIFY_FAILED, NackReason.parse("verify_failed"))
        assertNull(NackReason.parse("bogus"))
    }

    @Test
    fun unverifiedHintNeverOverwritesTrustedPair() {
        val trusted = EndpointPolicy.merge(
            null,
            candidate(
                lanIp = "192.168.1.5", lanPort = 42420,
                publicIp = "203.0.113.7", publicPort = 54321,
                verified = true, reachable = true,
                authIp = "203.0.113.7", authPort = 54321
            )
        )
        // v1.1.7 intentional change: a pure hint (unverified AND
        // unreachable) is still fill-only against a fresh trusted
        // pair, but a REACHABLE report is evidence and corrects it
        // (the v1.1.6 fill-only-for-reachable rule locked poison in).
        val hintAfter = EndpointPolicy.merge(
            trusted,
            candidate(
                lanIp = "192.168.1.99", lanPort = 1111,
                publicIp = "198.51.100.3", publicPort = 61000,
                verified = false, reachable = false
            ),
            nowMs = 2_000L
        )
        assertEquals("192.168.1.5", hintAfter.lanIp)
        assertEquals(42420, hintAfter.lanPort)
        assertEquals("203.0.113.7", hintAfter.publicIp)
        assertEquals(54321, hintAfter.publicPort)
        assertEquals(54321, hintAfter.lastAuthenticatedPort)
        val reachableAfter = EndpointPolicy.merge(
            trusted,
            candidate(
                lanIp = "192.168.1.99", lanPort = 1111,
                publicIp = "198.51.100.3", publicPort = 61000,
                verified = false, reachable = true
            ),
            nowMs = 2_000L
        )
        assertEquals("192.168.1.99", reachableAfter.lanIp)
        assertEquals("198.51.100.3", reachableAfter.publicIp)
        assertEquals(61000, reachableAfter.publicPort)
        // Authenticated pair is never rewritten by unverified reports.
        assertEquals(54321, reachableAfter.lastAuthenticatedPort)
        // Hint fills a missing pair.
        val filled = EndpointPolicy.merge(
            candidate(publicIp = "203.0.113.7", publicPort = 54321, verified = true),
            candidate(lanIp = "192.168.1.5", lanPort = 42420)
        )
        assertEquals("192.168.1.5", filled.lanIp)
    }

    @Test
    fun cgnatAndLoopbackClassification() {
        assertTrue(EndpointPolicy.isPrivateIp("100.64.1.2"))
        assertTrue(EndpointPolicy.isPrivateIp("100.127.1.2"))
        assertFalse(EndpointPolicy.isUsablePublicIp("100.64.1.2"))
        assertTrue(EndpointPolicy.isUsablePublicIp("100.128.1.2"))
        assertFalse(EndpointPolicy.isUsableLanIp("127.0.0.1"))
        assertTrue(EndpointPolicy.isLoopbackIp("127.0.0.1"))
        val ordered = EndpointPolicy.orderedEndpoints(null, "127.0.0.1", 42420)
        assertTrue(ordered.isEmpty())
    }
}

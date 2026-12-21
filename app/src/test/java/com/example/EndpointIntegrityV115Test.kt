package com.example

import com.example.p2p.EndpointPolicy
import com.example.p2p.OutboxPolicy
import com.example.p2p.PeerEndpointCandidate
import com.example.p2p.PendingAckRegistry
import com.example.p2p.TorPolicy
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v1.1.5 regression tests for the presence-poisoning root cause:
 * HELLO sightings carrying the listen port must never clobber a peer's
 * NAT-mapped public endpoint.
 */
class EndpointIntegrityV115Test {

    private fun candidate(
        lanIp: String? = null,
        lanPort: Int = 0,
        publicIp: String? = null,
        publicPort: Int = 0,
        verified: Boolean = false,
        reachable: Boolean = false,
        authIp: String? = null,
        authPort: Int = 0
    ) = PeerEndpointCandidate(
        nodeId = "peer1",
        displayName = "Peer",
        lanIp = lanIp,
        lanPort = lanPort,
        publicIp = publicIp,
        publicPort = publicPort,
        onionAddress = null,
        publicKeyHex = "",
        verified = verified,
        reachable = reachable,
        lastAuthenticatedIp = authIp,
        lastAuthenticatedPort = authPort,
        lastAuthenticatedMs = if (authIp != null) 1_000L else 0L
    )

    @Test
    fun helloListenPortNeverClobbersMappedPublicPort() {
        // Correct endpoint learned first (engine registration).
        val correct = EndpointPolicy.merge(
            null,
            candidate(
                publicIp = "203.0.113.7", publicPort = 54321,
                verified = true, reachable = true,
                authIp = "203.0.113.7", authPort = 54321
            )
        )
        // Poisoned sighting: public IP paired with listen port, unverified.
        val after = EndpointPolicy.merge(
            correct,
            candidate(publicIp = "203.0.113.7", publicPort = 42420)
        )
        assertEquals("203.0.113.7", after.publicIp)
        assertEquals(54321, after.publicPort)
    }

    @Test
    fun portNotWrittenWhenCorrespondingIpNull() {
        val existing = EndpointPolicy.merge(
            null,
            candidate(
                lanIp = "192.168.1.5", lanPort = 42420,
                publicIp = "203.0.113.7", publicPort = 54321,
                verified = true, reachable = true
            )
        )
        // Report with ports but no IPs must change nothing.
        val after = EndpointPolicy.merge(
            existing,
            candidate(lanPort = 1111, publicPort = 42420)
        )
        assertEquals("192.168.1.5", after.lanIp)
        assertEquals(42420, after.lanPort)
        assertEquals("203.0.113.7", after.publicIp)
        assertEquals(54321, after.publicPort)
    }

    @Test
    fun privateIpInPublicSlotReclassifiedAsLan() {
        val merged = EndpointPolicy.merge(
            null,
            candidate(publicIp = "192.168.1.9", publicPort = 42420)
        )
        assertEquals("192.168.1.9", merged.lanIp)
        assertEquals(42420, merged.lanPort)
        assertNull(merged.publicIp)
        assertEquals(0, merged.publicPort)
    }

    @Test
    fun publicIpInLanSlotReclassifiedAsPublic() {
        val merged = EndpointPolicy.merge(
            null,
            candidate(lanIp = "203.0.113.9", lanPort = 54321)
        )
        assertNull(merged.lanIp)
        assertEquals(0, merged.lanPort)
        assertEquals("203.0.113.9", merged.publicIp)
        assertEquals(54321, merged.publicPort)
    }

    @Test
    fun authenticatedHelloUpdatesPublicPairAtomically() {
        val existing = EndpointPolicy.merge(
            null,
            candidate(publicIp = "203.0.113.7", publicPort = 54321, reachable = true)
        )
        val after = EndpointPolicy.merge(
            existing,
            candidate(
                publicIp = "198.51.100.3", publicPort = 61000,
                verified = true, reachable = true,
                authIp = "198.51.100.3", authPort = 61000
            )
        )
        assertEquals("198.51.100.3", after.publicIp)
        assertEquals(61000, after.publicPort)
        assertEquals("198.51.100.3", after.lastAuthenticatedIp)
        assertEquals(61000, after.lastAuthenticatedPort)
    }

    @Test
    fun orderedEndpointsAuthFirstPoisonedLast() {
        val c = candidate(
            lanIp = "192.168.1.5", lanPort = 42420,
            publicIp = "203.0.113.7", publicPort = 54321,
            authIp = "203.0.113.7", authPort = 54321
        )
        val ordered = EndpointPolicy.orderedEndpoints(c, "203.0.113.7", 42420, nowMs = 2_000L)
        assertEquals("203.0.113.7" to 54321, ordered.first())
        assertEquals("203.0.113.7" to 42420, ordered.last())
        assertTrue(ordered.contains("192.168.1.5" to 42420))
    }

    @Test
    fun rankResolvedDeprioritizesListenPort() {
        val ranked = EndpointPolicy.rankResolvedEndpoints(
            listOf(
                "203.0.113.7" to 42420,
                "203.0.113.7" to 54321,
                "198.51.100.3" to 61000,
                "203.0.113.7" to 54321
            ),
            candidate(publicIp = "198.51.100.3", publicPort = 61000)
        )
        assertEquals(3, ranked.size)
        assertEquals("198.51.100.3" to 61000, ranked.first())
        assertEquals("203.0.113.7" to 42420, ranked.last())
    }

    @Test
    fun pendingAcksSharedDeferredAndOwnCleanup() = runBlocking {
        val registry = PendingAckRegistry()
        val a = registry.acquire("SEC:1")
        val b = registry.acquire("SEC:1")
        assertSame("parallel sends share one deferred", a, b)
        // Completing wakes every waiter sharing the deferred.
        val waiter = async { withTimeoutOrNull(2_000) { b.await() } }
        delay(50)
        assertTrue(registry.complete("SEC:1", 42L))
        assertEquals(42L, waiter.await())
        // A stale waiter releasing after completion must not remove a
        // successor registration for the same key.
        val successor = registry.acquire("SEC:1")
        registry.release("SEC:1", a)
        assertTrue(registry.isPending("SEC:1"))
        assertTrue(registry.complete("SEC:1", 43L))
        assertEquals(43L, successor.await())

        val c = registry.acquire("SEC:2")
        val d = registry.acquire("SEC:2")
        assertSame(c, d)
        assertTrue(registry.complete("SEC:2", 123L))
        assertEquals(123L, c.await())
        assertEquals(123L, d.await())
        assertFalse(registry.isPending("SEC:2"))

        val e = registry.acquire("SEC:3")
        assertTrue(registry.fail("SEC:3"))
        assertTrue(e.await() <= 0)
    }

    @Test
    fun outboxPolicyForceScopingBackoffAndParking() {
        val now = 100_000L
        // Not due yet, no force.
        assertFalse(OutboxPolicy.isDue("p1", 1, now + 10_000, now))
        // Due by time.
        assertTrue(OutboxPolicy.isDue("p1", 1, now - 1, now))
        // Force only for the triggering peer.
        assertTrue(
            OutboxPolicy.isDue("p1", 1, now + 10_000, now, forcePeerNodeId = "p1")
        )
        assertFalse(
            OutboxPolicy.isDue("p2", 1, now + 10_000, now, forcePeerNodeId = "p1")
        )
        // v1.1.6: parked FAILED entries timer-retry at cap interval
        // (nextRetryAt in the past = due), and always move on force.
        assertTrue(OutboxPolicy.isDue("p1", 40, 0L, now))
        assertFalse(OutboxPolicy.isDue("p1", 40, now + 60_000, now))
        assertTrue(
            OutboxPolicy.isDue("p1", 40, 0L, now, forcePeerNodeId = "p1")
        )
        assertTrue(OutboxPolicy.isParked(40))
        assertFalse(OutboxPolicy.isParked(39))
        // Backoff grows and caps.
        assertTrue(OutboxPolicy.backoffMs(2) > OutboxPolicy.backoffMs(1))
        assertEquals(300_000L, OutboxPolicy.backoffMs(99))
    }

    @Test
    fun torToggleClearsSocksAndDhtFallbackRules() {
        assertTrue(TorPolicy.socksBridgeAfterParanoidToggle(true, false))
        assertFalse(TorPolicy.socksBridgeAfterParanoidToggle(false, true))
        assertFalse(TorPolicy.socksBridgeAfterParanoidToggle(false, false))
        // SOCKS only for onion / paranoid.
        assertTrue(TorPolicy.shouldUseSocks("abc.onion", false, 9050))
        assertFalse(TorPolicy.shouldUseSocks("203.0.113.7", false, 9050))
        assertTrue(TorPolicy.shouldUseSocks("203.0.113.7", true, 9050))
        assertFalse(TorPolicy.shouldUseSocks("abc.onion", true, 0))
        // DHT fallback whenever not paranoid, regardless of SOCKS toggle.
        assertTrue(TorPolicy.dhtFallbackAllowed(false))
        assertFalse(TorPolicy.dhtFallbackAllowed(true))
    }
}

package com.example

import com.example.p2p.EndpointPolicy
import com.example.p2p.FeaturePolicy
import com.example.p2p.PeerEndpointCandidate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class V120FeatureAndDeliveryTest {

    @Test
    fun typingThrottleAndExpiry() {
        assertTrue(FeaturePolicy.typingShouldSend(0L, 10_000L, true))
        assertFalse(FeaturePolicy.typingShouldSend(9_000L, 10_000L, true))
        assertFalse(FeaturePolicy.typingShouldSend(0L, 10_000L, false))
        assertTrue(FeaturePolicy.typingActive(10_000L, 14_999L))
        assertFalse(FeaturePolicy.typingActive(10_000L, 15_000L))
    }

    @Test
    fun replayWindow() {
        assertTrue(FeaturePolicy.replayAcceptable(100_000L, 200_000L, false))
        assertFalse(FeaturePolicy.replayAcceptable(100_000L, 500_000L, false))
        assertFalse(FeaturePolicy.replayAcceptable(100_000L, 200_000L, true))
    }

    @Test
    fun safeFileStemNeverTraverses() {
        val stem = FeaturePolicy.safeFileStem("../../etc/passwd")
        assertFalse(stem.contains("/"))
        assertFalse(stem.contains("."))
        assertEquals(32, stem.length)
        assertEquals("passwd", FeaturePolicy.sanitizeFileName("../../etc/passwd"))
        assertEquals("file.bin", FeaturePolicy.sanitizeFileName("..."))
    }

    @Test
    fun strictIpv4() {
        assertTrue(FeaturePolicy.isStrictIpv4("192.168.0.111"))
        assertFalse(FeaturePolicy.isStrictIpv4("192.168.00.1"))
        assertFalse(FeaturePolicy.isStrictIpv4("999.1.1.1"))
        assertFalse(FeaturePolicy.isStrictIpv4("1.2.3"))
        assertFalse(FeaturePolicy.isStrictIpv4("1.2.3.4.5"))
    }

    @Test
    fun perUserReactionToggle() {
        val (one, added1) = FeaturePolicy.toggleReaction("", "🔥", "aaaa")
        assertTrue(added1)
        val (two, _) = FeaturePolicy.toggleReaction(one, "🔥", "bbbb")
        assertEquals(2, FeaturePolicy.reactionCounts(two)["🔥"])
        val (three, added3) = FeaturePolicy.toggleReaction(two, "🔥", "aaaa")
        assertFalse(added3)
        assertEquals(1, FeaturePolicy.reactionCounts(three)["🔥"])
        assertEquals(2, FeaturePolicy.reactionCounts("🔥:2,⚡:1")["🔥"])
    }

    @Test
    fun pollTallyScheduledSearchSasSticker() {
        assertEquals(
            listOf(2, 1, 0),
            FeaturePolicy.pollTally(mapOf("a" to 0, "b" to 0, "c" to 1), 3)
        )
        assertTrue(FeaturePolicy.scheduledDue(100L, 100L))
        assertFalse(FeaturePolicy.scheduledDue(0L, 100L))
        assertTrue(FeaturePolicy.searchMatches("hi", "chat", "say Hi there"))
        assertEquals(
            FeaturePolicy.sasCode("bundleA", "bundleB"),
            FeaturePolicy.sasCode("bundleB", "bundleA")
        )
        assertTrue(FeaturePolicy.isStickerPayload("sticker:🔥"))
        assertFalse(FeaturePolicy.isStickerPayload("sticker:not-a-sticker"))
    }

    private fun candidate(
        lanIp: String? = "192.168.0.111",
        publicIp: String? = "103.234.202.15",
        publicPort: Int = 37845
    ) = PeerEndpointCandidate(
        nodeId = "a".repeat(40),
        displayName = "Peer",
        lanIp = lanIp,
        lanPort = EndpointPolicy.LISTEN_PORT,
        publicIp = publicIp,
        publicPort = publicPort,
        onionAddress = null,
        publicKeyHex = ""
    )

    @Test
    fun hairpinForSameLanAndSamePublic() {
        val hairpin = EndpointPolicy.hairpinEndpoints(
            candidate(), "192.168.0.111",
            myPublicIp = "103.234.202.15",
            localLanIp = "192.168.0.105"
        )
        assertEquals(
            listOf("103.234.202.15" to EndpointPolicy.LISTEN_PORT),
            hairpin
        )
        // Different subnet + different public IP: no hairpin.
        assertTrue(
            EndpointPolicy.hairpinEndpoints(
                candidate(lanIp = "10.0.0.5", publicIp = "8.8.8.8"),
                null,
                myPublicIp = "103.234.202.15",
                localLanIp = "192.168.0.105"
            ).isEmpty()
        )
    }

    @Test
    fun dhtEndpointNeedsHelloUnlessKnown() {
        val c = candidate()
        assertFalse(
            EndpointPolicy.dhtEndpointNeedsHello("103.234.202.15" to 37845, c)
        )
        assertFalse(
            EndpointPolicy.dhtEndpointNeedsHello(
                "192.168.0.111" to EndpointPolicy.LISTEN_PORT, c
            )
        )
        // Foreign DHT value (owner trace) must prove itself first.
        assertTrue(
            EndpointPolicy.dhtEndpointNeedsHello("178.149.103.203" to 42420, c)
        )
        assertTrue(
            EndpointPolicy.dhtEndpointNeedsHello("188.89.110.121" to 65014, null)
        )
    }

    @Test
    fun foreignDhtIpRankedAfterKnownIp() {
        val ranked = EndpointPolicy.rankResolvedEndpoints(
            resolved = listOf(
                "178.149.103.203" to 34561,
                "103.234.202.15" to 34561
            ),
            candidate = candidate(),
            votes = mapOf(
                ("178.149.103.203" to 34561) to 5,
                ("103.234.202.15" to 34561) to 1
            )
        )
        assertEquals("103.234.202.15", ranked.first().first)
    }
}

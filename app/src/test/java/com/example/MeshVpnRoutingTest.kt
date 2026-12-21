package com.example

import com.example.vpn.MeshAddressing
import com.example.vpn.MeshPacketCodec
import com.example.vpn.MeshPeerRoute
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.SecureRandom

/**
 * Host-JVM tests for the mesh VPN's pure helpers: deterministic addressing,
 * IPv4 parsing, route lookup, and the AES-256-GCM packet seal/open.
 * (The TUN service itself needs a device/emulator and is not covered here.)
 */
class MeshVpnRoutingTest {

    // --- MeshAddressing ---

    @Test
    fun virtualIp_isDeterministic() {
        val nodeId = "node-abc-123"
        assertEquals(
            MeshAddressing.virtualIpForNode(nodeId),
            MeshAddressing.virtualIpForNode(nodeId)
        )
    }

    @Test
    fun virtualIp_isInsideMeshSlash16AndNeverEndsInZeroOr255() {
        for (i in 0 until 2_000) {
            val ip = MeshAddressing.virtualIpForNode("node-$i")
            val parts = ip.split('.')
            assertEquals("unexpected shape for $ip", 4, parts.size)
            assertEquals("10", parts[0])
            assertEquals("66", parts[1])
            val hi = parts[2].toInt()
            val lo = parts[3].toInt()
            assertTrue("hi octet out of range in $ip", hi in 0..255)
            assertTrue("last octet must be 1..254 in $ip", lo in 1..254)
            assertNotEquals(MeshAddressing.MESH_NETWORK, ip)
            assertNotEquals(MeshAddressing.MESH_BROADCAST, ip)
            assertTrue(MeshAddressing.isMeshIp(ip))
        }
    }

    @Test
    fun virtualIp_differsForDifferentNodes() {
        // 16-bit host space: a handful of distinct ids should not all collide.
        val ips = (0 until 64).map { MeshAddressing.virtualIpForNode("peer-$it") }.toSet()
        assertTrue("expected mostly distinct addresses, got ${ips.size}/64", ips.size >= 60)
    }

    @Test
    fun virtualIp_rejectsBlankNodeId() {
        try {
            MeshAddressing.virtualIpForNode("  ")
            fail("blank node id must be rejected")
        } catch (expected: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun isMeshIp_rejectsNonMeshAndMalformed() {
        assertFalse(MeshAddressing.isMeshIp("10.67.0.5"))
        assertFalse(MeshAddressing.isMeshIp("192.168.1.5"))
        assertFalse(MeshAddressing.isMeshIp("10.66.0"))
        assertFalse(MeshAddressing.isMeshIp("10.66.0.256"))
        assertFalse(MeshAddressing.isMeshIp("10.66.0.x"))
        assertFalse(MeshAddressing.isMeshIp(""))
        assertTrue(MeshAddressing.isMeshIp("10.66.255.255"))
    }

    // --- IPv4 parsing ---

    private fun ipv4Packet(src: String, dst: String, payload: ByteArray = byteArrayOf(1, 2, 3)): ByteArray {
        val header = ByteArray(20)
        header[0] = 0x45 // version 4, IHL 5
        val total = 20 + payload.size
        header[2] = (total ushr 8).toByte()
        header[3] = total.toByte()
        header[8] = 64 // TTL
        header[9] = 17 // UDP
        src.split('.').forEachIndexed { i, octet -> header[12 + i] = octet.toInt().toByte() }
        dst.split('.').forEachIndexed { i, octet -> header[16 + i] = octet.toInt().toByte() }
        return header + payload
    }

    @Test
    fun parseDstAndSrcIp_readHeaderFields() {
        val packet = ipv4Packet("10.66.1.2", "10.66.3.4")
        assertEquals("10.66.3.4", MeshPacketCodec.parseDstIp(packet))
        assertEquals("10.66.1.2", MeshPacketCodec.parseSrcIp(packet))
        assertTrue(MeshPacketCodec.isIpv4(packet))
    }

    @Test
    fun parseDstIp_rejectsIpv6ShortAndMalformed() {
        val ipv6 = ByteArray(40).also { it[0] = 0x60 }
        assertNull(MeshPacketCodec.parseDstIp(ipv6))
        assertFalse(MeshPacketCodec.isIpv4(ipv6))

        assertNull(MeshPacketCodec.parseDstIp(ByteArray(0)))
        assertNull(MeshPacketCodec.parseDstIp(ByteArray(19).also { it[0] = 0x45 }))

        // IHL smaller than a minimum header.
        assertNull(MeshPacketCodec.parseDstIp(ByteArray(20).also { it[0] = 0x44 }))
        // IHL claims more header than the packet holds.
        assertNull(MeshPacketCodec.parseDstIp(ByteArray(20).also { it[0] = 0x4F }))
    }

    @Test
    fun parseDstIp_respectsLengthArgument() {
        val packet = ipv4Packet("10.66.1.2", "10.66.3.4")
        val padded = packet + ByteArray(64)
        assertEquals("10.66.3.4", MeshPacketCodec.parseDstIp(padded, packet.size))
        assertNull(MeshPacketCodec.parseDstIp(padded, 10))
    }

    // --- Route lookup ---

    private fun route(nodeId: String, ip: String) = MeshPeerRoute(
        peerNodeId = nodeId,
        displayName = nodeId,
        virtualIp = ip,
        sessionKey = ByteArray(32) { it.toByte() }
    )

    @Test
    fun routeForDst_matchesByVirtualIpOnly() {
        val routes = listOf(route("alice", "10.66.1.10"), route("bob", "10.66.2.20"))
        assertEquals("alice", MeshPacketCodec.routeForDst(routes, "10.66.1.10")?.peerNodeId)
        assertEquals("bob", MeshPacketCodec.routeForDst(routes, "10.66.2.20")?.peerNodeId)
        assertNull(MeshPacketCodec.routeForDst(routes, "10.66.9.9"))
        assertNull(MeshPacketCodec.routeForDst(emptyList(), "10.66.1.10"))
        // Broadcast is not a routable destination.
        assertNull(MeshPacketCodec.routeForDst(routes, MeshAddressing.MESH_BROADCAST))
    }

    @Test
    fun route_sessionKeyIsDefensivelyCopied() {
        val key = ByteArray(32) { 7 }
        val route = MeshPeerRoute("alice", "Alice", "10.66.1.10", key)
        key.fill(0)
        assertTrue(route.sessionKey.all { it == 7.toByte() })
    }

    // --- Seal / open ---

    private fun randomKey(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    @Test
    fun sealOpen_roundTripsWholePacket() {
        val key = randomKey()
        val packet = ipv4Packet("10.66.1.2", "10.66.3.4", ByteArray(100) { it.toByte() })
        val sealed = MeshPacketCodec.seal(key, "alice", "bob", packet)
        // nonce(12) + ciphertext + GCM tag(16)
        assertEquals(packet.size + MeshPacketCodec.NONCE_BYTES + 16, sealed.size)
        val opened = MeshPacketCodec.open(key, "alice", "bob", sealed)
        assertArrayEquals(packet, opened)
    }

    @Test
    fun seal_usesFreshNonceEachTime() {
        val key = randomKey()
        val packet = ipv4Packet("10.66.1.2", "10.66.3.4")
        val first = MeshPacketCodec.seal(key, "alice", "bob", packet)
        val second = MeshPacketCodec.seal(key, "alice", "bob", packet)
        assertFalse(first.contentEquals(second))
        assertArrayEquals(packet, MeshPacketCodec.open(key, "alice", "bob", first))
        assertArrayEquals(packet, MeshPacketCodec.open(key, "alice", "bob", second))
    }

    @Test
    fun open_rejectsTamperedCiphertextNonceAndTag() {
        val key = randomKey()
        val packet = ipv4Packet("10.66.1.2", "10.66.3.4")
        val sealed = MeshPacketCodec.seal(key, "alice", "bob", packet)

        val tamperedBody = sealed.copyOf().also { it[it.size - 20] = (it[it.size - 20] + 1).toByte() }
        assertNull(MeshPacketCodec.open(key, "alice", "bob", tamperedBody))

        val tamperedNonce = sealed.copyOf().also { it[0] = (it[0] + 1).toByte() }
        assertNull(MeshPacketCodec.open(key, "alice", "bob", tamperedNonce))

        val tamperedTag = sealed.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        assertNull(MeshPacketCodec.open(key, "alice", "bob", tamperedTag))

        assertNull(MeshPacketCodec.open(key, "alice", "bob", sealed.copyOf(sealed.size - 1)))
        assertNull(MeshPacketCodec.open(key, "alice", "bob", ByteArray(12)))
        assertNull(MeshPacketCodec.open(key, "alice", "bob", ByteArray(0)))
    }

    @Test
    fun open_rejectsWrongKeyAndWrongPeerPair() {
        val key = randomKey()
        val packet = ipv4Packet("10.66.1.2", "10.66.3.4")
        val sealed = MeshPacketCodec.seal(key, "alice", "bob", packet)

        assertNull(MeshPacketCodec.open(randomKey(), "alice", "bob", sealed))
        // AAD binds sender+receiver: reflection and re-targeting both fail.
        assertNull(MeshPacketCodec.open(key, "bob", "alice", sealed))
        assertNull(MeshPacketCodec.open(key, "alice", "carol", sealed))
        assertNull(MeshPacketCodec.open(key, "mallory", "bob", sealed))
    }

    @Test
    fun seal_rejectsNon256BitKey() {
        try {
            MeshPacketCodec.seal(ByteArray(16), "alice", "bob", ipv4Packet("10.66.1.2", "10.66.3.4"))
            fail("16-byte key must be rejected (AES-256 only)")
        } catch (expected: IllegalArgumentException) {
            // expected
        }
        assertNull(MeshPacketCodec.open(ByteArray(16), "alice", "bob", ByteArray(64)))
    }
}

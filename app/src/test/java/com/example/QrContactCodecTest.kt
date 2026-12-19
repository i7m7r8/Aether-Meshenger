package com.example

import com.example.data.local.LocalIdentityEntity
import com.example.p2p.QrContactCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class QrContactCodecTest {

    private fun sampleIdentity() = LocalIdentityEntity(
        id = 1,
        nodeId = "a1b2c3d4e5f60718293a4b5c6d7e8f90",
        onionAddress = "aethermeshv3onionexampleaddress56charslong1234567890ab.onion",
        displayName = "Alice Sovereign",
        bio = "P2P Mesh",
        publicKeyHex = "04deadbeefcafe1234567890",
        pqKemPublicKeyHex = "pq768deadbeef",
        fingerprint = "FP-1122-3344",
        listenPort = 42420,
        createdAt = 1_700_000_000_000L,
        publicBundle = "v2.testbundle"
    )

    @Test
    fun normalQrIncludesLanIpAndOnionAndRoundTripsCleanly() {
        val identity = sampleIdentity()
        val uri = QrContactCodec.buildContactUri(
            identity = identity,
            lanIp = "192.168.1.77",
            listenPort = 42420,
            realOnionAddress = identity.onionAddress,
            paranoidQr = false
        )

        val parsed = QrContactCodec.parseContactUri(uri)
        assertNotNull(parsed)
        parsed!!
        assertFalse(parsed.isParanoidQr)
        assertEquals(identity.nodeId, parsed.nodeId)
        assertEquals(identity.displayName, parsed.displayName)
        assertEquals("192.168.1.77", parsed.ipAddress)
        assertEquals(42420, parsed.port)
        assertEquals(identity.onionAddress, parsed.onionAddress)
        assertEquals(identity.publicBundle, parsed.publicKeyHex)
        assertEquals(identity.fingerprint, parsed.fingerprint)
    }

    @Test
    fun paranoidQrStripsLanIpAndForcesOnionMode() {
        val identity = sampleIdentity()
        val uri = QrContactCodec.buildContactUri(
            identity = identity,
            lanIp = "192.168.1.77",
            listenPort = 49152,
            realOnionAddress = identity.onionAddress,
            paranoidQr = true
        )

        assertFalse("Paranoid QR must never contain clearnet LAN IP", uri.contains("192.168.1.77"))
        val parsed = QrContactCodec.parseContactUri(uri)
        assertNotNull(parsed)
        parsed!!
        assertTrue(parsed.isParanoidQr)
        assertNull(parsed.ipAddress)
        assertEquals(42420, parsed.port)
        assertEquals(identity.onionAddress, parsed.onionAddress)
    }

    @Test
    fun multiaddrUriParsesNormalAndOnionCorrectly() {
        val lan = QrContactCodec.parseContactUri("aether://node12345@10.0.0.5:43000")
        assertNotNull(lan)
        assertFalse(lan!!.isParanoidQr)
        assertEquals("10.0.0.5", lan.ipAddress)
        assertEquals(42420, lan.port) // v1.1.9 LAN canonical

        val onion = QrContactCodec.parseContactUri("aether://node12345@abc123def456.onion:42420")
        assertNotNull(onion)
        assertTrue(onion!!.isParanoidQr)
        assertNull(onion.ipAddress)
        assertEquals("abc123def456.onion", onion.onionAddress)
    }
}

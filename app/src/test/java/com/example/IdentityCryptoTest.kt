package com.example

import com.example.crypto.IdentityCrypto
import com.example.crypto.PeerPublicKeys
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class IdentityCryptoTest {

    @Test
    fun generateProducesWellFormedKeys() {
        val id = IdentityCrypto.generate()
        assertEquals(32, id.ed25519Private.size)
        assertEquals(32, id.ed25519Public.size)
        assertEquals(32, id.x25519Private.size)
        assertEquals(32, id.x25519Public.size)
        assertEquals(1184, id.mlkemPublicEncoded.size)
        assertTrue(id.mlkemPrivateEncoded.isNotEmpty())

        val other = IdentityCrypto.generate()
        assertFalse(id.ed25519Public.contentEquals(other.ed25519Public))
        assertFalse(id.mlkemPublicEncoded.contentEquals(other.mlkemPublicEncoded))
    }

    @Test
    fun nodeIdAndFingerprintAreStable() {
        val id = IdentityCrypto.generate()
        val nodeId = IdentityCrypto.nodeIdFor(id.ed25519Public)
        assertEquals(40, nodeId.length)
        assertEquals(nodeId, IdentityCrypto.nodeIdFor(id.ed25519Public.copyOf()))
        assertTrue(nodeId.all { it in '0'..'9' || it in 'a'..'f' })

        val fingerprint = IdentityCrypto.fingerprint(id.publicBundle())
        assertEquals(16, fingerprint.split(":").size)
        assertEquals(fingerprint, IdentityCrypto.fingerprint(id.publicBundle()))
    }

    @Test
    fun bundleRoundTrips() {
        val id = IdentityCrypto.generate()

        val publicEncoded = id.publicBundle().encode()
        assertTrue(publicEncoded.startsWith("v2."))
        val decodedPublic = PeerPublicKeys.decode(publicEncoded)
        assertNotNull(decodedPublic)
        assertEquals(id.publicBundle(), decodedPublic)

        val privateEncoded = id.encodePrivateBundle()
        assertTrue(privateEncoded.startsWith("v2."))
        val decodedPrivate = com.example.crypto.IdentityKeyMaterial.decodePrivateBundle(privateEncoded)
        assertEquals(id, decodedPrivate)
    }

    @Test
    fun malformedAndLegacyBundlesAreRejected() {
        assertNull(PeerPublicKeys.decode(""))
        assertNull(PeerPublicKeys.decode("legacy-public-key-hex"))
        assertNull(PeerPublicKeys.decode("v1.AAAA.AAAA.AAAA"))
        assertNull(PeerPublicKeys.decode("v2.!!!.AAAA.AAAA"))
        assertNull(PeerPublicKeys.decode("v2.AAAA.AAAA.AAAA")) // wrong key sizes

        try {
            com.example.crypto.IdentityKeyMaterial.decodePrivateBundle("v1.whatever")
            fail("Legacy private bundle must be rejected")
        } catch (expected: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun signVerifyAndTamper() {
        val id = IdentityCrypto.generate()
        val data = "hello mesh".toByteArray()
        val signature = IdentityCrypto.sign(id.ed25519Private, data)
        assertEquals(64, signature.size)
        assertTrue(IdentityCrypto.verify(id.ed25519Public, data, signature))

        val tampered = data.copyOf().also { it[0] = (it[0] + 1).toByte() }
        assertFalse(IdentityCrypto.verify(id.ed25519Public, tampered, signature))

        val other = IdentityCrypto.generate()
        assertFalse(IdentityCrypto.verify(other.ed25519Public, data, signature))
        assertFalse(IdentityCrypto.verify(id.ed25519Public, data, ByteArray(64)))
        assertFalse(IdentityCrypto.verify(ByteArray(32), data, signature))
    }

    @Test
    fun x25519AgreementMatchesBothSides() {
        val alice = IdentityCrypto.generate()
        val bob = IdentityCrypto.generate()
        val aliceSecret = IdentityCrypto.x25519(alice.x25519Private, bob.x25519Public)
        val bobSecret = IdentityCrypto.x25519(bob.x25519Private, alice.x25519Public)
        assertEquals(32, aliceSecret.size)
        assertTrue(aliceSecret.contentEquals(bobSecret))
        assertFalse(aliceSecret.all { it == 0.toByte() })

        // Low-order peer key (all zero) must be rejected.
        try {
            IdentityCrypto.x25519(alice.x25519Private, ByteArray(32))
            fail("All-zero X25519 peer key must be rejected")
        } catch (expected: SecurityException) {
            // expected
        }
    }

    @Test
    fun mlkemEncapsulateDecapsulate() {
        val bob = IdentityCrypto.generate()
        val (ciphertext, secret) = IdentityCrypto.mlkemEncapsulate(bob.mlkemPublicEncoded)
        assertEquals(1088, ciphertext.size)
        assertEquals(32, secret.size)

        val recovered = IdentityCrypto.mlkemDecapsulate(bob.mlkemPrivateEncoded, ciphertext)
        assertTrue(secret.contentEquals(recovered))

        // A different identity must not recover the same secret
        // (ML-KEM implicit rejection yields an unrelated value).
        val eve = IdentityCrypto.generate()
        val wrong = IdentityCrypto.mlkemDecapsulate(eve.mlkemPrivateEncoded, ciphertext)
        assertFalse(secret.contentEquals(wrong))

        // Fresh encapsulations are randomized.
        val (ciphertext2, secret2) = IdentityCrypto.mlkemEncapsulate(bob.mlkemPublicEncoded)
        assertFalse(ciphertext.contentEquals(ciphertext2))
        assertFalse(secret.contentEquals(secret2))
    }

    @Test
    fun hkdfIsDeterministicAndInfoSeparated() {
        val ikm = ByteArray(32) { it.toByte() }
        val a = IdentityCrypto.hkdfSha256(ikm, null, "info-a".toByteArray())
        val b = IdentityCrypto.hkdfSha256(ikm, null, "info-a".toByteArray())
        val c = IdentityCrypto.hkdfSha256(ikm, null, "info-b".toByteArray())
        assertEquals(32, a.size)
        assertTrue(a.contentEquals(b))
        assertFalse(a.contentEquals(c))

        val long = IdentityCrypto.hkdfSha256(ikm, ByteArray(32), "info".toByteArray(), 64)
        assertEquals(64, long.size)
    }

    @Test
    fun aesGcmWithAadRoundTripAndTamper() {
        val key = IdentityCrypto.hkdfSha256(ByteArray(32) { 7 }, null, "k".toByteArray())
        val aad = "header".toByteArray()
        val sealed = IdentityCrypto.aesGcmEncrypt(key, "payload".toByteArray(), aad)
        assertEquals("payload", String(IdentityCrypto.aesGcmDecrypt(key, sealed, aad)))

        try {
            IdentityCrypto.aesGcmDecrypt(key, sealed, "other-header".toByteArray())
            fail("AAD mismatch must throw")
        } catch (expected: Exception) {
            // expected
        }
        val tampered = sealed.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        try {
            IdentityCrypto.aesGcmDecrypt(key, tampered, aad)
            fail("Tampered ciphertext must throw")
        } catch (expected: Exception) {
            // expected
        }
    }

    @Test
    fun sasEmojisMatchBothSides() {
        val alice = IdentityCrypto.generate()
        val bob = IdentityCrypto.generate()
        val ab = IdentityCrypto.sasEmojis(alice.publicBundle(), bob.publicBundle())
        val ba = IdentityCrypto.sasEmojis(bob.publicBundle(), alice.publicBundle())
        assertEquals(6, ab.size)
        assertEquals(ab, ba)
    }

    @Test
    fun staticPeerKeyMatchesBothSidesAndSeparatesInfo() {
        val alice = IdentityCrypto.generate()
        val bob = IdentityCrypto.generate()
        val aliceKey = IdentityCrypto.staticPeerKey(alice, bob.publicBundle(), "vpn-tx")
        val bobKey = IdentityCrypto.staticPeerKey(bob, alice.publicBundle(), "vpn-tx")
        assertEquals(32, aliceKey.size)
        assertTrue(aliceKey.contentEquals(bobKey))

        val otherInfo = IdentityCrypto.staticPeerKey(alice, bob.publicBundle(), "vpn-rx")
        assertFalse(aliceKey.contentEquals(otherInfo))
    }
}

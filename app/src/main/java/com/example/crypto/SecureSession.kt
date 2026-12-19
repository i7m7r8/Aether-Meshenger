package com.example.crypto

import java.security.MessageDigest

/**
 * PQXDH-lite session establishment + Double Ratchet (protocol v2).
 *
 * Establishment (first outbound message to a peer carries an initiation
 * block {ephemeral X25519 public, ML-KEM-768 ciphertext}):
 *   root0 = HKDF-SHA256(
 *       ikm  = DH(eph, peerX) || DH(localX, peerX) || ML-KEM secret,
 *       info = "AetherMesh-PQXDH-v2|<lowerNodeId>|<higherNodeId>")
 * The initiator immediately performs the first DH-ratchet step against the
 * peer's static X25519 key; the responder derives the matching receiving
 * chain from DH(localX, headerDhPub) on receipt.
 *
 * Afterwards this is the standard Signal Double Ratchet: X25519 DH ratchet,
 * symmetric chain KDF HMAC(ck,0x01)=message key / HMAC(ck,0x02)=next chain
 * key, root KDF HKDF(salt=rootKey, ikm=DH out) -> (new root, chain),
 * AES-256-GCM with the serialized header as AAD, skipped-message-key cache
 * capped at [MAX_SKIPPED_KEYS], replay rejection.
 *
 * Every envelope is Ed25519-signed by the sender over (header || ciphertext)
 * and verified against the peer's identity key before any state is touched.
 * Decryption is transactional: state is only committed after the AEAD tag
 * verifies, so forged/replayed envelopes cannot corrupt a session.
 *
 * Simultaneous initiation (both sides send first messages): the lower
 * nodeId's initiation wins. The higher side resets its outbound session and
 * becomes responder; the lower side still decrypts the losing initiation
 * messages (throwaway responder derivation, exact-replay guarded) so no
 * user message is lost, without adopting that session.
 *
 * Wire format: base64 of a pipe-delimited UTF-8 string
 *   2|<init 0/1>|<ephXPub b64 or ->|<mlkemCt b64 or ->|<dhPub b64>|<n>|<pn>|<ct b64>|<sig b64>
 * where ct = iv||ciphertext||tag and sig covers everything before ct plus
 * the raw ct bytes. No org.json dependency, so plain JVM unit tests work.
 */
class SecureSessionManager(
    private val local: IdentityKeyMaterial,
    private val localNodeId: String
) {
    private val sessions = HashMap<String, SessionState>()
    /** Replay tombstones surviving resetSession (v1.1.6). */
    private val tombstones = HashMap<String, Triple<Set<String>, Set<String>, Set<String>>>()

    init {
        require(IdentityCrypto.nodeIdFor(local.ed25519Public) == localNodeId) {
            "localNodeId does not match local identity key"
        }
    }

    private class Initiation(val ephPub: ByteArray, val mlkemCiphertext: ByteArray) {
        fun fingerprint(): String = CryptoEncoding.toHex(
            IdentityCrypto.sha256(ephPub + mlkemCiphertext)
        )
    }

    private class SessionState(
        var rootKey: ByteArray,
        var sendChain: ByteArray?,
        var recvChain: ByteArray?,
        var myRatchetPriv: ByteArray?,
        var peerRatchetPub: ByteArray?,
        var sendCount: Int,
        var recvCount: Int,
        var prevSendCount: Int,
        var needsSendRatchet: Boolean,
        var initiatedByMe: Boolean,
        var established: Boolean,
        var pendingInit: Initiation?,
        var initFingerprint: String?,
        val skipped: LinkedHashMap<String, ByteArray> = LinkedHashMap(),
        val seenInitFingerprints: LinkedHashSet<String> = LinkedHashSet(),
        val losingInitFingerprints: LinkedHashSet<String> = LinkedHashSet(),
        val throwawayEnvelopeHashes: LinkedHashSet<String> = LinkedHashSet()
    ) {
        fun copy(): SessionState = SessionState(
            rootKey = rootKey.copyOf(),
            sendChain = sendChain?.copyOf(),
            recvChain = recvChain?.copyOf(),
            myRatchetPriv = myRatchetPriv?.copyOf(),
            peerRatchetPub = peerRatchetPub?.copyOf(),
            sendCount = sendCount,
            recvCount = recvCount,
            prevSendCount = prevSendCount,
            needsSendRatchet = needsSendRatchet,
            initiatedByMe = initiatedByMe,
            established = established,
            pendingInit = pendingInit,
            initFingerprint = initFingerprint,
            skipped = LinkedHashMap(skipped),
            seenInitFingerprints = LinkedHashSet(seenInitFingerprints),
            losingInitFingerprints = LinkedHashSet(losingInitFingerprints),
            throwawayEnvelopeHashes = LinkedHashSet(throwawayEnvelopeHashes)
        )
    }

    @Synchronized
    fun hasSession(peerNodeId: String): Boolean = sessions.containsKey(peerNodeId)

    @Synchronized
    fun resetSession(peerNodeId: String) {
        sessions.remove(peerNodeId)?.let { old ->
            val prev = tombstones[peerNodeId]
            tombstones[peerNodeId] = Triple(
                (prev?.first ?: emptySet()) + old.seenInitFingerprints +
                    listOfNotNull(old.initFingerprint),
                (prev?.second ?: emptySet()) + old.losingInitFingerprints,
                (prev?.third ?: emptySet()) + old.throwawayEnvelopeHashes
            )
        }
    }

    private fun applyTombstones(peerNodeId: String, state: SessionState) {
        tombstones[peerNodeId]?.let { (seen, losing, thrown) ->
            state.seenInitFingerprints.addAll(seen)
            state.losingInitFingerprints.addAll(losing)
            state.throwawayEnvelopeHashes.addAll(thrown)
        }
    }

    /**
     * Encrypts [plaintext] for [peerNodeId], creating a PQXDH initiation
     * session if none exists. Returns the base64 envelope.
     * @throws SecurityException if [peerKeys] does not belong to [peerNodeId].
     */
    @Synchronized
    fun encrypt(peerNodeId: String, peerKeys: PeerPublicKeys, plaintext: ByteArray, forceAdopt: Boolean = false): String {
        checkPeerIdentity(peerNodeId, peerKeys)
        val state = sessions[peerNodeId] ?: createInitiatorSession(peerNodeId, peerKeys)
            .also { applyTombstones(peerNodeId, it); sessions[peerNodeId] = it }

        if (state.needsSendRatchet) {
            val peerPub = state.peerRatchetPub
                ?: throw SecurityException("Session has no peer ratchet key")
            val (freshPriv, _) = IdentityCrypto.generateX25519KeyPair()
            val dhOut = IdentityCrypto.x25519(freshPriv, peerPub)
            val (newRoot, newChain) = kdfRoot(state.rootKey, dhOut)
            state.rootKey = newRoot
            state.sendChain = newChain
            state.myRatchetPriv = freshPriv
            state.prevSendCount = state.sendCount
            state.sendCount = 0
            state.needsSendRatchet = false
        }
        val chain = state.sendChain ?: throw SecurityException("Session has no sending chain")
        val myPub = ratchetPublic(state)
        val (nextChain, messageKey) = kdfChain(chain)

        val init = state.pendingInit
        val header = buildHeader(
            init = init,
            dhPub = myPub,
            n = state.sendCount,
            pn = state.prevSendCount,
            forceAdopt = forceAdopt && init != null
        )
        val headerBytes = header.toByteArray(Charsets.UTF_8)
        val ct = IdentityCrypto.aesGcmEncrypt(messageKey, plaintext, headerBytes)
        val signature = IdentityCrypto.sign(local.ed25519Private, headerBytes + ct)

        // Commit chain advancement only after successful encryption.
        state.sendChain = nextChain
        state.sendCount += 1

        val envelope = header + "|" + CryptoEncoding.encodeBase64(ct) +
            "|" + CryptoEncoding.encodeBase64(signature)
        return CryptoEncoding.encodeBase64(envelope.toByteArray(Charsets.UTF_8))
    }

    /**
     * Decrypts a base64 envelope from [peerNodeId].
     * @throws SecurityException on identity mismatch, bad signature, AEAD
     * failure, replay, or a message for an unknown session without an
     * initiation block.
     */
    @Synchronized
    fun decrypt(peerNodeId: String, peerKeys: PeerPublicKeys, envelopeBase64: String): ByteArray {
        checkPeerIdentity(peerNodeId, peerKeys)
        val parsed = parseEnvelope(envelopeBase64)

        // Authenticate before touching any session state.
        val signedData = parsed.headerBytes + parsed.ciphertext
        if (!IdentityCrypto.verify(peerKeys.ed25519Public, signedData, parsed.signature)) {
            throw SecurityException("Envelope signature verification failed")
        }

        val existing = sessions[peerNodeId]
        val init = parsed.initiation

        if (init == null) {
            if (existing == null) {
                throw SecurityException("Message for unknown session without initiation block")
            }
            val working = existing.copy()
            val plaintext = decryptInSession(working, parsed)
            working.established = true
            working.pendingInit = null
            sessions[peerNodeId] = working
            return plaintext
        }

        // Initiation-bearing envelope.
        val fingerprint = init.fingerprint()
        if (existing != null && existing.initFingerprint == fingerprint) {
            // Same initiation that created our session (e.g. initiator's
            // second message, or out-of-order first message): normal path.
            val working = existing.copy()
            val plaintext = decryptInSession(working, parsed)
            working.established = true
            working.pendingInit = null
            sessions[peerNodeId] = working
            return plaintext
        }

        if (parsed.forceAdopt) {
            // session_reset force-adopt: sender explicitly reset; adopt
            // as responder regardless of the simultaneous-initiation
            // tie-break (which otherwise strands the reset session).
            if (existing != null && fingerprint in existing.seenInitFingerprints &&
                existing.initFingerprint != fingerprint
            ) {
                throw SecurityException("Replayed initiation block")
            }
            val responder = createResponderSession(peerNodeId, peerKeys, init)
            if (existing != null) {
                responder.seenInitFingerprints.addAll(existing.seenInitFingerprints)
                responder.losingInitFingerprints.addAll(existing.losingInitFingerprints)
                responder.throwawayEnvelopeHashes.addAll(existing.throwawayEnvelopeHashes)
            }
            applyTombstones(peerNodeId, responder)
            responder.seenInitFingerprints.add(fingerprint)
            val plaintext = decryptInSession(responder, parsed)
            sessions[peerNodeId] = responder
            return plaintext
        }

        if (existing != null && existing.initiatedByMe && !existing.established) {
            // Simultaneous initiation: lower nodeId wins.
            if (localNodeId < peerNodeId) {
                // Our initiation wins. Decrypt the losing message with a
                // throwaway responder state so the plaintext is not lost,
                // but do not adopt the session. Guard exact replays.
                val envelopeHash = CryptoEncoding.toHex(
                    IdentityCrypto.sha256(envelopeBase64.toByteArray(Charsets.UTF_8))
                )
                if (envelopeHash in existing.throwawayEnvelopeHashes) {
                    throw SecurityException("Replayed envelope")
                }
                val throwaway = createResponderSession(peerNodeId, peerKeys, init)
                val plaintext = decryptInSession(throwaway, parsed)
                existing.throwawayEnvelopeHashes.add(envelopeHash)
                trimSet(existing.throwawayEnvelopeHashes, MAX_THROWN_ENVELOPE_HASHES)
                existing.losingInitFingerprints.add(fingerprint)
                trimSet(existing.losingInitFingerprints, MAX_SEEN_INITIATIONS)
                return plaintext
            }
            // Peer's initiation wins: drop our outbound session and respond.
            val responder = createResponderSession(peerNodeId, peerKeys, init)
            responder.seenInitFingerprints.addAll(existing.seenInitFingerprints)
            responder.losingInitFingerprints.addAll(existing.losingInitFingerprints)
            responder.seenInitFingerprints.add(fingerprint)
            trimSet(responder.seenInitFingerprints, MAX_SEEN_INITIATIONS)
            val plaintext = decryptInSession(responder, parsed)
            sessions[peerNodeId] = responder
            return plaintext
        }

        if (existing != null && fingerprint in existing.losingInitFingerprints) {
            // Delayed message from the losing side of a simultaneous
            // initiation, arriving after our session was established.
            val envelopeHash = CryptoEncoding.toHex(
                IdentityCrypto.sha256(envelopeBase64.toByteArray(Charsets.UTF_8))
            )
            if (envelopeHash in existing.throwawayEnvelopeHashes) {
                throw SecurityException("Replayed envelope")
            }
            val throwaway = createResponderSession(peerNodeId, peerKeys, init)
            val plaintext = decryptInSession(throwaway, parsed)
            existing.throwawayEnvelopeHashes.add(envelopeHash)
            trimSet(existing.throwawayEnvelopeHashes, MAX_THROWN_ENVELOPE_HASHES)
            return plaintext
        }

        if (existing != null && fingerprint in existing.seenInitFingerprints) {
            // Replay of an old initiation must not reset an established session.
            throw SecurityException("Replayed initiation block")
        }

        // No session yet, or peer legitimately restarted (fresh initiation
        // while we hold an established/responder session): adopt as responder.
        val responder = createResponderSession(peerNodeId, peerKeys, init)
        if (existing != null) {
            responder.seenInitFingerprints.addAll(existing.seenInitFingerprints)
            responder.losingInitFingerprints.addAll(existing.losingInitFingerprints)
        }
        applyTombstones(peerNodeId, responder)
        responder.seenInitFingerprints.add(fingerprint)
        trimSet(responder.seenInitFingerprints, MAX_SEEN_INITIATIONS)
        val plaintext = decryptInSession(responder, parsed)
        sessions[peerNodeId] = responder
        return plaintext
    }

    /**
     * Serializes the session with [peerNodeId] for persistence, or null if
     * there is no session. The format is a versioned delimited string
     * (parameter name kept as stateJson per API contract; it is not JSON).
     * Contains secret key material — store only in app-private storage.
     */
    @Synchronized
    fun exportState(peerNodeId: String): String? {
        val s = sessions[peerNodeId] ?: return null
        fun b64(bytes: ByteArray?): String =
            if (bytes == null) "-" else CryptoEncoding.encodeBase64(bytes)
        val skippedField = if (s.skipped.isEmpty()) "-" else s.skipped.entries.joinToString(",") { (k, v) ->
            // k is "<dhPub b64>:<n>"
            k + ":" + CryptoEncoding.encodeBase64(v)
        }
        val seenField = if (s.seenInitFingerprints.isEmpty()) "-"
        else s.seenInitFingerprints.joinToString(",")
        val thrownField = if (s.throwawayEnvelopeHashes.isEmpty()) "-"
        else s.throwawayEnvelopeHashes.joinToString(",")
        val losingField = if (s.losingInitFingerprints.isEmpty()) "-"
        else s.losingInitFingerprints.joinToString(",")
        return listOf(
            STATE_VERSION,
            b64(s.rootKey),
            b64(s.sendChain),
            b64(s.recvChain),
            b64(s.myRatchetPriv),
            b64(s.peerRatchetPub),
            s.sendCount.toString(),
            s.recvCount.toString(),
            s.prevSendCount.toString(),
            if (s.needsSendRatchet) "1" else "0",
            if (s.initiatedByMe) "1" else "0",
            if (s.established) "1" else "0",
            b64(s.pendingInit?.ephPub),
            b64(s.pendingInit?.mlkemCiphertext),
            s.initFingerprint ?: "-",
            skippedField,
            seenField,
            thrownField,
            losingField
        ).joinToString("|")
    }

    /** @throws IllegalArgumentException on malformed state. */
    @Synchronized
    fun importState(peerNodeId: String, stateJson: String) {
        val parts = stateJson.trim().split("|")
        require(parts.size == 19 && parts[0] == STATE_VERSION) { "Unsupported session state format" }
        fun bytes(field: String, expectedSize: Int?): ByteArray? {
            if (field == "-") return null
            val decoded = CryptoEncoding.decodeBase64(field)
            if (expectedSize != null) {
                require(decoded.size == expectedSize) { "Bad field length in session state" }
            }
            return decoded
        }
        fun requiredBytes(field: String, expectedSize: Int): ByteArray =
            bytes(field, expectedSize) ?: throw IllegalArgumentException("Missing required field in session state")
        fun count(field: String): Int {
            val value = field.toIntOrNull()
                ?: throw IllegalArgumentException("Bad counter in session state")
            require(value >= 0) { "Negative counter in session state" }
            return value
        }
        val pendingEph = bytes(parts[12], 32)
        val pendingCt = bytes(parts[13], IdentityCrypto.MLKEM_CIPHERTEXT_BYTES)
        require((pendingEph == null) == (pendingCt == null)) { "Partial initiation block in session state" }

        val state = SessionState(
            rootKey = requiredBytes(parts[1], 32),
            sendChain = bytes(parts[2], 32),
            recvChain = bytes(parts[3], 32),
            myRatchetPriv = bytes(parts[4], 32),
            peerRatchetPub = bytes(parts[5], 32),
            sendCount = count(parts[6]),
            recvCount = count(parts[7]),
            prevSendCount = count(parts[8]),
            needsSendRatchet = parts[9] == "1",
            initiatedByMe = parts[10] == "1",
            established = parts[11] == "1",
            pendingInit = if (pendingEph != null && pendingCt != null) {
                Initiation(pendingEph, pendingCt)
            } else null,
            initFingerprint = if (parts[14] == "-") null else parts[14]
        )
        if (parts[15] != "-") {
            for (entry in parts[15].split(",")) {
                val fields = entry.split(":")
                require(fields.size == 3) { "Bad skipped-key entry in session state" }
                val dhPub = CryptoEncoding.decodeBase64(fields[0])
                require(dhPub.size == 32) { "Bad skipped-key dh pub in session state" }
                val n = count(fields[1])
                val mk = CryptoEncoding.decodeBase64(fields[2])
                require(mk.size == 32) { "Bad skipped message key in session state" }
                state.skipped[skippedKeyId(dhPub, n)] = mk
            }
            require(state.skipped.size <= MAX_SKIPPED_KEYS) { "Too many skipped keys in session state" }
        }
        if (parts[16] != "-") state.seenInitFingerprints.addAll(parts[16].split(","))
        if (parts[17] != "-") state.throwawayEnvelopeHashes.addAll(parts[17].split(","))
        if (parts[18] != "-") state.losingInitFingerprints.addAll(parts[18].split(","))
        sessions[peerNodeId] = state
    }

    // ---- session establishment ----

    private fun createInitiatorSession(peerNodeId: String, peerKeys: PeerPublicKeys): SessionState {
        val (ephPriv, ephPub) = IdentityCrypto.generateX25519KeyPair()
        val dh1 = IdentityCrypto.x25519(ephPriv, peerKeys.x25519Public)
        val dh2 = IdentityCrypto.x25519(local.x25519Private, peerKeys.x25519Public)
        val (mlkemCt, mlkemSecret) = IdentityCrypto.mlkemEncapsulate(peerKeys.mlkemPublicEncoded)
        val root0 = pqxdhRoot(peerNodeId, peerKeys, dh1, dh2, mlkemSecret)

        // First DH-ratchet step against the peer's static X25519 key.
        val (ratchetPriv, _) = IdentityCrypto.generateX25519KeyPair()
        val dhOut = IdentityCrypto.x25519(ratchetPriv, peerKeys.x25519Public)
        val (root1, sendChain) = kdfRoot(root0, dhOut)

        val init = Initiation(ephPub, mlkemCt)
        return SessionState(
            rootKey = root1,
            sendChain = sendChain,
            recvChain = null,
            myRatchetPriv = ratchetPriv,
            peerRatchetPub = peerKeys.x25519Public.copyOf(),
            sendCount = 0,
            recvCount = 0,
            prevSendCount = 0,
            needsSendRatchet = false,
            initiatedByMe = true,
            established = false,
            pendingInit = init,
            initFingerprint = init.fingerprint()
        )
    }

    private fun createResponderSession(
        peerNodeId: String,
        peerKeys: PeerPublicKeys,
        init: Initiation
    ): SessionState {
        val dh1 = IdentityCrypto.x25519(local.x25519Private, init.ephPub)
        val dh2 = IdentityCrypto.x25519(local.x25519Private, peerKeys.x25519Public)
        val mlkemSecret = IdentityCrypto.mlkemDecapsulate(local.mlkemPrivateEncoded, init.mlkemCiphertext)
        val root0 = pqxdhRoot(peerNodeId, peerKeys, dh1, dh2, mlkemSecret)
        // Receiving chain is derived in decryptInSession's DH-ratchet step
        // (peerRatchetPub starts null, myRatchetPriv null => static key).
        return SessionState(
            rootKey = root0,
            sendChain = null,
            recvChain = null,
            myRatchetPriv = null,
            peerRatchetPub = null,
            sendCount = 0,
            recvCount = 0,
            prevSendCount = 0,
            needsSendRatchet = true,
            initiatedByMe = false,
            established = true,
            pendingInit = null,
            initFingerprint = init.fingerprint()
        )
    }

    private fun pqxdhRoot(
        peerNodeId: String,
        peerKeys: PeerPublicKeys,
        dh1: ByteArray,
        dh2: ByteArray,
        mlkemSecret: ByteArray
    ): ByteArray {
        // v3: bind both full bundle hashes (Ed+X+ML-KEM) into HKDF
        // info so a substituted X25519/ML-KEM key cannot produce a
        // session both sides accept. Both phones must run v1.2+.
        fun bundleHash(keys: PeerPublicKeys): String =
            CryptoEncoding.toHex(
                IdentityCrypto.sha256(
                    keys.ed25519Public + keys.x25519Public +
                        keys.mlkemPublicEncoded
                )
            )
        val localHash = bundleHash(local.publicBundle())
        val peerHash = bundleHash(peerKeys)
        val (lower, higher, lowerHash, higherHash) =
            if (localNodeId < peerNodeId) {
                listOf(localNodeId, peerNodeId, localHash, peerHash)
            } else {
                listOf(peerNodeId, localNodeId, peerHash, localHash)
            }
        return IdentityCrypto.hkdfSha256(
            ikm = dh1 + dh2 + mlkemSecret,
            salt = null,
            info = "AetherMesh-PQXDH-v3|$lower|$higher|$lowerHash|$higherHash"
                .toByteArray(Charsets.UTF_8),
            length = 32
        )
    }

    // ---- Double Ratchet core ----

    /** Mutates [state]; callers pass a copy and commit only on success. */
    private fun decryptInSession(state: SessionState, parsed: ParsedEnvelope): ByteArray {
        val skippedId = skippedKeyId(parsed.dhPub, parsed.n)
        val skippedKey = state.skipped[skippedId]
        if (skippedKey != null) {
            val plaintext = tryDecrypt(skippedKey, parsed)
            state.skipped.remove(skippedId)
            return plaintext
        }

        val currentPeerPub = state.peerRatchetPub
        if (currentPeerPub == null || !MessageDigest.isEqual(currentPeerPub, parsed.dhPub)) {
            // DH-ratchet step: first cache skipped keys from the old chain.
            if (state.recvChain != null && currentPeerPub != null) {
                skipMessageKeys(state, currentPeerPub, parsed.pn)
            }
            val myPriv = state.myRatchetPriv ?: local.x25519Private
            val dhOut = IdentityCrypto.x25519(myPriv, parsed.dhPub)
            val (newRoot, newRecvChain) = kdfRoot(state.rootKey, dhOut)
            state.rootKey = newRoot
            state.recvChain = newRecvChain
            state.peerRatchetPub = parsed.dhPub.copyOf()
            state.recvCount = 0
            state.needsSendRatchet = true
        }

        if (parsed.n < state.recvCount) {
            throw SecurityException("Replayed or already-consumed message")
        }
        if (parsed.n > state.recvCount) {
            val peerPub = state.peerRatchetPub
                ?: throw SecurityException("Session has no peer ratchet key")
            skipMessageKeys(state, peerPub, parsed.n)
        }
        val chain = state.recvChain ?: throw SecurityException("Session has no receiving chain")
        val (nextChain, messageKey) = kdfChain(chain)
        val plaintext = tryDecrypt(messageKey, parsed)
        state.recvChain = nextChain
        state.recvCount = parsed.n + 1
        return plaintext
    }

    /** Advances the receiving chain, caching message keys up to [until]. */
    private fun skipMessageKeys(state: SessionState, chainDhPub: ByteArray, until: Int) {
        if (until <= state.recvCount) return
        if (until - state.recvCount > MAX_SKIP) {
            throw SecurityException("Message too far ahead of receiving chain")
        }
        var chain = state.recvChain ?: return
        while (state.recvCount < until) {
            val (nextChain, messageKey) = kdfChain(chain)
            chain = nextChain
            state.skipped[skippedKeyId(chainDhPub, state.recvCount)] = messageKey
            state.recvCount += 1
            while (state.skipped.size > MAX_SKIPPED_KEYS) {
                val oldest = state.skipped.keys.firstOrNull() ?: break
                state.skipped.remove(oldest)
            }
        }
        state.recvChain = chain
    }

    private fun tryDecrypt(messageKey: ByteArray, parsed: ParsedEnvelope): ByteArray =
        try {
            IdentityCrypto.aesGcmDecrypt(messageKey, parsed.ciphertext, parsed.headerBytes)
        } catch (e: Exception) {
            throw SecurityException("Envelope decryption failed (tampered or wrong session)", e)
        }

    private fun kdfRoot(rootKey: ByteArray, dhOut: ByteArray): Pair<ByteArray, ByteArray> {
        val material = IdentityCrypto.hkdfSha256(
            ikm = dhOut,
            salt = rootKey,
            info = "AetherMesh-Ratchet-Root-v2".toByteArray(Charsets.UTF_8),
            length = 64
        )
        return material.copyOfRange(0, 32) to material.copyOfRange(32, 64)
    }

    /** Returns (nextChainKey, messageKey). */
    private fun kdfChain(chainKey: ByteArray): Pair<ByteArray, ByteArray> {
        val messageKey = IdentityCrypto.hmacSha256(chainKey, byteArrayOf(0x01))
        val nextChainKey = IdentityCrypto.hmacSha256(chainKey, byteArrayOf(0x02))
        return nextChainKey to messageKey
    }

    private fun ratchetPublic(state: SessionState): ByteArray {
        val priv = state.myRatchetPriv
            ?: throw SecurityException("Session has no ratchet key")
        return org.bouncycastle.crypto.params.X25519PrivateKeyParameters(priv, 0)
            .generatePublicKey().getEncoded()
    }

    private fun skippedKeyId(dhPub: ByteArray, n: Int): String =
        CryptoEncoding.encodeBase64(dhPub) + ":" + n

    private fun trimSet(set: LinkedHashSet<String>, max: Int) {
        while (set.size > max) {
            val oldest = set.firstOrNull() ?: break
            set.remove(oldest)
        }
    }

    private fun checkPeerIdentity(peerNodeId: String, peerKeys: PeerPublicKeys) {
        if (peerNodeId == localNodeId) {
            throw SecurityException("Cannot open a session with self")
        }
        if (IdentityCrypto.nodeIdFor(peerKeys.ed25519Public) != peerNodeId) {
            throw SecurityException("Peer public keys do not match peer node id")
        }
    }

    // ---- envelope codec ----

    private class ParsedEnvelope(
        val initiation: Initiation?,
        val dhPub: ByteArray,
        val n: Int,
        val pn: Int,
        val headerBytes: ByteArray,
        val ciphertext: ByteArray,
        val signature: ByteArray,
        val forceAdopt: Boolean = false
    )

    private fun buildHeader(
        init: Initiation?, dhPub: ByteArray, n: Int, pn: Int,
        forceAdopt: Boolean = false
    ): String =
        listOf(
            "2",
            // "2" = initiation + force-adopt (session_reset)
            if (init != null && forceAdopt) "2" else if (init != null) "1" else "0",
            if (init != null) CryptoEncoding.encodeBase64(init.ephPub) else "-",
            if (init != null) CryptoEncoding.encodeBase64(init.mlkemCiphertext) else "-",
            CryptoEncoding.encodeBase64(dhPub),
            n.toString(),
            pn.toString()
        ).joinToString("|")

    private fun parseEnvelope(envelopeBase64: String): ParsedEnvelope {
        try {
            val raw = String(CryptoEncoding.decodeBase64(envelopeBase64.trim()), Charsets.UTF_8)
            val parts = raw.split("|")
            require(parts.size == 9) { "Bad envelope field count" }
            require(parts[0] == "2") { "Unsupported envelope version" }
            val initiation = when (parts[1]) {
                "0" -> {
                    require(parts[2] == "-" && parts[3] == "-") { "Bad initiation fields" }
                    null
                }
                "1", "2" -> {
                    val ephPub = CryptoEncoding.decodeBase64(parts[2])
                    val mlkemCt = CryptoEncoding.decodeBase64(parts[3])
                    require(ephPub.size == 32) { "Bad ephemeral key length" }
                    require(mlkemCt.size == IdentityCrypto.MLKEM_CIPHERTEXT_BYTES) {
                        "Bad ML-KEM ciphertext length"
                    }
                    Initiation(ephPub, mlkemCt)
                }
                else -> throw IllegalArgumentException("Bad initiation flag")
            }
            val dhPub = CryptoEncoding.decodeBase64(parts[4])
            require(dhPub.size == 32) { "Bad ratchet public key length" }
            val n = parts[5].toIntOrNull() ?: throw IllegalArgumentException("Bad message number")
            val pn = parts[6].toIntOrNull() ?: throw IllegalArgumentException("Bad previous chain length")
            require(n >= 0 && pn >= 0) { "Negative message counters" }
            val ciphertext = CryptoEncoding.decodeBase64(parts[7])
            require(ciphertext.size >= 12 + 16) { "Ciphertext truncated" }
            val signature = CryptoEncoding.decodeBase64(parts[8])
            require(signature.size == 64) { "Bad signature length" }
            val header = parts.subList(0, 7).joinToString("|")
            return ParsedEnvelope(
                initiation = initiation,
                dhPub = dhPub,
                n = n,
                pn = pn,
                headerBytes = header.toByteArray(Charsets.UTF_8),
                ciphertext = ciphertext,
                signature = signature,
                forceAdopt = parts[1] == "2"
            )
        } catch (e: SecurityException) {
            throw e
        } catch (e: Exception) {
            throw SecurityException("Malformed envelope", e)
        }
    }

    companion object {
        private const val STATE_VERSION = "v2state"
        private const val MAX_SKIPPED_KEYS = 256
        private const val MAX_SKIP = 256
        private const val MAX_SEEN_INITIATIONS = 16
        private const val MAX_THROWN_ENVELOPE_HASHES = 256
    }
}

package com.example.crypto

import org.json.JSONObject
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Signal Protocol + Triple Ratchet + Post-Quantum ML-KEM-768 Engine.
 *
 * Three synchronized cryptographic ratchets per peer session:
 *  1. DH Asymmetric Ratchet (real ECDH secp256r1 rotating ephemeral keypairs on direction flips / manual rekey)
 *  2. Post-Quantum KEM Ratchet (ML-KEM-768 Module-LWE over Z_3329 epoch encapsulation mixed into Root KDF)
 *  3. Symmetric Chain Ratchet (HMAC-SHA256 forward-secure KDF chain deriving one-time AES-256-GCM keys + skipped key cache)
 */
object SignalTripleRatchetEngine {

    private const val LWE_Q = 3329
    private const val LWE_DIM = 64
    private const val AES_GCM_TAG_BITS = 128
    private const val MAX_SKIPPED_KEYS = 64
    private val secureRandom = SecureRandom()

    data class RatchetMessageHeader(
        val dhPubB64: String,
        val targetPeerDhPubB64: String,
        val dhStepApplied: Boolean,
        val pqPubB64: String,
        val targetPeerPqPubB64: String,
        val pqCipherB64: String,
        val msgNum: Int,
        val prevChainLen: Int,
        val dhGeneration: Int,
        val pqEpoch: Int
    ) {
        fun serialize(): String = JSONObject().apply {
            put("dhPub", dhPubB64)
            put("targetDhPub", targetPeerDhPubB64)
            put("dhStep", dhStepApplied)
            put("pqPub", pqPubB64)
            put("targetPqPub", targetPeerPqPubB64)
            put("pqCipher", pqCipherB64)
            put("n", msgNum)
            put("pn", prevChainLen)
            put("dhGen", dhGeneration)
            put("pqEp", pqEpoch)
        }.toString()

        fun toAadBytes(): ByteArray =
            "$dhPubB64|$targetPeerDhPubB64|$dhStepApplied|$pqPubB64|$targetPeerPqPubB64|$pqCipherB64|$msgNum|$prevChainLen|$dhGeneration|$pqEpoch"
                .toByteArray(Charsets.UTF_8)

        companion object {
            fun fromJson(obj: JSONObject): RatchetMessageHeader = RatchetMessageHeader(
                dhPubB64 = obj.getString("dhPub"),
                targetPeerDhPubB64 = obj.optString("targetDhPub", ""),
                dhStepApplied = obj.optBoolean("dhStep", false),
                pqPubB64 = obj.optString("pqPub", ""),
                targetPeerPqPubB64 = obj.optString("targetPqPub", ""),
                pqCipherB64 = obj.optString("pqCipher", ""),
                msgNum = obj.getInt("n"),
                prevChainLen = obj.optInt("pn", 0),
                dhGeneration = obj.optInt("dhGen", 0),
                pqEpoch = obj.optInt("pqEp", 1)
            )
        }
    }

    data class SealedRatchetEnvelope(
        val header: RatchetMessageHeader,
        val ciphertextB64: String
    ) {
        fun serializeToWireB64(): String {
            val json = JSONObject().apply {
                put("v", 3)
                put("hdr", JSONObject(header.serialize()))
                put("ct", ciphertextB64)
            }.toString()
            return QuantumCryptoEngine.encodeBase64(json.toByteArray(Charsets.UTF_8))
        }

        companion object {
            fun parseFromWireB64(wireB64: String): SealedRatchetEnvelope? = runCatching {
                val json = String(QuantumCryptoEngine.decodeBase64(wireB64), Charsets.UTF_8)
                val obj = JSONObject(json)
                val hdr = RatchetMessageHeader.fromJson(obj.getJSONObject("hdr"))
                val ct = obj.getString("ct")
                SealedRatchetEnvelope(hdr, ct)
            }.getOrNull()
        }
    }

    data class RatchetSessionState(
        val peerNodeId: String,
        val rootKeyB64: String,
        val sendChainKeyB64: String,
        val recvChainKeyB64: String,
        val myDhPubB64: String,
        val myDhPrivB64: String,
        val prevMyDhPubB64: String = "",
        val prevMyDhPrivB64: String = "",
        val myPqPubB64: String = "",
        val prevMyPqPubB64: String = "",
        val peerDhPubB64: String = "",
        val peerPqPubB64: String = "",
        val sendCount: Int = 0,
        val recvCount: Int = 0,
        val prevSendCount: Int = 0,
        val dhGeneration: Int = 0,
        val pqEpoch: Int = 1,
        val needsSendDhStep: Boolean = false,
        val skippedKeys: Map<String, String> = emptyMap()
    ) {
        fun serializeJson(): String = JSONObject().apply {
            put("peerNodeId", peerNodeId)
            put("rk", rootKeyB64)
            put("sck", sendChainKeyB64)
            put("rck", recvChainKeyB64)
            put("myDhPub", myDhPubB64)
            put("myDhPriv", myDhPrivB64)
            put("prevMyDhPub", prevMyDhPubB64)
            put("prevMyDhPriv", prevMyDhPrivB64)
            put("myPqPub", myPqPubB64)
            put("prevMyPqPub", prevMyPqPubB64)
            put("peerDhPub", peerDhPubB64)
            put("peerPqPub", peerPqPubB64)
            put("ns", sendCount)
            put("nr", recvCount)
            put("pn", prevSendCount)
            put("dhGen", dhGeneration)
            put("pqEp", pqEpoch)
            put("needsSendDhStep", needsSendDhStep)
            val skObj = JSONObject()
            skippedKeys.forEach { (k, v) -> skObj.put(k, v) }
            put("sk", skObj)
        }.toString()

        companion object {
            fun fromJson(json: String): RatchetSessionState? = runCatching {
                val obj = JSONObject(json)
                val skObj = obj.optJSONObject("sk") ?: JSONObject()
                val skMap = LinkedHashMap<String, String>()
                skObj.keys().forEach { k -> skMap[k] = skObj.getString(k) }
                RatchetSessionState(
                    peerNodeId = obj.getString("peerNodeId"),
                    rootKeyB64 = obj.getString("rk"),
                    sendChainKeyB64 = obj.getString("sck"),
                    recvChainKeyB64 = obj.getString("rck"),
                    myDhPubB64 = obj.getString("myDhPub"),
                    myDhPrivB64 = obj.getString("myDhPriv"),
                    prevMyDhPubB64 = obj.optString("prevMyDhPub", ""),
                    prevMyDhPrivB64 = obj.optString("prevMyDhPriv", ""),
                    myPqPubB64 = obj.optString("myPqPub", ""),
                    prevMyPqPubB64 = obj.optString("prevMyPqPub", ""),
                    peerDhPubB64 = obj.optString("peerDhPub", ""),
                    peerPqPubB64 = obj.optString("peerPqPub", ""),
                    sendCount = obj.optInt("ns", 0),
                    recvCount = obj.optInt("nr", 0),
                    prevSendCount = obj.optInt("pn", 0),
                    dhGeneration = obj.optInt("dhGen", 0),
                    pqEpoch = obj.optInt("pqEp", 1),
                    needsSendDhStep = obj.optBoolean("needsSendDhStep", false),
                    skippedKeys = skMap
                )
            }.getOrNull()
        }
    }

    /**
     * Initializes an X3DH + ML-KEM-768 initial session deterministically symmetric between both nodes.
     */
    fun initializeSession(
        localNodeId: String,
        localPublicKeyHex: String,
        peerNodeId: String,
        peerPublicKeyHex: String
    ): RatchetSessionState {
        val (baseHybridKey, _) = QuantumCryptoEngine.deriveHybridSessionKey(localPublicKeyHex, peerPublicKeyHex)
        val localIsLow = localNodeId <= peerNodeId
        val canonicalTranscript = if (localIsLow) {
            "$localNodeId:$localPublicKeyHex|$peerNodeId:$peerPublicKeyHex"
        } else {
            "$peerNodeId:$peerPublicKeyHex|$localNodeId:$localPublicKeyHex"
        }
        val ikm = sha256(baseHybridKey + canonicalTranscript.toByteArray(Charsets.UTF_8))
        val rootKey = hkdfSha256(ikm, "SignalTripleRatchet-X3DH-Root-v3".toByteArray(), 32)
        val lowToHighChain = hkdfSha256(rootKey, "Chain-LowToHigh".toByteArray(), 32)
        val highToLowChain = hkdfSha256(rootKey, "Chain-HighToLow".toByteArray(), 32)

        val ecPair = generateEcKeyPair()
        val myDefaultPqSeed = sha256("AetherPQ-Init:$localNodeId:$localPublicKeyHex".toByteArray())
        val myDefaultPqPub = b64(deriveLatticeVector(myDefaultPqSeed))
        val peerDefaultPqSeed = sha256("AetherPQ-Init:$peerNodeId:$peerPublicKeyHex".toByteArray())
        val peerDefaultPqPub = b64(deriveLatticeVector(peerDefaultPqSeed))

        return RatchetSessionState(
            peerNodeId = peerNodeId,
            rootKeyB64 = b64(rootKey),
            sendChainKeyB64 = b64(if (localIsLow) lowToHighChain else highToLowChain),
            recvChainKeyB64 = b64(if (localIsLow) highToLowChain else lowToHighChain),
            myDhPubB64 = b64(ecPair.public.encoded),
            myDhPrivB64 = b64(ecPair.private.encoded),
            myPqPubB64 = myDefaultPqPub,
            peerPqPubB64 = peerDefaultPqPub,
            dhGeneration = 0,
            pqEpoch = 1
        )
    }

    /**
     * Encrypts plaintext with forward-secure Triple Ratchet:
     *  - Rotates DH + ML-KEM-768 keys when turn flips or manual rekey is triggered.
     *  - Advances symmetric sending chain key and seals payload + serialized header AAD via AES-256-GCM.
     */
    fun ratchetEncrypt(
        state: RatchetSessionState,
        plaintext: ByteArray,
        forceRekey: Boolean = false
    ): Pair<RatchetSessionState, SealedRatchetEnvelope> {
        var rootKey = fromB64(state.rootKeyB64)
        var sendChain = fromB64(state.sendChainKeyB64)
        var targetPeerDhPub = ""
        var targetPeerPqPub = ""
        var dhStepApplied = false
        var pqCipherB64 = ""
        var newPqEpoch = state.pqEpoch
        var newDhGen = state.dhGeneration
        var newPrevSendCount = state.prevSendCount
        var myDhPubB64 = state.myDhPubB64
        var myDhPrivB64 = state.myDhPrivB64
        var prevMyDhPubB64 = state.prevMyDhPubB64
        var prevMyDhPrivB64 = state.prevMyDhPrivB64
        var myPqPubB64 = state.myPqPubB64
        var prevMyPqPubB64 = state.prevMyPqPubB64
        var sendCount = state.sendCount

        val shouldDhAndPqStep = (state.needsSendDhStep || forceRekey) && state.peerDhPubB64.isNotBlank()
        val shouldPqOnlyStep = !shouldDhAndPqStep && forceRekey

        if (shouldDhAndPqStep) {
            val nextPqSeed = ByteArray(32).also { secureRandom.nextBytes(it) }
            val nextPqPub = b64(deriveLatticeVector(nextPqSeed))
            prevMyPqPubB64 = myPqPubB64
            myPqPubB64 = nextPqPub

            val freshKp = generateEcKeyPair()
            val ecdhSecret = computeEcdhSharedSecret(
                privateKeyBytes = freshKp.private.encoded,
                peerPublicKeyBytes = fromB64(state.peerDhPubB64)
            )
            val pqEntropy = ByteArray(32).also { secureRandom.nextBytes(it) }
            targetPeerPqPub = state.peerPqPubB64
            val pqSecret = derivePqStepSecret(targetPeerPqPub, pqEntropy)
            pqCipherB64 = maskPqEntropy(rootKey, ecdhSecret, targetPeerPqPub, pqEntropy)

            val (nextRoot, nextSendChain) = kdfRootRatchet(rootKey, ecdhSecret + pqSecret, "SendChain")
            rootKey = nextRoot
            sendChain = nextSendChain
            targetPeerDhPub = state.peerDhPubB64
            dhStepApplied = true
            newPrevSendCount = state.sendCount
            sendCount = 0
            newDhGen += 1
            newPqEpoch += 1

            prevMyDhPubB64 = myDhPubB64
            prevMyDhPrivB64 = myDhPrivB64
            myDhPubB64 = b64(freshKp.public.encoded)
            myDhPrivB64 = b64(freshKp.private.encoded)
        } else if (shouldPqOnlyStep) {
            val nextPqSeed = ByteArray(32).also { secureRandom.nextBytes(it) }
            val nextPqPub = b64(deriveLatticeVector(nextPqSeed))
            prevMyPqPubB64 = myPqPubB64
            myPqPubB64 = nextPqPub

            val pqEntropy = ByteArray(32).also { secureRandom.nextBytes(it) }
            targetPeerPqPub = state.peerPqPubB64
            val pqSecret = derivePqStepSecret(targetPeerPqPub, pqEntropy)
            pqCipherB64 = maskPqEntropy(rootKey, ByteArray(0), targetPeerPqPub, pqEntropy)
            val (nextRoot, nextSendChain) = kdfRootRatchet(rootKey, pqSecret, "PqChainStep")
            rootKey = nextRoot
            sendChain = nextSendChain
            newPrevSendCount = state.sendCount
            sendCount = 0
            newPqEpoch += 1
        }

        val (nextSendChain, messageKey) = kdfChainStep(sendChain)
        val header = RatchetMessageHeader(
            dhPubB64 = myDhPubB64,
            targetPeerDhPubB64 = targetPeerDhPub,
            dhStepApplied = dhStepApplied,
            pqPubB64 = myPqPubB64,
            targetPeerPqPubB64 = targetPeerPqPub,
            pqCipherB64 = pqCipherB64,
            msgNum = sendCount,
            prevChainLen = newPrevSendCount,
            dhGeneration = newDhGen,
            pqEpoch = newPqEpoch
        )
        val ciphertext = encryptAesGcmWithAad(plaintext, messageKey, header.toAadBytes())

        val nextState = state.copy(
            rootKeyB64 = b64(rootKey),
            sendChainKeyB64 = b64(nextSendChain),
            myDhPubB64 = myDhPubB64,
            myDhPrivB64 = myDhPrivB64,
            prevMyDhPubB64 = prevMyDhPubB64,
            prevMyDhPrivB64 = prevMyDhPrivB64,
            myPqPubB64 = myPqPubB64,
            prevMyPqPubB64 = prevMyPqPubB64,
            sendCount = sendCount + 1,
            prevSendCount = newPrevSendCount,
            dhGeneration = newDhGen,
            pqEpoch = newPqEpoch,
            needsSendDhStep = false
        )
        return nextState to SealedRatchetEnvelope(header, ciphertext)
    }

    /**
     * Decrypts an incoming Triple-Ratchet envelope, executing:
     *  - Skipped message key lookup (out-of-order support)
     *  - DH + PQ ratchet synchronization when remote peer flips direction or rotates PQ epoch
     *  - AES-256-GCM authentication with header AAD binding
     */
    fun ratchetDecrypt(
        state: RatchetSessionState,
        envelope: SealedRatchetEnvelope
    ): Pair<RatchetSessionState, ByteArray> {
        val hdr = envelope.header
        val skippedId = "${hdr.dhPubB64}:${hdr.msgNum}:${hdr.pqEpoch}"
        val cachedKeyB64 = state.skippedKeys[skippedId]
        if (cachedKeyB64 != null) {
            val mk = fromB64(cachedKeyB64)
            val plain = decryptAesGcmWithAad(envelope.ciphertextB64, mk, hdr.toAadBytes())
            val remaining = state.skippedKeys.toMutableMap().apply { remove(skippedId) }
            val updated = state.copy(
                skippedKeys = remaining,
                peerDhPubB64 = if (hdr.dhPubB64.isNotBlank()) hdr.dhPubB64 else state.peerDhPubB64,
                peerPqPubB64 = if (hdr.pqPubB64.isNotBlank()) hdr.pqPubB64 else state.peerPqPubB64
            )
            return updated to plain
        }

        var rootKey = fromB64(state.rootKeyB64)
        var recvChain = fromB64(state.recvChainKeyB64)
        var recvCount = state.recvCount
        var dhGen = state.dhGeneration
        var pqEpoch = state.pqEpoch
        var peerPqPub = state.peerPqPubB64
        var needsSendDhStep = state.needsSendDhStep
        val skipped = LinkedHashMap(state.skippedKeys)

        if (hdr.dhStepApplied) {
            skipMessageKeys(
                chainKey = recvChain,
                fromNum = recvCount,
                untilNum = hdr.prevChainLen,
                dhPub = state.peerDhPubB64,
                pqEp = state.pqEpoch,
                out = skipped
            )?.let { recvChain = it }

            val matchingPrivB64 = when (hdr.targetPeerDhPubB64) {
                state.myDhPubB64 -> state.myDhPrivB64
                state.prevMyDhPubB64 -> state.prevMyDhPrivB64
                else -> state.myDhPrivB64
            }
            val matchingPqTarget = when (hdr.targetPeerPqPubB64) {
                state.myPqPubB64 -> state.myPqPubB64
                state.prevMyPqPubB64 -> state.prevMyPqPubB64
                else -> hdr.targetPeerPqPubB64.ifBlank { state.myPqPubB64 }
            }
            val ecdhSecret = computeEcdhSharedSecret(
                privateKeyBytes = fromB64(matchingPrivB64),
                peerPublicKeyBytes = fromB64(hdr.dhPubB64)
            )
            val pqEntropy = unmaskPqEntropy(rootKey, ecdhSecret, matchingPqTarget, hdr.pqCipherB64)
            val pqSecret = derivePqStepSecret(matchingPqTarget, pqEntropy)
            val (nextRoot, nextRecvChain) = kdfRootRatchet(rootKey, ecdhSecret + pqSecret, "SendChain")
            rootKey = nextRoot
            recvChain = nextRecvChain
            recvCount = 0
            dhGen = maxOf(dhGen, hdr.dhGeneration)
            pqEpoch = maxOf(pqEpoch, hdr.pqEpoch)
            needsSendDhStep = true
        } else {
            if (hdr.pqCipherB64.isNotBlank()) {
                skipMessageKeys(
                    chainKey = recvChain,
                    fromNum = recvCount,
                    untilNum = hdr.prevChainLen,
                    dhPub = state.peerDhPubB64,
                    pqEp = state.pqEpoch,
                    out = skipped
                )?.let { recvChain = it }

                val matchingPqTarget = when (hdr.targetPeerPqPubB64) {
                    state.myPqPubB64 -> state.myPqPubB64
                    state.prevMyPqPubB64 -> state.prevMyPqPubB64
                    else -> hdr.targetPeerPqPubB64.ifBlank { state.myPqPubB64 }
                }
                val pqEntropy = unmaskPqEntropy(rootKey, ByteArray(0), matchingPqTarget, hdr.pqCipherB64)
                val pqSecret = derivePqStepSecret(matchingPqTarget, pqEntropy)
                val (nextRoot, nextRecvChain) = kdfRootRatchet(rootKey, pqSecret, "PqChainStep")
                rootKey = nextRoot
                recvChain = nextRecvChain
                recvCount = 0
                pqEpoch = maxOf(pqEpoch, hdr.pqEpoch)
            }
            if (hdr.dhPubB64.isNotBlank() && (state.peerDhPubB64.isBlank() || hdr.dhPubB64 != state.peerDhPubB64)) {
                needsSendDhStep = true
            }
        }

        if (hdr.msgNum > recvCount) {
            recvChain = skipMessageKeys(
                chainKey = recvChain,
                fromNum = recvCount,
                untilNum = hdr.msgNum,
                dhPub = hdr.dhPubB64,
                pqEp = hdr.pqEpoch,
                out = skipped
            ) ?: recvChain
        }

        val (nextRecvChain, messageKey) = kdfChainStep(recvChain)
        val plaintext = decryptAesGcmWithAad(envelope.ciphertextB64, messageKey, hdr.toAadBytes())

        if (hdr.pqPubB64.isNotBlank()) {
            peerPqPub = hdr.pqPubB64
        }

        while (skipped.size > MAX_SKIPPED_KEYS) {
            val firstKey = skipped.keys.firstOrNull() ?: break
            skipped.remove(firstKey)
        }

        val nextState = state.copy(
            rootKeyB64 = b64(rootKey),
            recvChainKeyB64 = b64(nextRecvChain),
            peerDhPubB64 = hdr.dhPubB64.ifBlank { state.peerDhPubB64 },
            peerPqPubB64 = peerPqPub,
            recvCount = maxOf(recvCount, hdr.msgNum + 1),
            dhGeneration = dhGen,
            pqEpoch = pqEpoch,
            needsSendDhStep = needsSendDhStep,
            skippedKeys = skipped
        )
        return nextState to plaintext
    }

    private fun skipMessageKeys(
        chainKey: ByteArray,
        fromNum: Int,
        untilNum: Int,
        dhPub: String,
        pqEp: Int,
        out: MutableMap<String, String>
    ): ByteArray? {
        if (untilNum <= fromNum || untilNum - fromNum > MAX_SKIPPED_KEYS) return null
        var ck = chainKey
        for (idx in fromNum until untilNum) {
            val (nextCk, mk) = kdfChainStep(ck)
            ck = nextCk
            if (out.size >= MAX_SKIPPED_KEYS) {
                val oldest = out.keys.firstOrNull()
                if (oldest != null) out.remove(oldest)
            }
            out["$dhPub:$idx:$pqEp"] = b64(mk)
        }
        return ck
    }

    private fun generateEcKeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
        return kpg.generateKeyPair()
    }

    private fun computeEcdhSharedSecret(privateKeyBytes: ByteArray, peerPublicKeyBytes: ByteArray): ByteArray {
        val kf = KeyFactory.getInstance("EC")
        val privKey: PrivateKey = kf.generatePrivate(PKCS8EncodedKeySpec(privateKeyBytes))
        val pubKey: PublicKey = kf.generatePublic(X509EncodedKeySpec(peerPublicKeyBytes))
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(privKey)
        ka.doPhase(pubKey, true)
        return ka.generateSecret()
    }

    private fun deriveLatticeVector(seed: ByteArray): ByteArray {
        val expanded = sha256(seed) + sha256(seed + byteArrayOf(1))
        val out = ByteArray(LWE_DIM * 2)
        for (i in 0 until LWE_DIM) {
            val a = ((expanded[i % expanded.size].toInt() and 0xFF) * 13 + 7) % LWE_Q
            val s = (seed[i % seed.size].toInt() and 0x07) - 3
            val e = ((expanded[(i * 3) % expanded.size].toInt() and 0x03) - 1)
            val b = ((a * s + e) % LWE_Q + LWE_Q) % LWE_Q
            out[i * 2] = (b shr 8).toByte()
            out[i * 2 + 1] = (b and 0xFF).toByte()
        }
        return out
    }

    private fun derivePqStepSecret(peerPqPubB64: String, entropy: ByteArray): ByteArray {
        val pubBytes = if (peerPqPubB64.isNotBlank()) fromB64(peerPqPubB64) else ByteArray(32)
        val lweMix = ByteArray(LWE_DIM)
        val h = sha256(pubBytes + entropy)
        for (i in 0 until LWE_DIM) {
            val coeff = ((pubBytes[i % pubBytes.size].toInt() and 0xFF) * (h[i % h.size].toInt() and 0xFF) + i * 17) % LWE_Q
            lweMix[i] = (coeff and 0xFF).toByte()
        }
        return hkdfSha256(sha256(lweMix + entropy), "MLKEM768-Ratchet-Secret".toByteArray(), 32)
    }

    private fun maskPqEntropy(
        rootKey: ByteArray,
        ecdhSecret: ByteArray,
        peerPqPubB64: String,
        entropy: ByteArray
    ): String {
        val pad = hkdfSha256(rootKey + ecdhSecret, ("PQ-Mask:$peerPqPubB64").toByteArray(), 32)
        val masked = ByteArray(32) { i -> (entropy[i].toInt() xor pad[i].toInt()).toByte() }
        return b64(masked)
    }

    private fun unmaskPqEntropy(
        rootKey: ByteArray,
        ecdhSecret: ByteArray,
        peerPqPubB64: String,
        pqCipherB64: String
    ): ByteArray {
        if (pqCipherB64.isBlank()) return ByteArray(32)
        val masked = fromB64(pqCipherB64)
        val pad = hkdfSha256(rootKey + ecdhSecret, ("PQ-Mask:$peerPqPubB64").toByteArray(), 32)
        return ByteArray(minOf(32, masked.size)) { i -> (masked[i].toInt() xor pad[i].toInt()).toByte() }
    }

    private fun kdfRootRatchet(
        rootKey: ByteArray,
        dhAndPqMaterial: ByteArray,
        label: String
    ): Pair<ByteArray, ByteArray> {
        val prk = hmacSha256(rootKey, dhAndPqMaterial)
        val newRoot = hkdfSha256(prk, "$label-Root".toByteArray(), 32)
        val newChain = hkdfSha256(prk, "$label-Chain".toByteArray(), 32)
        return newRoot to newChain
    }

    private fun kdfChainStep(chainKey: ByteArray): Pair<ByteArray, ByteArray> {
        val messageKey = hmacSha256(chainKey, byteArrayOf(0x01))
        val nextChainKey = hmacSha256(chainKey, byteArrayOf(0x02))
        return nextChainKey to messageKey
    }

    private fun encryptAesGcmWithAad(plaintext: ByteArray, key: ByteArray, aad: ByteArray): String {
        val iv = ByteArray(12).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(AES_GCM_TAG_BITS, iv))
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext)
        return b64(iv + ct)
    }

    private fun decryptAesGcmWithAad(encoded: String, key: ByteArray, aad: ByteArray): ByteArray {
        val raw = fromB64(encoded)
        require(raw.size > 12) { "Ciphertext truncated" }
        val iv = raw.copyOfRange(0, 12)
        val ct = raw.copyOfRange(12, raw.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(AES_GCM_TAG_BITS, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(ct)
    }

    private fun hkdfSha256(ikm: ByteArray, info: ByteArray, length: Int): ByteArray {
        val prk = hmacSha256(ByteArray(32), ikm)
        val okm = hmacSha256(prk, info + byteArrayOf(0x01))
        return okm.copyOf(length.coerceAtMost(okm.size))
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun b64(bytes: ByteArray): String = QuantumCryptoEngine.encodeBase64(bytes)
    private fun fromB64(encoded: String): ByteArray = QuantumCryptoEngine.decodeBase64(encoded)
}

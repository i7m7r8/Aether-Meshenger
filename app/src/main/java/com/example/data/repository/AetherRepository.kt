package com.example.data.repository

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.core.content.ContextCompat
import com.example.crypto.IdentityCrypto
import com.example.crypto.IdentityKeyMaterial
import com.example.crypto.PeerPublicKeys
import com.example.crypto.QuantumCryptoEngine
import com.example.crypto.SecureSessionManager
import com.example.data.local.AppDatabase
import com.example.data.local.ChatEntity
import com.example.data.local.ChatFolder
import com.example.data.local.ChatType
import com.example.data.local.ContactRequestDirection
import com.example.data.local.ContactRequestEntity
import com.example.data.local.ContactRequestStatus
import com.example.data.local.GroupMemberEntity
import com.example.data.local.LocalIdentityEntity
import com.example.data.local.MessageEntity
import com.example.data.local.MessageReadEntity
import com.example.data.local.MessageType
import com.example.data.local.OutboxEntity
import com.example.data.local.PeerEntity
import com.example.data.local.RatchetSessionEntity
import com.example.data.local.SwarmFileEntity
import com.example.media.CallNotificationManager
import com.example.p2p.AetherNodeService
import com.example.p2p.FileChunker
import com.example.p2p.IncomingP2pEvent
import com.example.p2p.P2pEngineTelemetry
import com.example.p2p.P2pNetworkEngine
import com.example.p2p.ParsedPeerQr
import com.example.p2p.PresencePolicy
import com.example.p2p.ReconnectPolicy
import com.example.p2p.EndpointPolicy
import com.example.p2p.OutboxPolicy
import com.example.p2p.PeerEndpointCandidate
import com.example.p2p.TcpEndpointPolicy
import com.example.p2p.NackReason
import com.example.p2p.DiagnosticsPolicy
import com.example.p2p.OutboxRowDiag
import com.example.p2p.NodeIdPolicy
import com.example.p2p.DecryptFailurePolicy
import com.example.p2p.ContactPolicy
import com.example.p2p.MessageOpsPolicy
import com.example.p2p.TorPolicy
import com.example.p2p.FeaturePolicy
import com.example.data.local.PendingMessageOpEntity
import com.example.tor.EmbeddedTorManager
import com.example.tor.TorDaemonState
import com.example.vpn.AetherMeshVpnService
import com.example.vpn.MeshAddressing
import com.example.vpn.MeshPeerRoute
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

data class IncomingCallInvite(
    val peerNodeId: String,
    val peerName: String,
    val isVideo: Boolean,
    val receivedAtMs: Long = System.currentTimeMillis(),
    val callId: String = "",
    val offerSdp: String? = null
)

sealed interface RemoteCallSignal {
    data class Accepted(val peerNodeId: String, val isVideo: Boolean) : RemoteCallSignal
    data class Ended(val peerNodeId: String) : RemoteCallSignal
    data class Offer(val peerNodeId: String, val callId: String, val sdp: String, val isVideo: Boolean) : RemoteCallSignal
    data class Answer(val peerNodeId: String, val callId: String, val sdp: String) : RemoteCallSignal
    data class Ice(val peerNodeId: String, val callId: String, val candidateJson: String) : RemoteCallSignal
}

/** DB-derived per-peer outbox diagnostics (survives process death). */
data class OutboxDiagnostics(
    val peerNodeId: String,
    val queuedCount: Int = 0,
    val maxAttempts: Int = 0,
    val nextRetryAt: Long = 0L,
    val lastError: String = "",
    val frameTypes: List<String> = emptyList(),
    val parked: Boolean = false,
    val rowDetails: List<String> = emptyList()
) {
    fun copyText(endpoint: String, lastDiagnostic: String, dhtLine: String = ""): String =
        "peer=$peerNodeId queued=$queuedCount attempts=$maxAttempts " +
            "nextRetryAt=$nextRetryAt lastError=$lastError types=$frameTypes " +
            "parked=$parked endpoint=$endpoint lastDiagnostic=$lastDiagnostic\n" +
            (if (dhtLine.isNotBlank()) "$dhtLine\n" else "") +
            rowDetails.joinToString("\n")

    companion object {
        /** The ONE diagnostics builder (repository + UI share it):
         *  newest non-blank lastError, per-row detail included. */
        fun fromEntries(peerNodeId: String, entries: List<OutboxEntity>): OutboxDiagnostics {
            val summary = DiagnosticsPolicy.summarize(
                peerNodeId,
                entries.map { entry ->
                    OutboxRowDiag(
                        outboxId = entry.outboxId,
                        peerNodeId = entry.peerNodeId,
                        frameType = entry.frameType,
                        attempts = entry.attempts,
                        nextRetryAt = entry.nextRetryAt,
                        lastError = entry.lastError,
                        createdAt = entry.createdAt,
                        messageId = entry.messageId
                    )
                }
            )
            return OutboxDiagnostics(
                peerNodeId = summary.peerNodeId,
                queuedCount = summary.queuedCount,
                maxAttempts = summary.maxAttempts,
                nextRetryAt = summary.nextRetryAt,
                lastError = summary.lastError,
                frameTypes = summary.frameTypes,
                parked = summary.parked,
                rowDetails = summary.rowDetails
            )
        }
    }

}


/**
 * Serverless messenger core. Identity = Ed25519+X25519+ML-KEM-768 keypair
 * (private bundle wrapped in Android Keystore). Messages are PQXDH +
 * Double-Ratchet envelopes carried over the P2P transport (public Mainline
 * DHT rendezvous, LAN, Tor onion). Offline peers: envelopes persist in the
 * outbox and retry until transport ACK; delivery/read receipts are
 * end-to-end inside the ratchet channel. No plaintext fallback anywhere.
 */
class AetherRepository(
    private val context: Context,
    private val db: AppDatabase,
    val settingsRepository: SettingsRepository,
    val p2pEngine: P2pNetworkEngine,
    val torManager: EmbeddedTorManager
) {
    // Backstop handler: no repository coroutine may crash the process.
    private val scopeExceptionHandler = CoroutineExceptionHandler { _, t ->
        if (t !is kotlinx.coroutines.CancellationException) {
            android.util.Log.e("AetherRepo", "Repository coroutine failed", t)
        }
    }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + scopeExceptionHandler)
    /** Consecutive "too far ahead" decrypt failures per peer (sessionMutex-guarded). */
    private val decryptTooFarFailures = mutableMapOf<String, Int>()
    private val sessionMutex = Mutex()

    /** Outbox retry serialization: one retry pass at a time, per-peer
     *  in-flight guard inside the pass. Overlapping triggers (timer,
     *  sighting, network change, accept) coalesce instead of racing the
     *  same entries through parallel sends. */
    private val outboxMutex = Mutex()
    private val outboxInFlightPeers = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    /** Peer DB bundles for engine verifyFrame fallback. */
    private val knownBundles = java.util.concurrent.ConcurrentHashMap<String, String>()

    /** Last PeerDiscovered DB write per peer (throttle heartbeat writes). */
    private val lastDiscoveryWriteMs = java.util.concurrent.ConcurrentHashMap<String, Long>()

    /**
     * Peers we believe already hold OUR bundle (v1.2.1, mirrors the
     * engine HELLO bundleKnownPeers logic): SECURE/CONTACT frames to
     * them omit bundle+bundleSig (~1.7KB, 4 UDP frags -> 1; verify on
     * their side falls back to their stored bundle). Evidence: an
     * OUTGOING ACCEPTED contact row (preload), an ACK of our
     * SECURE/CONTACT
     * frame, or a verified SECURE frame from them (they could only
     * encrypt to us with our bundle). NOT a CONTACT frame receipt:
     * that proves we hold their bundle, not the reverse (engine
     * slice note). Entries carry a learned-at timestamp and expire
     * after FeaturePolicy.BUNDLE_KNOWN_TTL_MS like engine HELLO, so
     * a peer that lost our bundle relearns it periodically; removed
     * immediately on an UNKNOWN_SENDER NACK so the next retry
     * re-includes the bundle; first contact is never in the map, so
     * it always includes it. Canonical nodeId keys only.
     */
    private val peerHoldsOurBundle =
        java.util.concurrent.ConcurrentHashMap<String, Long>()

    /** Last real outbox/direct send attempt per peer (sighting floor). */
    private val lastPeerAttemptMs =
        java.util.concurrent.ConcurrentHashMap<String, Long>()
    /** Last forced outbox pass start per peer ("*" = force-all). */
    private val lastForceMs =
        java.util.concurrent.ConcurrentHashMap<String, Long>()
    /** Last handled CONTACT frame per peer|type|requestId (60s dedup). */
    private val lastContactHandledMs =
        java.util.concurrent.ConcurrentHashMap<String, Long>()
    /** Last receipt sent per scope|messageId|status (resend dedup). */
    private val lastReceiptSentMs =
        java.util.concurrent.ConcurrentHashMap<String, Long>()

    private enum class ForceKind { MANUAL, SIGHTING }

    private data class PendingForce(
        val peerNodeId: String?,
        val fireAtMs: Long,
        val baseAttemptMs: Long,
        val kind: ForceKind,
        val sightingOfflineToOnline: Boolean,
        val sightingEndpointChanged: Boolean
    )

    private val pendingForceLock = Any()
    private val pendingForces = mutableMapOf<String, PendingForce>()
    private val pendingForceJobs = mutableMapOf<String, Job>()
    private var deferredTimerJob: Job? = null

    /** The ONE canonical map key for a nodeId (trim+lowercase). */
    private fun canonKey(nodeId: String): String =
        NodeIdPolicy.canonical(nodeId) ?: nodeId.trim().lowercase()

    private fun noteKnownBundle(nodeId: String, bundle: String) {
        if (bundle.isNotBlank()) knownBundles[canonKey(nodeId)] = bundle
    }

    private fun notePeerHoldsOurBundle(nodeId: String) {
        peerHoldsOurBundle[canonKey(nodeId)] = System.currentTimeMillis()
    }

    /** UNKNOWN_SENDER / VERIFY_FAILED NACK: they cannot verify us,
     *  so the next retry must re-include bundle+bundleSig. */
    private fun forgetBundleKnownOnNack(nodeId: String, nackReason: String?) {
        if (nackReason == NackReason.UNKNOWN_SENDER.name ||
            nackReason == NackReason.VERIFY_FAILED.name
        ) {
            forgetPeerHoldsOurBundle(nodeId, nackReason)
        }
    }

    private fun forgetPeerHoldsOurBundle(nodeId: String, why: String) {
        if (peerHoldsOurBundle.remove(canonKey(nodeId)) != null) {
            p2pEngine.recordSendDiagnostic(
                "bundle re-include peer=${canonKey(nodeId).take(8)} why=$why"
            )
        }
    }

    /** Include bundle+bundleSig unless the peer is bundle-known
     *  and the entry is still fresh (HELLO TTL mirror). */
    private fun includeBundleFor(peerNodeId: String): Boolean {
        val key = canonKey(peerNodeId)
        val learnedAt = peerHoldsOurBundle[key] ?: return true
        val fresh = System.currentTimeMillis() - learnedAt <
            FeaturePolicy.BUNDLE_KNOWN_TTL_MS
        if (!fresh) peerHoldsOurBundle.remove(key, learnedAt)
        return !fresh
    }

    private fun notePeerAttempt(peerNodeId: String) {
        lastPeerAttemptMs[canonKey(peerNodeId)] = System.currentTimeMillis()
    }

    /** Peer upsert that always refreshes knownBundles (canonical key). */
    private suspend fun upsertPeerRow(peer: PeerEntity) {
        noteKnownBundle(peer.nodeId, peer.publicBundle)
        db.peerDao().upsertPeer(peer)
    }

    /** Contact-request upsert that always refreshes knownBundles.
     *  An OUTGOING ACCEPTED row proves the peer accepted our
     *  bundle-carrying request, so they hold our bundle; an
     *  INCOMING row we accepted proves no such thing (they may
     *  have added us by nodeId only), so our ACCEPT must still
     *  carry the bundle. */
    private suspend fun upsertRequestRow(request: ContactRequestEntity) {
        noteKnownBundle(request.peerNodeId, request.publicBundle)
        if (request.status == ContactRequestStatus.ACCEPTED &&
            request.direction == ContactRequestDirection.OUTGOING
        ) {
            notePeerHoldsOurBundle(request.peerNodeId)
        }
        db.contactRequestDao().upsertRequest(request)
    }

    private suspend fun updateRequestStatus(
        peerNodeId: String, status: ContactRequestStatus, updatedAt: Long
    ) {
        if (status == ContactRequestStatus.ACCEPTED &&
            db.contactRequestDao().getRequestByPeer(peerNodeId)?.direction ==
            ContactRequestDirection.OUTGOING
        ) {
            notePeerHoldsOurBundle(peerNodeId)
        }
        db.contactRequestDao().updateStatusForPeer(peerNodeId, status, updatedAt)
    }

    /**
     * Preload knownBundles from peers + contact_requests (canonical
     * keys; peer row wins over a possibly stale request row) and
     * peerHoldsOurBundle from ACCEPTED rows, so verifyFrame fallback
     * and bundle omission work from the first frame after restart —
     * previously only peer rows loaded, late in bootstrap.
     */
    private suspend fun preloadKnownBundles() {
        runCatching {
            db.contactRequestDao().observeAllRequests().first().forEach { req ->
                noteKnownBundle(req.peerNodeId, req.publicBundle)
                if (req.status == ContactRequestStatus.ACCEPTED &&
                    req.direction == ContactRequestDirection.OUTGOING
                ) {
                    notePeerHoldsOurBundle(req.peerNodeId)
                }
            }
            db.peerDao().observeAllPeers().first().forEach { peer ->
                noteKnownBundle(peer.nodeId, peer.publicBundle)
            }
        }.onFailure { e ->
            p2pEngine.recordSendDiagnostic(
                "knownBundles preload failed: ${e.message}"
            )
        }
    }

    private val _bootstrapError = MutableStateFlow<String?>(null)
    /** Surfaced bootstrap failure (identity guard, engine start, ...). */
    val bootstrapError: StateFlow<String?> = _bootstrapError.asStateFlow()

    private val _queuedReasons = MutableStateFlow<Map<String, String>>(emptyMap())
    /** peerNodeId -> queued reason code (OFFLINE / NO_ROUTE / SESSION /
     *  NO_KEYS) for user-visible chat UI. */
    val queuedReasons: StateFlow<Map<String, String>> = _queuedReasons.asStateFlow()

    private val _keyChangeWarning = MutableStateFlow<String?>(null)
    /** Surfaced key-change warning (never a silent drop). */
    val keyChangeWarning: StateFlow<String?> = _keyChangeWarning.asStateFlow()

    private val _notificationWarning = MutableStateFlow<String?>(null)
    /** In-app banner when notifications are disabled/channel off. */
    val notificationWarning: StateFlow<String?> = _notificationWarning.asStateFlow()
    private val _qrRejection = MutableStateFlow<String?>(null)
    /** Visible QR rejection reason (self-scan, bad bundle, ...). */
    val qrRejection: StateFlow<String?> = _qrRejection.asStateFlow()
    private val _identityChangedWarning = MutableStateFlow<String?>(null)
    val identityChangedWarning: StateFlow<String?> = _identityChangedWarning.asStateFlow()

    private val _callSignalingWarning = MutableStateFlow<String?>(null)
    /** Set when call signaling was not ACKed (short-TTL queued). */
    val callSignalingWarning: StateFlow<String?> = _callSignalingWarning.asStateFlow()

    data class TypingState(
        val peerNodeId: String,
        val chatId: String,
        val receivedAtMs: Long
    )

    private val _typingByChat =
        MutableStateFlow<Map<String, Map<String, TypingState>>>(emptyMap())
    /** chatId -> peerNodeId -> live typing (group-safe, 5s expiry). */
    val typingByChat: StateFlow<Map<String, Map<String, TypingState>>> =
        _typingByChat.asStateFlow()

    /** Serializes reaction/poll JSON read-modify-write. */
    private val messageOpMutex = kotlinx.coroutines.sync.Mutex()
    private val lastTypingSentMs = java.util.concurrent.ConcurrentHashMap<String, Long>()

    private val _ledgerWarning = MutableStateFlow<String?>(null)
    val ledgerWarning: StateFlow<String?> = _ledgerWarning.asStateFlow()

    private fun setQueuedReason(peerNodeId: String, reason: String?) {
        _queuedReasons.update { cur ->
            if (reason == null) cur - peerNodeId else cur + (peerNodeId to reason)
        }
        if (reason != null) {
            p2pEngine.recordSendDiagnostic("queued peer=${peerNodeId.take(8)} reason=$reason")
        }
    }

    val identityFlow: Flow<LocalIdentityEntity?> = db.identityDao().observeIdentity()
    val peersFlow: Flow<List<PeerEntity>> = db.peerDao().observeAllPeers()
    val chatsFlow: Flow<List<ChatEntity>> = db.chatDao().observeAllChats()
    val swarmFilesFlow: Flow<List<SwarmFileEntity>> = db.swarmFileDao().observeAllFiles()
    val contactRequestsFlow: Flow<List<ContactRequestEntity>> = db.contactRequestDao().observeAllRequests()
    /** Persisted outbox: banner/diagnostics derive from DB, not memory. */
    val outboxFlow: Flow<List<OutboxEntity>> = db.outboxDao().observeAll()
    val pendingIncomingRequestsFlow: Flow<List<ContactRequestEntity>> = db.contactRequestDao().observePendingIncomingRequests()
    val p2pTelemetryFlow: StateFlow<P2pEngineTelemetry> = p2pEngine.telemetry
    val torStateFlow: StateFlow<TorDaemonState> = torManager.state

    @Volatile private var foregroundChatId: String? = null
    @Volatile private var isAppForeground: Boolean = true
    @Volatile private var identityMaterial: IdentityKeyMaterial? = null
    @Volatile private var sessionManager: SecureSessionManager? = null

    private val _incomingCall = MutableStateFlow<IncomingCallInvite?>(null)
    val incomingCall: StateFlow<IncomingCallInvite?> = _incomingCall.asStateFlow()

    private val _remoteCallSignals = MutableSharedFlow<RemoteCallSignal>(extraBufferCapacity = 64)
    val remoteCallSignals: SharedFlow<RemoteCallSignal> = _remoteCallSignals.asSharedFlow()

    /** Fires after an automatic network-change refresh (see engine). */
    val networkChanged: SharedFlow<Unit> = p2pEngine.networkChanged

    fun observeChat(chatId: String): Flow<ChatEntity?> = db.chatDao().observeChat(chatId)
    fun observeMessages(chatId: String): Flow<List<MessageEntity>> = db.messageDao().observeMessagesForChat(chatId)

    fun updateForegroundVisibility(chatId: String?, appForeground: Boolean) {
        foregroundChatId = chatId
        isAppForeground = appForeground
        if (chatId != null && appForeground) {
            CallNotificationManager.dismissChatNotification(context, chatId)
            scope.launch { sendReadReceipts(chatId) }
        }
    }

    private val nodeServiceStartGuard = java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile private var lastNodeServiceStartMs: Long = 0L
    @Volatile private var lastForegroundMs: Long = 0L

    fun startNodeBackgroundServiceIfPermitted() {
        // AtomicBoolean + debounce guard (v1.1.8): repeated foreground/
        // bootstrap calls must not churn startForegroundService.
        val now = System.currentTimeMillis()
        if (now - lastNodeServiceStartMs < 30_000L) return
        if (!nodeServiceStartGuard.compareAndSet(false, true)) return
        lastNodeServiceStartMs = now
        val svcIntent = Intent(context, AetherNodeService::class.java)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(svcIntent)
            } else {
                context.startService(svcIntent)
            }
        }.onFailure { nodeServiceStartGuard.set(false); lastNodeServiceStartMs = 0L }
        scope.launch { delay(5_000); nodeServiceStartGuard.set(false) }
    }

    /**
     * Idempotent node ensure for the FGS: NEVER starts a service (that
     * was the self-restart loop). Restarts dead engine loops only.
     */
    fun ensureNodeStarted() {
        scope.launch {
            val me = db.identityDao().getIdentity() ?: return@launch
            val settings = settingsRepository.settingsFlow.first()
            // Transport ensureAlive (v1.2.1 slice B) landed as a
            // no-arg GlobalP2pTransport.ensureAlive() using its
            // stored identity/clearnet (no-op before first start),
            // not ensureAlive(identity, clearnet) as briefed — so
            // re-assert identity first, then ensureAlive revives a
            // dead socket/receive/keepalive/DHT bootstrap. A node
            // that never listened still needs the full startNode.
            if (!p2pEngine.telemetry.value.isListening) {
                p2pEngine.startNode(me, settings.lanDiscoveryEnabled, settings.torParanoidMode)
            } else {
                p2pEngine.setLocalIdentity(me)
            }
            p2pEngine.globalTransport.ensureAlive()
        }
    }

    fun clearIncomingCallState() {
        _incomingCall.value = null
        CallNotificationManager.dismissAll(context)
    }

    fun refreshGlobalNat() {
        p2pEngine.refreshGlobalNat()
        scope.launch { retryOutbox(force = true) }
    }

    /** App foreground (UI only, debounced): re-HELLO + force outbox. */
    fun onAppForeground() {
        val now = System.currentTimeMillis()
        if (now - lastForegroundMs < 5_000L) return
        lastForegroundMs = now
        runCatching { p2pEngine.onAppForeground() }
        startNodeBackgroundServiceIfPermitted()
        scope.launch {
            runCatching { repostPendingContactNotifications() }
            runCatching { sendPresenceHeartbeats() }
            // No explicit retryOutbox(force) here (v1.2.1 flood
            // discipline): p2pEngine.onAppForeground() emits
            // networkChanged, whose collector forces the outbox —
            // the old explicit call double-forced every foreground.
            // If the engine debounce suppressed the emit, a heal
            // (with its force) ran <5s ago, so nothing is lost.
        }
    }

    /** Repost notifications for PENDING incoming (permission grant /
     *  bootstrap / foreground): a request must never be invisible. */
    suspend fun repostPendingContactNotifications() {
        db.contactRequestDao().getPendingIncomingOnce().forEach { req ->
            notifyContactRequestSafely(
                req.requestId, req.peerNodeId, req.displayName, req.bio
            )
        }
    }

    /** Manual force (UI / explicit user action): 10s floor per peer. */
    fun retryOutboxNow(peerNodeId: String? = null) {
        scope.launch {
            if (peerNodeId != null) {
                retryOutbox(forcePeerNodeId = peerNodeId, kind = ForceKind.MANUAL)
            } else {
                retryOutbox(force = true, kind = ForceKind.MANUAL)
            }
        }
    }

    fun bundleSignature(): String = p2pEngine.bundleSignature()

    fun diagnosticsFor(peerNodeId: String, entries: List<OutboxEntity>): OutboxDiagnostics =
        OutboxDiagnostics.fromEntries(peerNodeId, entries)

    /** Per-peer send breadcrumbs for the diagnostics view. */
    fun peerBreadcrumbs(peerNodeId: String): List<String> =
        p2pEngine.sendDiagnosticsForPeer(peerNodeId)

    /**
     * Contact-request notification that can never fail the caller:
     * a throwing notification previously NACK-looped the contact
     * frame (persist succeeded, ACK never sent, sender retried
     * forever). Permission-missing is recorded as a diagnostic.
     */
    private fun notifyContactRequestSafely(
        requestId: String, peerNodeId: String, displayName: String, bio: String
    ) {
        val shown = runCatching {
            CallNotificationManager.showContactRequestNotification(
                context, requestId, peerNodeId, displayName, bio
            )
        }.onFailure { e ->
            p2pEngine.recordSendDiagnostic(
                "contact notification threw peer=$peerNodeId: ${e.message}; " +
                    "request persisted, ACK unaffected"
            )
        }.getOrDefault(false)
        if (!shown) {
            _notificationWarning.value =
                "Notifications are off for AetherMesh — contact requests " +
                    "will only appear in-app. Tap to open notification settings."
            p2pEngine.recordSendDiagnostic(
                "contact notification not shown peer=$peerNodeId " +
                    "(notifications disabled/channel off); request persisted in-app"
            )
        } else {
            _notificationWarning.value = null
        }
    }

    init {
        // Event collector FIRST and independent: a bootstrap failure must
        // never kill it (previously observeP2pEvents only started after
        // ensureBootstrapped returned, in the same launch).
        p2pEngine.setPeerBundleProvider { nodeId -> knownBundles[canonKey(nodeId)] }
        p2pEngine.setSecureFrameHandler { event -> handleSecureFrame(event) }
        p2pEngine.setContactFrameHandler { event -> handleContactEvent(event) }
        p2pEngine.setLanDiscoveryHandler { peerNodeId ->
            // NSD resolve = sighting with a fresh endpoint, not a
            // manual force: 15s attempt floor applies.
            scope.launch {
                retryOutbox(
                    forcePeerNodeId = peerNodeId, kind = ForceKind.SIGHTING,
                    sightingEndpointChanged = true
                )
            }
        }
        p2pEngine.setTypingHandler { senderNodeId, remoteChatId, isTyping ->
            scope.launch {
                runCatching {
                    val settings = settingsRepository.settingsFlow.first()
                    if (!settings.typingIndicators) return@runCatching
                    val sender = db.peerDao().getPeer(senderNodeId)
                    if (sender?.blocked == true) return@runCatching
                    val chats = db.chatDao().observeAllChats().first()
                    val resolvedChatId = chats.firstOrNull {
                        it.chatId == remoteChatId &&
                            (it.type == ChatType.GROUP || it.type == ChatType.CHANNEL)
                    }?.chatId ?: chats.firstOrNull {
                        it.peerNodeId == senderNodeId &&
                            (it.type == ChatType.DIRECT || it.type == ChatType.SECRET)
                    }?.chatId ?: return@runCatching
                    _typingByChat.update { current ->
                        val peers = current[resolvedChatId] ?: emptyMap()
                        val next = if (isTyping) {
                            peers + (senderNodeId to TypingState(
                                senderNodeId, resolvedChatId,
                                System.currentTimeMillis()
                            ))
                        } else {
                            peers - senderNodeId
                        }
                        if (next.isEmpty()) current - resolvedChatId
                        else current + (resolvedChatId to next)
                    }
                }
            }
        }
        observeP2pEvents()
        scope.launch { preloadKnownBundles() }
        scope.launch {
            while (isActive) {
                runCatching { observeTorAndSettingsSync() }
                    .onFailure {
                        _bootstrapError.value = "Settings/Tor sync failed: ${it.message}"
                    }
                delay(5_000)
            }
        }
        scope.launch {
            while (isActive) {
                runCatching { observePeersForVpn() }
                    .onFailure {
                        _bootstrapError.value = "VPN peer sync failed: ${it.message}"
                    }
                delay(5_000)
            }
        }
        scope.launch {
            // Bootstrap with retry; each stage inside is guarded and the
            // failure is surfaced instead of silently dying.
            var attempt = 0
            while (isActive && attempt < 3) {
                attempt++
                val result = runCatching { ensureBootstrapped() }
                if (result.isSuccess) {
                    _bootstrapError.value = null
                    break
                }
                val error = result.exceptionOrNull()
                _bootstrapError.value =
                    "Startup failed (attempt $attempt/3): ${error?.message ?: "unknown"}"
                p2pEngine.recordSendDiagnostic("bootstrap failed attempt=$attempt ${error?.message}")
                if (attempt < 3) delay(2_000L * attempt)
            }
        }
        scope.launch {
            while (isActive) {
                runCatching {
                    db.messageDao().deleteExpiredMessages(System.currentTimeMillis())
                    db.pendingMessageOpDao().deleteOlderThan(
                        System.currentTimeMillis() - FeaturePolicy.PENDING_OP_TTL_MS
                    )
                    val pendingCount = db.pendingMessageOpDao().countAll()
                    if (pendingCount > FeaturePolicy.MAX_PENDING_OPS) {
                        db.pendingMessageOpDao().deleteOldest(
                            pendingCount - FeaturePolicy.MAX_PENDING_OPS
                        )
                    }
                }
                delay(60_000)
            }
        }
        scope.launch {
            while (isActive) {
                runCatching { dispatchDueScheduledMessages() }
                val now = System.currentTimeMillis()
                _typingByChat.update { current ->
                    current.mapValues { (_, peers) ->
                        peers.filterValues {
                            FeaturePolicy.typingActive(it.receivedAtMs, now)
                        }
                    }.filterValues { it.isNotEmpty() }
                }
                delay(5_000)
            }
        }
        scope.launch {
            while (isActive) {
                delay(20_000)
                runCatching { retryOutbox() }
            }
        }
        // Presence heartbeat + last-seen sweeper. Serverless: signed HELLO
        // to each known contact; their reply/sighting refreshes lastSeenAt.
        scope.launch {
            while (isActive) {
                delay(PresencePolicy.HEARTBEAT_INTERVAL_MS)
                runCatching { sendPresenceHeartbeats() }
                runCatching { sweepStalePresence() }
            }
        }
        // Auto-reconnect: after the engine refreshes routes on a network
        // change, immediately retry queued messages and presence instead
        // of waiting for the periodic timers.
        scope.launch {
            p2pEngine.networkChanged.collect {
                runCatching { retryOutbox(force = true) }
                runCatching { sendPresenceHeartbeats() }
            }
        }
    }

    private suspend fun sendPresenceHeartbeats() {
        val settings = settingsRepository.settingsFlow.first()
        if (!settings.sharePresence || settings.torParanoidMode) return
        val me = db.identityDao().getIdentity() ?: return
        db.peerDao().observeAllPeers().first()
            .filter { it.nodeId != me.nodeId && it.publicBundle.isNotBlank() }
            .forEach { peer ->
                p2pEngine.sendPresenceHello(peer.nodeId, peer.ipAddress, peer.port)
            }
    }

    /** Flips isOnline=false once the last sighting ages past the threshold. */
    private suspend fun sweepStalePresence() {
        val now = System.currentTimeMillis()
        db.peerDao().observeAllPeers().first()
            .filter { it.isOnline && !PresencePolicy.isOnline(it.lastSeenAt, now) }
            .forEach { peer ->
                upsertPeerRow(peer.copy(isOnline = false))
            }
    }

    // ---------- identity ----------

    private fun wrapPrivateBundle(plain: String): String {
        return runCatching {
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (!keyStore.containsAlias(KEYSTORE_ALIAS)) {
                val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                generator.init(
                    KeyGenParameterSpec.Builder(
                        KEYSTORE_ALIAS,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                    )
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .build()
                )
                generator.generateKey()
            }
            val key = keyStore.getKey(KEYSTORE_ALIAS, null)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
            "ks1." + Base64.encodeToString(iv, Base64.NO_WRAP) + "." +
                Base64.encodeToString(ct, Base64.NO_WRAP)
        }.getOrElse { e ->
            // H1 fail-closed: never write a plaintext-equivalent raw1
            // secret. Callers surface the failure instead.
            throw IllegalStateException("Android Keystore unavailable; refusing plaintext secret storage", e)
        }
    }

    private fun unwrapPrivateBundle(wrapped: String): String? {
        if (wrapped.isBlank()) return null
        return runCatching {
            when {
                wrapped.startsWith("raw1.") -> null // legacy plaintext: migration path only
                wrapped.startsWith("ks1.") -> {
                    val parts = wrapped.split(".")
                    val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                    val key = keyStore.getKey(KEYSTORE_ALIAS, null) ?: return null
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(
                        Cipher.DECRYPT_MODE, key,
                        GCMParameterSpec(128, Base64.decode(parts[1], Base64.NO_WRAP))
                    )
                    String(cipher.doFinal(Base64.decode(parts[2], Base64.NO_WRAP)), Charsets.UTF_8)
                }
                else -> null
            }
        }.getOrNull()
    }

    private fun buildIdentityEntity(
        material: IdentityKeyMaterial,
        displayName: String,
        bio: String,
        onionAddress: String,
        listenPort: Int,
        createdAt: Long
    ): LocalIdentityEntity {
        val bundle = material.publicBundle()
        return LocalIdentityEntity(
            id = 1,
            nodeId = IdentityCrypto.nodeIdFor(material.ed25519Public),
            onionAddress = onionAddress,
            displayName = displayName,
            bio = bio,
            publicKeyHex = material.ed25519Public.toHex(),
            pqKemPublicKeyHex = material.mlkemPublicEncoded.toHex().take(96),
            fingerprint = IdentityCrypto.fingerprint(bundle),
            listenPort = listenPort,
            createdAt = createdAt,
            publicBundle = bundle.encode(),
            privateKeyBundleWrapped = wrapPrivateBundle(material.encodePrivateBundle())
        )
    }

    private suspend fun ensureBootstrapped() {
        // v1.1.7 sticky-Tor migration FIRST, before any settings read
        // can preload Tor / enable the SOCKS bridge from stale state.
        runCatching { settingsRepository.migrateStickyTorSettingsV117() }
            .onFailure {
                p2pEngine.recordSendDiagnostic("tor migration failed: ${it.message}")
            }
        // Startup poison sweep before any peer registration: clear
        // publicIp:42420 pairs persisted by older builds from peer and
        // contact-request rows so they can never re-seed the candidate
        // table or the send primary again.
        runCatching { sweepPoisonedEndpointRows() }
            .onFailure {
                p2pEngine.recordSendDiagnostic("poison sweep failed: ${it.message}")
            }
        var identity = db.identityDao().getIdentity()
        val existingMaterial = identity?.let { row ->
            val plain = unwrapPrivateBundle(row.privateKeyBundleWrapped)
                ?: row.privateKeyBundleWrapped.takeIf { it.startsWith("raw1.") }?.let { raw ->
                    // One-time migration: decode legacy raw1, immediately
                    // re-wrap with Keystore, overwrite the row. If the
                    // re-wrap fails, fail closed below (no silent regen).
                    runCatching {
                        String(
                            Base64.decode(raw.removePrefix("raw1."), Base64.NO_WRAP),
                            Charsets.UTF_8
                        )
                    }.getOrNull()?.also { decoded ->
                        val rewrapped = wrapPrivateBundle(decoded)
                        db.identityDao().saveIdentity(
                            row.copy(privateKeyBundleWrapped = rewrapped)
                        )
                        identity = row.copy(privateKeyBundleWrapped = rewrapped)
                        p2pEngine.recordSendDiagnostic(
                            "legacy raw1 identity secret migrated to Keystore wrap"
                        )
                    }
                }
            plain?.let {
                runCatching { IdentityKeyMaterial.decodePrivateBundle(it) }.getOrNull()
            }
        }
        if (identity != null && existingMaterial == null &&
            identity.privateKeyBundleWrapped.isNotBlank()
        ) {
            // Identity regen guard: a row with a wrapped private bundle
            // exists but cannot be unwrapped/decoded (keystore loss,
            // corruption). NEVER silently regenerate — that changes the
            // nodeId and bricks every contact/session. Surface and stop;
            // regeneration requires the explicit confirmed action.
            throw IllegalStateException(
                "Stored identity cannot be unlocked; refusing to silently " +
                    "regenerate. Use the explicit rotate-keys action to " +
                    "create a new identity."
            )
        }
        val hadLegacyIdentity = identity != null && existingMaterial == null
        if (identity == null || existingMaterial == null) {
            // Fresh install, or legacy identity with no stored secret (the old
            // build discarded private keys, so that identity could never be
            // authenticated; a real keypair replaces it).
            val material = IdentityCrypto.generate()
            identity = buildIdentityEntity(
                material = material,
                displayName = identity?.displayName?.takeIf { it.isNotBlank() } ?: "Aether User",
                bio = identity?.bio?.takeIf { it.isNotBlank() } ?: "Serverless P2P messenger",
                onionAddress = identity?.onionAddress?.takeIf { it.endsWith(".onion") } ?: "",
                listenPort = identity?.listenPort ?: 42420,
                createdAt = identity?.createdAt ?: System.currentTimeMillis()
            )
            val replacedLegacy = hadLegacyIdentity
            db.identityDao().saveIdentity(identity)
            identityMaterial = material
            if (replacedLegacy) {
                // Legacy identity had no secret: sessions/outbox/requests
                // bound to it can never work under the new nodeId.
                db.ratchetSessionDao().deleteAllSessions()
                db.outboxDao().deleteAll()
                db.contactRequestDao().deleteAllRequests()
                db.pendingMessageOpDao().deleteAll()
                peerHoldsOurBundle.clear()
                _identityChangedWarning.value =
                    "Your identity was upgraded to a real keypair — your node ID " +
                        "changed, so contacts must re-add you (old sessions cleared)."
                p2pEngine.recordSendDiagnostic("legacy identity replaced; sessions/outbox/requests cleared")
            }
            ensureSavedMessagesChat(identity)
        } else {
            identityMaterial = existingMaterial
        }
        // Identity row self-heal from material: a stale/corrupt row
        // (nodeId/bundle mismatch) is rebuilt from the private material,
        // preserving profile fields. Never regenerate keys here.
        if (identity != null && identityMaterial != null) {
            val healed = buildIdentityEntity(
                material = identityMaterial!!,
                displayName = identity.displayName,
                bio = identity.bio,
                onionAddress = identity.onionAddress,
                listenPort = identity.listenPort,
                createdAt = identity.createdAt
            ).copy(privateKeyBundleWrapped = identity.privateKeyBundleWrapped)
            if (healed.nodeId != identity.nodeId ||
                healed.publicBundle != identity.publicBundle ||
                healed.publicKeyHex != identity.publicKeyHex
            ) {
                p2pEngine.recordSendDiagnostic("identity row self-healed from material")
                db.identityDao().saveIdentity(healed)
                identity = healed
            }
        }
        val me = identity ?: return
        val material = identityMaterial ?: return
        sessionManager = SecureSessionManager(material, me.nodeId)
        db.ratchetSessionDao().observeAllSessions().first().forEach { row ->
            runCatching {
                val plainState = if (row.sessionStateJson.startsWith("ks1.")) {
                    unwrapPrivateBundle(row.sessionStateJson)
                } else {
                    row.sessionStateJson // legacy plaintext, rewritten below
                }
                if (!plainState.isNullOrBlank()) {
                    sessionManager?.importState(row.peerNodeId, plainState)
                    if (!row.sessionStateJson.startsWith("ks1.")) {
                        persistSession(row.peerNodeId, row.decryptFailures)
                    }
                } else {
                    p2pEngine.recordSendDiagnostic(
                        "ratchet state unwrap failed peer=${row.peerNodeId.take(8)}; session skipped"
                    )
                }
            }
        }
        p2pEngine.setIdentityMaterial(material)
        p2pEngine.setSwarmPieceProvider { requesterNodeId, cid, pieceIndex ->
            val settings = settingsRepository.settingsFlow.first()
            val file = db.swarmFileDao().getFile(cid)
            val requester = db.peerDao().getPeer(requesterNodeId)
            val requesterAccepted = db.contactRequestDao()
                .getRequestByPeer(requesterNodeId)?.status ==
                ContactRequestStatus.ACCEPTED
            if (file == null || file.isPaused || !file.isSeeding ||
                !settings.autoSeedSwarm || requester == null || requester.blocked ||
                !requesterAccepted || settings.torParanoidMode ||
                pieceIndex !in 0 until file.totalPieces ||
                file.totalPieces > 100_000 || file.pieceSizeBytes > 4 * 1024 * 1024
            ) {
                null
            } else {
                val bytes = FileChunker.readPieceBytes(context, file.localUri, pieceIndex, file.pieceSizeBytes)
                bytes?.let { QuantumCryptoEngine.encodeBase64(it) }
            }
        }
        val settings = settingsRepository.settingsFlow.first()
        // Bundles + bundle-known set ready before the first frame.
        preloadKnownBundles()
        p2pEngine.setLocalIdentity(me)
        p2pEngine.startNode(
            identity = me,
            enableLanDiscovery = settings.lanDiscoveryEnabled,
            useTorSocks = settings.torParanoidMode
        )
        startNodeBackgroundServiceIfPermitted()
        db.peerDao().observeAllPeers().first().forEach { peer ->
            noteKnownBundle(peer.nodeId, peer.publicBundle)
            if (!settings.torParanoidMode) registerPeerCandidate(peer)
        }
        delay(250)
        val boundPort = p2pEngine.telemetry.value.listenPort
        if (settings.preloadTorDaemon || settings.torParanoidMode) {
            runCatching { torManager.preloadAndStart(boundPort) }
                .onFailure {
                    _bootstrapError.value = "Tor preload failed: ${it.message}"
                }
        }
        runCatching { repostPendingContactNotifications() }
        runCatching { retryOutbox(force = true) }
            .onFailure {
                _bootstrapError.value = "Outbox retry failed: ${it.message}"
            }
    }

    private suspend fun sweepPoisonedEndpointRows() {
        var cleared = 0
        db.peerDao().observeAllPeers().first().forEach { peer ->
            when {
                EndpointPolicy.isPoisonPublicPair(peer.ipAddress, peer.port) -> {
                    upsertPeerRow(peer.copy(ipAddress = "", port = 0))
                    cleared++
                }
                // v1.1.9: private-IP rows store the canonical LAN port.
                EndpointPolicy.isUsableLanIp(peer.ipAddress) &&
                    peer.port != EndpointPolicy.LISTEN_PORT -> {
                    upsertPeerRow(
                        peer.copy(port = EndpointPolicy.LISTEN_PORT)
                    )
                    cleared++
                }
            }
        }
        val requests = db.contactRequestDao().observeAllRequests().first()
        // Kill synthetic secure- second rows where a real row exists.
        val peersWithRealRow = requests
            .filter { !it.requestId.startsWith("secure-") }
            .map { it.peerNodeId }.toSet()
        requests.forEach { req ->
            if (req.requestId.startsWith("secure-") &&
                req.peerNodeId in peersWithRealRow
            ) {
                db.contactRequestDao().deleteRequest(req.requestId)
                cleared++
                return@forEach
            }
            var updated = req
            if (EndpointPolicy.isPoisonPublicPair(req.publicIp, req.publicPort)) {
                updated = updated.copy(publicIp = null, publicPort = 0)
            }
            if (EndpointPolicy.isPoisonPublicPair(updated.ipAddress, updated.port)) {
                updated = updated.copy(ipAddress = "", port = 0)
            }
            if (EndpointPolicy.isUsableLanIp(updated.ipAddress) &&
                updated.port != EndpointPolicy.LISTEN_PORT
            ) {
                updated = updated.copy(port = EndpointPolicy.LISTEN_PORT)
            }
            if (updated.listenPort != 0 &&
                updated.listenPort != EndpointPolicy.LISTEN_PORT
            ) {
                updated = updated.copy(listenPort = EndpointPolicy.LISTEN_PORT)
            }
            if (updated != req) {
                upsertRequestRow(updated)
                cleared++
            }
        }
        if (cleared > 0) {
            p2pEngine.recordSendDiagnostic(
                "startup endpoint sweep fixed $cleared row(s) " +
                    "(poison/LAN-port/secure-duplicate)"
            )
        }
    }

    /** Delete queued contact rows made obsolete by an accept. */
    private suspend fun deleteQueuedContactRows(
        peerNodeId: String,
        vararg frameTypes: String
    ) {
        frameTypes.forEach { type ->
            runCatching { db.outboxDao().deleteForPeerType(peerNodeId, type) }
        }
    }

    private suspend fun ensureSavedMessagesChat(identity: LocalIdentityEntity) {
        val vaultChatId = "vault_local"
        if (db.chatDao().getChat(vaultChatId) != null) return
        val now = System.currentTimeMillis()
        db.chatDao().upsertChat(
            ChatEntity(
                chatId = vaultChatId,
                title = "Saved Messages",
                subtitle = "Notes to self, stored on this device",
                type = ChatType.VAULT,
                peerNodeId = identity.nodeId,
                folder = ChatFolder.VAULT,
                lastMessagePreview = "",
                lastMessageTime = now,
                unreadCount = 0,
                isPinned = true,
                isMuted = false,
                selfDestructSeconds = 0,
                chainHeadHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
                blockHeight = 0L,
                memberCount = 1,
                avatarColorHex = 0xFF00D09C
            )
        )
    }

    private fun registerPeerCandidate(peer: PeerEntity) {
        noteKnownBundle(peer.nodeId, peer.publicBundle)
        // Peer row holds ONE ip/port pair. Classify it: a private IP is a
        // LAN endpoint (port = listen port, valid there); a public IP's
        // port is only trusted when it is not the bare listen port shape
        // left by older poisoned rows — EndpointPolicy merge additionally
        // refuses to downgrade a reachable mapped port.
        val ip = peer.ipAddress
        val isLan = EndpointPolicy.isPrivateIp(ip)
        p2pEngine.registerKnownPeer(
            PeerEndpointCandidate(
                nodeId = peer.nodeId,
                displayName = peer.displayName,
                lanIp = ip.takeIf { isLan },
                lanPort = if (isLan) EndpointPolicy.LISTEN_PORT else 0,
                publicIp = ip.takeIf { EndpointPolicy.isUsablePublicIp(it) },
                // Never re-seed the poison pair from a DB row: a public
                // IP with the bare listen port registers port-unknown.
                publicPort = if (EndpointPolicy.isUsablePublicIp(ip) &&
                    peer.port != EndpointPolicy.LISTEN_PORT
                ) {
                    peer.port
                } else {
                    0
                },
                onionAddress = peer.onionAddress.takeIf { it.endsWith(".onion") },
                publicKeyHex = peer.publicBundle,
                // DB-row hint only: verified is for authenticated/QR identity.
                verified = false
            )
        )
    }

    private fun isPrivateIp(ip: String): Boolean = EndpointPolicy.isPrivateIp(ip)

    private suspend fun observeTorAndSettingsSync() {
            combine(settingsRepository.settingsFlow, torManager.state) { s, t -> s to t }
                .collect { (settings, torState) ->
                    if ((settings.preloadTorDaemon || settings.torParanoidMode) &&
                        !torState.isRunning && !torState.isStarting &&
                        torState.statusMessage == "Tor daemon idle"
                    ) {
                        torManager.preloadAndStart(p2pEngine.telemetry.value.listenPort)
                    }
                    p2pEngine.setPresenceSharingEnabled(settings.sharePresence)
                    p2pEngine.updateTorEndpoint(
                        torParanoid = settings.torParanoidMode,
                        torSocksBridge = settings.torSocksBridge || settings.torParanoidMode,
                        socksHost = torState.socksHost,
                        socksPort = torState.socksPort,
                        torBootstrapped = torState.isBootstrapped
                    )
                    val realOnion = torState.realOnionAddress
                    if (!realOnion.isNullOrBlank()) {
                        val current = db.identityDao().getIdentity()
                        if (current != null && current.onionAddress != realOnion) {
                            val updated = current.copy(onionAddress = realOnion)
                            db.identityDao().saveIdentity(updated)
                            p2pEngine.updateIdentity(updated)
                        }
                    }
                }
    }

    private suspend fun observePeersForVpn() {
            db.peerDao().observeAllPeers().collect { peers ->
                val material = identityMaterial ?: return@collect
                val me = db.identityDao().getIdentity() ?: return@collect
                AetherMeshVpnService.setOwnNodeId(me.nodeId)
                val acceptedIds = db.contactRequestDao().observeAllRequests().first()
                    .filter { it.status == ContactRequestStatus.ACCEPTED }
                    .map { it.peerNodeId }.toSet()
                val routes = peers.filter {
                    !it.blocked && (it.nodeId in acceptedIds || acceptedIds.isEmpty())
                }.mapNotNull { peer ->
                    val keys = PeerPublicKeys.decode(peer.publicBundle) ?: return@mapNotNull null
                    MeshPeerRoute(
                        peerNodeId = peer.nodeId,
                        displayName = peer.displayName,
                        virtualIp = MeshAddressing.virtualIpForNode(peer.nodeId),
                        sessionKey = IdentityCrypto.staticPeerKey(material, keys, "AetherMesh-VPN-v2")
                    )
                }
                AetherMeshVpnService.configureRoutes(routes) { peerNodeId, sealed ->
                    val frame = p2pEngine.signFrame("MESH", sealed) ?: return@configureRoutes false
                    val candidate = p2pEngine.globalTransport.dhtPeers[peerNodeId]
                    // Same route ordering as messaging: authenticated,
                    // LAN, public, poison last (VPN previously tried
                    // the public pair first, LAN second).
                    val first = EndpointPolicy.orderedEndpoints(candidate, null, 0, localLanIp = p2pEngine.telemetry.value.localLanIp)
                        .firstOrNull()
                    val host = first?.first
                    val port = first?.second ?: 0
                    if (host.isNullOrBlank() || port <= 0) {
                        scope.launch {
                            val peer = db.peerDao().getPeer(peerNodeId)
                            val settings = settingsRepository.settingsFlow.first()
                            p2pEngine.sendToPeerBestEffort(
                                peerNodeId, peer?.ipAddress, peer?.port ?: 42420,
                                frame, settings.torSocksBridge, settings.torParanoidMode
                            )
                        }
                        true
                    } else {
                        p2pEngine.globalTransport.sendUdpText(host, port, frame)
                    }
                }
            }
    }

    // ---------- secure send / outbox ----------

    /**
     * Persist ratchet state. [decryptFailures] null preserves the
     * stored counter (encrypt-side persists previously wiped it to 0,
     * so the reset threshold could never be reached across sends);
     * a successful decrypt passes 0 explicitly.
     */
    private suspend fun persistSession(peerNodeId: String, decryptFailures: Int? = null) {
        val state = sessionManager?.exportState(peerNodeId) ?: return
        val existing = db.ratchetSessionDao().getSession(peerNodeId)
        val wrapped = runCatching { wrapPrivateBundle(state) }.getOrElse {
            p2pEngine.recordSendDiagnostic(
                "ratchet state not persisted (Keystore wrap failed) peer=${peerNodeId.take(8)}"
            )
            return
        }
        db.ratchetSessionDao().upsertSession(
            RatchetSessionEntity(
                peerNodeId = peerNodeId,
                sessionStateJson = wrapped,
                decryptFailures = decryptFailures ?: existing?.decryptFailures ?: 0
            )
        )
    }

    /**
     * Encrypt [payload] exactly once, advancing the ratchet exactly once.
     * Callers that retry delivery MUST resend this same envelope: each
     * re-encryption burns a ratchet counter, and a peer that was offline
     * through >MAX_SKIP (256) burned counters can never decrypt again
     * ("Message too far ahead") — the session is bricked.
     */
    private suspend fun encryptSecureEnvelope(
        peer: PeerEntity, payload: JSONObject, forceAdopt: Boolean = false
    ): String? {
        val keys = PeerPublicKeys.decode(peer.publicBundle) ?: return null
        return sessionMutex.withLock {
            val mgr = sessionManager ?: return@withLock null
            val env = mgr.encrypt(
                peer.nodeId, keys, payload.toString().toByteArray(Charsets.UTF_8),
                forceAdopt = forceAdopt
            )
            persistSession(peer.nodeId)
            env
        }
    }

    /**
     * Queue a SECURE_PENDING row unless an equivalent row already
     * exists (v1.2.1 outbox dedup): same peer+messageId in any
     * SECURE lane, or an identical pending payload (receipts carry
     * no messageId in the row). Duplicate rows previously multiplied
     * retries and burned the flood budget on the same message.
     */
    private suspend fun queueSecurePending(
        peer: PeerEntity, payload: JSONObject, messageId: String?, error: String
    ) {
        val payloadText = payload.toString()
        val duplicate = db.outboxDao().getForPeer(peer.nodeId).any { row ->
            (messageId != null && row.messageId == messageId &&
                row.frameType.startsWith("SECURE")) ||
                (row.frameType == "SECURE_PENDING" && row.payload == payloadText)
        }
        if (duplicate) {
            p2pEngine.recordSendDiagnostic(
                "outbox dedup SECURE_PENDING peer=${peer.nodeId.take(8)} " +
                    "messageId=${messageId ?: "-"} error=$error"
            )
            return
        }
        db.outboxDao().upsert(
            OutboxEntity(
                outboxId = UUID.randomUUID().toString(),
                peerNodeId = peer.nodeId,
                frameType = "SECURE_PENDING",
                payload = payloadText,
                messageId = messageId,
                nextRetryAt = System.currentTimeMillis() + 15_000,
                lastError = error
            )
        )
    }

    /**
     * Encrypt [payload] for [peer] and deliver; on failure persist the exact
     * envelope in the outbox (retry resends the same envelope, receiver
     * dedups by envelope hash). Returns true on transport ACK.
     */
    private suspend fun sendSecurePayload(
        peer: PeerEntity,
        payload: JSONObject,
        messageId: String? = null,
        queueOnFailure: Boolean = true,
        forceAdopt: Boolean = false
    ): Boolean {
        val keys = PeerPublicKeys.decode(peer.publicBundle)
        if (keys == null) {
            if (!queueOnFailure) return false
            // No verified keys yet (added by IP/nodeId only): queue
            // plaintext payload locally, encrypt once HELLO/contact
            // gives us the bundle. Never silently drop.
            queueSecurePending(peer, payload, messageId, "NO_KEYS")
            setQueuedReason(peer.nodeId, "NO_KEYS")
            return false
        }
        if (sessionManager == null) {
            // Session manager not ready (bootstrap pending/failed): queue
            // instead of dropping on the floor.
            if (!queueOnFailure) return false
            queueSecurePending(peer, payload, messageId, "SESSION")
            setQueuedReason(peer.nodeId, "SESSION")
            return false
        }
        val envelope = runCatching { encryptSecureEnvelope(peer, payload, forceAdopt) }.getOrNull()
        if (envelope == null) {
            if (!queueOnFailure) return false
            queueSecurePending(peer, payload, messageId, "SESSION")
            setQueuedReason(peer.nodeId, "SESSION")
            if (messageId != null) {
                p2pEngine.recordSendDiagnostic(
                    "encrypt failed peer=${peer.nodeId.take(8)} message queued SECURE_PENDING"
                )
            }
            return false
        }
        return deliverEnvelope(peer, envelope, messageId, queueOnFailure = queueOnFailure)
    }

    /**
     * Queue-first delivery: the envelope is persisted in the outbox
     * BEFORE the first attempt and deleted on transport ACK, so process
     * death mid-send cannot lose a message. [existingOutboxId] is set on
     * retries (the row already exists).
     */
    private suspend fun deliverEnvelope(
        peer: PeerEntity,
        envelope: String,
        messageId: String?,
        queueOnFailure: Boolean,
        existingOutboxId: String? = null
    ): Boolean {
        var outboxId = existingOutboxId
        if (queueOnFailure && outboxId == null) {
            // Outbox dedup: reuse an existing SECURE row for this
            // messageId (attempts/createdAt preserved) instead of
            // stacking a second row for the same message.
            val existingRow = if (messageId != null) {
                db.outboxDao().getForPeer(peer.nodeId).firstOrNull { row ->
                    row.messageId == messageId &&
                        row.frameType.startsWith("SECURE")
                }
            } else {
                null
            }
            if (existingRow != null) {
                outboxId = existingRow.outboxId
                db.outboxDao().upsert(
                    existingRow.copy(
                        frameType = "SECURE",
                        payload = envelope,
                        lastError = "QUEUED"
                    )
                )
            } else {
                outboxId = UUID.randomUUID().toString()
                db.outboxDao().upsert(
                    OutboxEntity(
                        outboxId = outboxId,
                        peerNodeId = peer.nodeId,
                        frameType = "SECURE",
                        payload = envelope,
                        messageId = messageId,
                        nextRetryAt = System.currentTimeMillis() + 20_000,
                        lastError = "QUEUED"
                    )
                )
            }
        }
        // SECURE carries our bundle + listen port (v1.1.6) only until
        // the peer is bundle-known (v1.2.1): then bundle+bundleSig
        // (~1.7KB) are omitted and the frame fits one UDP datagram
        // instead of 4 frags; their verifyFrame falls back to the
        // stored bundle. UNKNOWN_SENDER NACK re-includes (below).
        val me = db.identityDao().getIdentity()
        val securePayload = JSONObject()
            .put("envelope", envelope)
            .put("port", p2pEngine.telemetry.value.listenPort)
        if (includeBundleFor(peer.nodeId)) {
            securePayload.put("bundle", me?.publicBundle ?: "")
            securePayload.put("bundleSig", p2pEngine.bundleSignature())
        }
        val securePayloadText = securePayload.toString()
        val frame = p2pEngine.signFrame("SECURE", securePayloadText.toByteArray(Charsets.UTF_8))
        if (frame == null) {
            // Signing unavailable (identity not loaded): the failure
            // must land on the DB row, not only in memory.
            setQueuedReason(peer.nodeId, "SESSION")
            if (outboxId != null) {
                db.outboxDao().getForPeer(peer.nodeId)
                    .firstOrNull { it.outboxId == outboxId }
                    ?.let {
                        db.outboxDao().upsert(
                            it.copy(lastError = "SIGN_FAILED ts=${System.currentTimeMillis()}")
                        )
                    }
            } else if (queueOnFailure) {
                db.outboxDao().upsert(
                    OutboxEntity(
                        outboxId = UUID.randomUUID().toString(),
                        peerNodeId = peer.nodeId,
                        frameType = "SECURE",
                        payload = envelope,
                        messageId = messageId,
                        nextRetryAt = System.currentTimeMillis() + 20_000,
                        lastError = "SIGN_FAILED ts=${System.currentTimeMillis()}"
                    )
                )
            }
            p2pEngine.recordSendDiagnostic(
                "sign failed peer=${peer.nodeId} type=SECURE; queued"
            )
            return false
        }
        scope.launch {
            runCatching {
                settingsRepository.addDataUsage(frame.length.toLong(), 0L)
            }
        }
        val settings = settingsRepository.settingsFlow.first()
        val host = if (settings.torParanoidMode) peer.onionAddress else peer.ipAddress
        notePeerAttempt(peer.nodeId)
        val rtt = p2pEngine.sendToPeerBestEffort(
            peerNodeId = peer.nodeId,
            primaryHost = host,
            primaryPort = peer.port,
            frame = frame,
            useTorSocks = settings.torSocksBridge,
            torParanoidMode = settings.torParanoidMode
        )
        if (rtt != null) {
            // ACK proves they verified us: bundle-known from now on.
            notePeerHoldsOurBundle(peer.nodeId)
            if (outboxId != null) db.outboxDao().delete(outboxId)
            setQueuedReason(peer.nodeId, null)
            markPeerOnline(peer.nodeId, rtt)
            if (messageId != null) db.messageDao().updateDeliveryStatus(messageId, "SENT")
            return true
        }
        val nackReason = p2pEngine.lastNackReasonFor(
            "SEC:" + QuantumCryptoEngine.sha256Hex(envelope).take(16)
        )
        // They lost/never had our bundle: next retry re-includes it.
        forgetBundleKnownOnNack(peer.nodeId, nackReason)
        val reason = nackReason ?: if (peer.isOnline ||
            PresencePolicy.isOnline(peer.lastSeenAt, System.currentTimeMillis())
        ) {
            "NO_ROUTE"
        } else {
            "OFFLINE"
        }
        setQueuedReason(peer.nodeId, reason)
        if (outboxId != null) {
            db.outboxDao().getForPeer(peer.nodeId)
                .firstOrNull { it.outboxId == outboxId }
                ?.let { db.outboxDao().upsert(it.copy(lastError = reason)) }
        }
        p2pEngine.recordSendDiagnostic(
            "deliver failed peer=${peer.nodeId.take(8)} endpoint=${peer.ipAddress}:${peer.port} " +
                "reason=$reason"
        )
        return false
    }

    /**
     * Mark peer online and persist the ACK-proven winning endpoint to
     * the DB row (v1.1.7): without this, a route learned via LAN/DHT
     * ACK was lost on restart and the stale/poison row primary took
     * over again. Poison pairs are never persisted.
     */
    private suspend fun markPeerOnline(
        nodeId: String,
        rttMs: Int? = null,
        endpoint: Pair<String, Int>? = p2pEngine.lastAckEndpointFor(nodeId)
    ) {
        val peer = db.peerDao().getPeer(nodeId) ?: return
        val winning = endpoint?.takeIf { (host, port) ->
            host.isNotBlank() && port in 1..65535 &&
                !host.endsWith(".onion", true) &&
                !EndpointPolicy.isPoisonPublicPair(host, port)
        }
        upsertPeerRow(
            peer.copy(
                isOnline = true,
                latencyMs = rttMs ?: peer.latencyMs,
                lastSeenAt = System.currentTimeMillis(),
                ipAddress = winning?.first ?: peer.ipAddress,
                port = winning?.second ?: peer.port
            )
        )
        if (winning != null &&
            (winning.first != peer.ipAddress || winning.second != peer.port)
        ) {
            p2pEngine.recordSendDiagnostic(
                "persisted winning endpoint peer=$nodeId " +
                    "${winning.first}:${winning.second}"
            )
        }
    }

    /**
     * Serialized outbox retry. One pass at a time (tryLock: overlapping
     * triggers coalesce), per-peer parallelism inside the pass with a
     * per-peer in-flight guard, lane-scoped circuit breaker, backoff
     * honored except for the explicitly forced peer, FAILED entries
     * parked until a force for their peer.
     *
     * Flood discipline (v1.2.1): a SIGHTING force (PeerDiscovered /
     * LAN discovery) runs only when the peer went offline->online or
     * its endpoint changed AND >=15s passed since the last attempt
     * for that peer; a MANUAL/foreground/network force has a 10s
     * floor per peer (force-all counts for every peer). A force
     * inside its floor is not dropped and does not rerun
     * immediately: it is scheduled at the floor, coalesced per peer,
     * and dropped if another force ran in the meantime. Forces that
     * arrive while a pass holds the mutex go through the same gate
     * after the pass instead of an immediate rerun loop.
     */
    @Volatile private var pendingForceAll = false
    /** Set, not single slot: forces for several peers coalescing during
     *  a pass were previously lost except the last one. */
    private val pendingForcePeers = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    private fun forceKey(peerNodeId: String?): String =
        peerNodeId?.let { canonKey(it) } ?: "*"

    /** Last force start affecting [peerNodeId] (own or force-all). */
    private fun lastForceFor(peerNodeId: String?): Long {
        val own = lastForceMs[forceKey(peerNodeId)] ?: 0L
        val all = if (peerNodeId != null) lastForceMs["*"] ?: 0L else 0L
        return maxOf(own, all)
    }

    /**
     * Schedule a deferred force at its floor. Coalesced per peer:
     * an earlier/equal pending force wins, a later one replaces.
     * [PendingForce.baseAttemptMs] is the attempt/force timestamp
     * the floor was computed from; if a newer force/attempt happens
     * before firing, the scheduled force is redundant and dropped.
     */
    private fun scheduleForce(pending: PendingForce) {
        val key = forceKey(pending.peerNodeId)
        synchronized(pendingForceLock) {
            val existing = pendingForces[key]
            if (existing != null && existing.fireAtMs <= pending.fireAtMs) return
            pendingForces[key] = pending
            pendingForceJobs.remove(key)?.cancel()
            pendingForceJobs[key] = scope.launch {
                val waitMs = pending.fireAtMs - System.currentTimeMillis()
                if (waitMs > 0) delay(waitMs)
                val stillCurrent = synchronized(pendingForceLock) {
                    if (pendingForces[key] == pending) {
                        pendingForces.remove(key)
                        pendingForceJobs.remove(key)
                        true
                    } else {
                        false
                    }
                }
                if (stillCurrent) {
                    retryOutbox(
                        force = pending.peerNodeId == null,
                        forcePeerNodeId = pending.peerNodeId,
                        kind = pending.kind,
                        sightingOfflineToOnline =
                            pending.sightingOfflineToOnline,
                        sightingEndpointChanged =
                            pending.sightingEndpointChanged,
                        scheduledBaseAttemptMs = pending.baseAttemptMs
                    )
                }
            }
        }
    }

    /** Coalesced deferred timer pass (flood-budget deferral). */
    private var deferredTimerAtMs: Long = 0L

    private fun scheduleDeferredTimerPass(atMs: Long) {
        synchronized(pendingForceLock) {
            if (deferredTimerJob?.isActive == true &&
                atMs <= deferredTimerAtMs
            ) {
                return
            }
            deferredTimerAtMs = atMs
            deferredTimerJob = scope.launch {
                val waitMs = atMs - System.currentTimeMillis()
                if (waitMs > 0) delay(waitMs)
                retryOutbox()
            }
        }
    }

    private suspend fun retryOutbox(
        force: Boolean = false,
        forcePeerNodeId: String? = null,
        kind: ForceKind = ForceKind.MANUAL,
        sightingOfflineToOnline: Boolean = false,
        sightingEndpointChanged: Boolean = false,
        scheduledBaseAttemptMs: Long? = null
    ) {
        val forced = force || forcePeerNodeId != null
        if (forced) {
            val now = System.currentTimeMillis()
            if (kind == ForceKind.SIGHTING) {
                // Sighting-force only on a real transition.
                if (forcePeerNodeId == null ||
                    (!sightingOfflineToOnline && !sightingEndpointChanged)
                ) {
                    return
                }
                val base = maxOf(
                    lastPeerAttemptMs[canonKey(forcePeerNodeId)] ?: 0L,
                    lastForceFor(forcePeerNodeId)
                )
                if (scheduledBaseAttemptMs != null && base > scheduledBaseAttemptMs) {
                    return // a newer attempt/force already covered this
                }
                if (now - base < SIGHTING_FORCE_FLOOR_MS) {
                    scheduleForce(
                        PendingForce(
                            peerNodeId = forcePeerNodeId,
                            fireAtMs = base + SIGHTING_FORCE_FLOOR_MS,
                            baseAttemptMs = base,
                            kind = kind,
                            sightingOfflineToOnline = sightingOfflineToOnline,
                            sightingEndpointChanged = sightingEndpointChanged
                        )
                    )
                    return
                }
            } else {
                val base = lastForceFor(forcePeerNodeId)
                if (scheduledBaseAttemptMs != null && base > scheduledBaseAttemptMs) {
                    return // a newer force already covered this
                }
                if (now - base < MANUAL_FORCE_FLOOR_MS) {
                    scheduleForce(
                        PendingForce(
                            peerNodeId = forcePeerNodeId,
                            fireAtMs = base + MANUAL_FORCE_FLOOR_MS,
                            baseAttemptMs = base,
                            kind = kind,
                            sightingOfflineToOnline = false,
                            sightingEndpointChanged = false
                        )
                    )
                    return
                }
            }
        }
        if (!outboxMutex.tryLock()) {
            // Pending-force coalescing: remember the force so the
            // holder re-requests it through the gate after its pass
            // (scheduled at the floor, never an immediate rerun).
            if (force) pendingForceAll = true
            if (forcePeerNodeId != null) pendingForcePeers.add(forcePeerNodeId)
            return
        }
        var rerunAll = false
        var rerunPeers: Set<String> = emptySet()
        try {
            if (forced) {
                lastForceMs[forceKey(forcePeerNodeId)] =
                    System.currentTimeMillis()
            }
            retryOutboxPass(force, forcePeerNodeId)
            rerunAll = pendingForceAll
            rerunPeers = pendingForcePeers.toSet()
            pendingForceAll = false
            pendingForcePeers.clear()
        } finally {
            outboxMutex.unlock()
        }
        // Pending forces re-enter through the flood gate: a force for
        // a peer the just-finished pass already forced schedules at
        // its floor; a force for a different peer runs now (its
        // first run, not a rerun).
        if (rerunAll) {
            retryOutbox(force = true, kind = ForceKind.MANUAL)
        } else {
            rerunPeers.forEach { peerNodeId ->
                retryOutbox(
                    forcePeerNodeId = peerNodeId, kind = ForceKind.MANUAL
                )
            }
        }
    }

    /**
     * Endpoint pair from a contact-request row: LAN pair first when
     * the request came from a LAN address (same-WiFi delivery must not
     * be routed to the public pair), then a non-poison public pair.
     */
    private fun contactEndpoint(req: ContactRequestEntity): Pair<String, Int> = when {
        EndpointPolicy.isUsableLanIp(req.ipAddress) ->
            req.ipAddress to EndpointPolicy.LISTEN_PORT
        !req.publicIp.isNullOrBlank() && req.publicPort > 0 &&
            !EndpointPolicy.isPoisonPublicPair(req.publicIp, req.publicPort) ->
            req.publicIp to req.publicPort
        else -> req.ipAddress to req.port
    }

    /** Endpoint pair from a contact event, LAN pair first. */
    private fun contactEventEndpoint(
        ipAddress: String, port: Int, publicIp: String?, publicPort: Int,
        listenPort: Int
    ): Pair<String, Int> = when {
        EndpointPolicy.isUsableLanIp(ipAddress) ->
            ipAddress to EndpointPolicy.LISTEN_PORT
        !publicIp.isNullOrBlank() && publicPort > 0 &&
            !EndpointPolicy.isPoisonPublicPair(publicIp, publicPort) ->
            publicIp to publicPort
        else -> ipAddress to port
    }

    private suspend fun retryOutboxPass(force: Boolean, forcePeerNodeId: String?) {
        // Re-scan on progress (v1.1.9), at most 3 scans: rows created
        // during a pass (SECURE_PENDING -> SECURE, accept unblocking
        // queued messages) are picked up in the same trigger instead
        // of waiting for the timer. Attempted rows are never re-tried
        // within the rescans (forced due-ness must not hot-loop).
        val attemptedIds = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        // Flood budget state spans the rescans: deferred rows stay
        // deferred and the per-peer attempt count keeps accumulating,
        // so progress rescans cannot defeat the budget.
        val deferredIds = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        val attemptsByPeer =
            java.util.concurrent.ConcurrentHashMap<String, Int>()
        var scans = 0
        while (scans < 3) {
            scans++
            val progress = retryOutboxPassOnce(
                force, forcePeerNodeId, attemptedIds, deferredIds,
                attemptsByPeer
            )
            if (progress <= 0) break
        }
    }

    /** One outbox scan; returns how many rows were delivered. */
    private suspend fun retryOutboxPassOnce(
        force: Boolean,
        forcePeerNodeId: String?,
        attemptedIds: MutableSet<String>,
        deferredIds: MutableSet<String>,
        attemptsByPeer: MutableMap<String, Int>
    ): Int {
        val now = System.currentTimeMillis()
        val all = db.outboxDao().getAll()
        // Outbox dedup (v1.2.1): duplicate CONTACT rows keep the
        // newest (fresh payload); duplicate SECURE/CALL rows for the
        // same messageId, or with an identical payload, keep the
        // earliest (first envelope). Duplicates only multiplied
        // retries against the same peer.
        all.filter { it.frameType.startsWith("CONTACT") }
            .groupBy { canonKey(it.peerNodeId) to it.frameType }
            .values.filter { it.size > 1 }
            .forEach { dupes ->
                val keep = dupes.maxByOrNull { it.createdAt }!!
                db.outboxDao().deleteDuplicates(keep.peerNodeId, keep.frameType, keep.outboxId)
            }
        all.filter { !it.frameType.startsWith("CONTACT") }
            .groupBy { entry ->
                val dedupKey = entry.messageId?.let { "m:$it" }
                    ?: "p:" + QuantumCryptoEngine.sha256Hex(entry.payload)
                Triple(canonKey(entry.peerNodeId), entry.frameType, dedupKey)
            }
            .values.filter { it.size > 1 }
            .forEach { dupes ->
                val keep = dupes.minByOrNull { it.createdAt }!!
                dupes.filter { it.outboxId != keep.outboxId }.forEach { dupe ->
                    db.outboxDao().delete(dupe.outboxId)
                }
                p2pEngine.recordSendDiagnostic(
                    "outbox dedup peer=${keep.peerNodeId.take(8)} " +
                        "type=${keep.frameType} removed=${dupes.size - 1}"
                )
            }
        // Drop obsolete CONTACT_REQ rows for already-ACCEPTED peers:
        // re-sending a request after accept only confuses both sides.
        all.filter { it.frameType == "CONTACT_REQ" }.forEach { entry ->
            val req = db.contactRequestDao().getRequestByPeer(entry.peerNodeId)
            if (req?.status == ContactRequestStatus.ACCEPTED) {
                db.outboxDao().delete(entry.outboxId)
                p2pEngine.recordSendDiagnostic(
                    "dropped obsolete CONTACT_REQ peer=${entry.peerNodeId} (ACCEPTED)"
                )
            }
        }
        val due = db.outboxDao().getAll().filter { entry ->
            entry.outboxId !in attemptedIds &&
                entry.outboxId !in deferredIds && OutboxPolicy.isDue(
                    peerNodeId = entry.peerNodeId,
                    attempts = entry.attempts,
                    nextRetryAt = entry.nextRetryAt,
                    nowMs = now,
                    forceAll = force,
                    // Canonical match: a mixed-case row peerNodeId
                    // must still be forced by its canonical id.
                    forcePeerNodeId = forcePeerNodeId
                        ?.takeIf { canonKey(it) == canonKey(entry.peerNodeId) }
                        ?.let { entry.peerNodeId }
                )
        }
        if (due.isEmpty()) return 0
        // Timer pass with stubborn entries (attempts>=4): re-probe
        // first (HELLO + LAN broadcast + NSD restart if dead) so the
        // attempt runs against fresh routes, not stale ones.
        if (!force && forcePeerNodeId == null) {
            due.filter { it.attempts >= 4 || it.frameType.startsWith("CONTACT") }
                .map { it.peerNodeId }.distinct()
                .forEach { peerNodeId ->
                    val peer = db.peerDao().getPeer(peerNodeId)
                    runCatching {
                        p2pEngine.reprobePeer(peerNodeId, peer?.ipAddress, peer?.port ?: 0)
                    }
                }
        }
        val deliveredCount = java.util.concurrent.atomic.AtomicInteger(0)
        coroutineScope {
            due.groupBy { it.peerNodeId }.map { (peerNodeId, entries) ->
                async {
                    if (!outboxInFlightPeers.add(peerNodeId)) return@async
                    try {
                        val forced = force || (forcePeerNodeId != null &&
                            canonKey(forcePeerNodeId) == canonKey(peerNodeId))
                        // ACCEPT/DECLINE > REQ > SECURE > call/receipts.
                        val ordered = entries.sortedWith(
                            compareBy<OutboxEntity> { OutboxPolicy.framePriority(it.frameType) }
                                .thenBy { it.createdAt }
                        )
                        // Lane-scoped circuit breaker (v1.1.9): a failure
                        // skips only later rows in the SAME lane, and
                        // CONTACT frames are never skipped at all
                        // (owner: CONTACT_ACCEPT SKIPPED_PEER_UNREACHABLE,
                        // 13 SECURE rows attempts=0 behind a CONTACT_REQ).
                        val breakerByLane = mutableMapOf<String, Long>()
                        for (entry in ordered) {
                            val failedLane = breakerByLane.entries
                                .firstOrNull { (lane, _) ->
                                    OutboxPolicy.breakerSkips(lane, entry.frameType)
                                }
                            if (failedLane != null) {
                                val current = db.outboxDao().getForPeer(peerNodeId)
                                    .firstOrNull { it.outboxId == entry.outboxId }
                                if (current != null) {
                                    db.outboxDao().upsert(
                                        current.copy(
                                            // Skipped: attempts unchanged,
                                            // nextRetryAt only moves earlier.
                                            nextRetryAt = OutboxPolicy.skippedNextRetryAt(
                                                current.nextRetryAt, failedLane.value
                                            ),
                                            lastError = "SKIPPED_PEER_UNREACHABLE " +
                                                "attempt=${current.attempts} " +
                                                "ts=${System.currentTimeMillis()}"
                                        )
                                    )
                                }
                                continue
                            }
                            // Per-peer flood budget (v1.2.1): at most
                            // FLOOD_BUDGET_PER_PEER attempts per peer
                            // per pass (priority order, so CONTACT
                            // goes first); the rest defer to a timer
                            // pass instead of a serial timeout gauntlet
                            // against a dead route. Attempts are not
                            // burned and nextRetryAt only moves earlier.
                            val peerAttempts =
                                attemptsByPeer[canonKey(peerNodeId)] ?: 0
                            if (peerAttempts >= FLOOD_BUDGET_PER_PEER &&
                                !entry.frameType.startsWith("CONTACT")
                            ) {
                                deferredIds.add(entry.outboxId)
                                val deferAt = System.currentTimeMillis() +
                                    FLOOD_BUDGET_DEFER_MS
                                val current = db.outboxDao()
                                    .getForPeer(peerNodeId)
                                    .firstOrNull { it.outboxId == entry.outboxId }
                                if (current != null) {
                                    db.outboxDao().upsert(
                                        current.copy(
                                            nextRetryAt = minOf(
                                                current.nextRetryAt, deferAt
                                            ),
                                            lastError = "DEFERRED_FLOOD_BUDGET " +
                                                "attempt=${current.attempts} " +
                                                "ts=${System.currentTimeMillis()}"
                                        )
                                    )
                                }
                                scheduleDeferredTimerPass(deferAt)
                                continue
                            }
                            attemptsByPeer[canonKey(peerNodeId)] =
                                peerAttempts + 1
                            notePeerAttempt(peerNodeId)
                            attemptedIds.add(entry.outboxId)
                            val failureReason = runCatching {
                                retryOutboxEntry(entry, forced)
                            }.getOrElse { e ->
                                android.util.Log.w(
                                    "AetherRepo",
                                    "outbox entry failed: ${e.message}"
                                )
                                recordRetryException(entry, e, forced)
                                "EXCEPTION"
                            }
                            if (failureReason == null) {
                                deliveredCount.incrementAndGet()
                            } else if (failureReason in CIRCUIT_BREAKER_REASONS) {
                                val failedRow = db.outboxDao().getForPeer(peerNodeId)
                                    .firstOrNull { it.outboxId == entry.outboxId }
                                val breakerAt = failedRow?.nextRetryAt
                                    ?: (System.currentTimeMillis() +
                                        OutboxPolicy.backoffMs(entry.attempts + 1))
                                breakerByLane[OutboxPolicy.lane(entry.frameType)] =
                                    breakerAt
                                p2pEngine.recordSendDiagnostic(
                                    "outbox lane breaker peer=$peerNodeId " +
                                        "lane=${OutboxPolicy.lane(entry.frameType)} " +
                                        "reason=$failureReason nextRetryAt=$breakerAt"
                                )
                            }
                        }
                    } finally {
                        outboxInFlightPeers.remove(peerNodeId)
                    }
                }
            }.forEach { it.await() }
        }
        return deliveredCount.get()
    }

    private suspend fun recordRetryException(
        entry: OutboxEntity, e: Throwable, forced: Boolean = false
    ) {
        val current = db.outboxDao().getForPeer(entry.peerNodeId)
            .firstOrNull { it.outboxId == entry.outboxId } ?: return
        val now = System.currentTimeMillis()
        // shouldBurnAttempt (v1.2.1 wiring): a forced attempt inside
        // the backoff window does not burn an attempt.
        val burn = OutboxPolicy.shouldBurnAttempt(
            forced, entry.nextRetryAt, now, current.attempts
        )
        val attempts = if (burn) current.attempts + 1 else current.attempts
        db.outboxDao().upsert(
            current.copy(
                attempts = attempts,
                nextRetryAt = when {
                    OutboxPolicy.isParked(attempts) ->
                        OutboxPolicy.parkedNextRetryAt(now)
                    burn -> now + OutboxPolicy.backoffMs(attempts)
                    else -> minOf(current.nextRetryAt, entry.nextRetryAt)
                },
                lastError = "EXCEPTION:${e.javaClass.simpleName}:${e.message} " +
                    "attempt=$attempts ts=$now " +
                    "diag=${p2pEngine.telemetry.value.lastSendDiagnostic.takeLast(160)}"
            )
        )
    }

    /** Returns null when delivered, else the failure reason code. */
    private suspend fun retryOutboxEntry(entry: OutboxEntity, forced: Boolean = false): String? {
        val peer = db.peerDao().getPeer(entry.peerNodeId)
        if (peer == null) {
            // Build peer from contact-request row if present (reset /
            // contact-only peer), else drop the orphan row.
            val req = db.contactRequestDao().getRequestByPeer(entry.peerNodeId)
            if (req == null) {
                db.outboxDao().delete(entry.outboxId)
                return null
            }
            val (host, port) = contactEndpoint(req)
            val built = upsertPeerFromContact(
                req.peerNodeId, req.displayName, host, port,
                req.onionAddress, req.publicBundle
            )
            return retryOutboxEntryForPeer(entry, built, forced)
        }
        return retryOutboxEntryForPeer(entry, peer, forced)
    }

    /** Returns null when delivered, else the failure reason code. */
    private suspend fun retryOutboxEntryForPeer(
        entry: OutboxEntity, peer: PeerEntity, forced: Boolean
    ): String? {
        var contactRequestId: String? = null
        val attemptStartMs = System.currentTimeMillis()
        // Honest attempts (v1.1.9): a real network attempt always
        // burns an attempt; pre-network failures (NO_KEYS / SESSION /
        // SIGN_FAILED) and breaker skips never do.
        var networkAttempted = false
        val delivered = when (entry.frameType) {
            "SECURE" -> {
                networkAttempted = true
                deliverEnvelope(
                peer, entry.payload, entry.messageId,
                    queueOnFailure = true, existingOutboxId = entry.outboxId
                )
            }
            "SECURE_PENDING" -> {
                val payload = runCatching { JSONObject(entry.payload) }.getOrNull()
                if (payload == null) {
                    db.outboxDao().delete(entry.outboxId)
                    true
                } else if (PeerPublicKeys.decode(peer.publicBundle) == null ||
                    sessionManager == null
                ) {
                    setQueuedReason(
                        peer.nodeId,
                        if (sessionManager == null) "SESSION" else "NO_KEYS"
                    )
                    false
                } else {
                    networkAttempted = true
                    db.outboxDao().delete(entry.outboxId)
                    sendSecurePayload(peer, payload, entry.messageId)
                }
            }
            "CONTACT_REQ", "CONTACT_ACCEPT", "CONTACT_DECLINE" -> {
                // Rebuild a FRESH payload on every retry (current
                // name/bio/listen port/bundle), preserving requestId:
                // a stale payload advertised dead ports forever.
                contactRequestId = runCatching {
                    JSONObject(entry.payload).optString("requestId")
                }.getOrNull()?.takeIf { it.isNotBlank() }
                val me = db.identityDao().getIdentity()
                val freshPayload = if (me != null && contactRequestId != null) {
                    contactPayload(me, contactRequestId, entry.peerNodeId)
                } else {
                    entry.payload
                }
                if (freshPayload != entry.payload) {
                    db.outboxDao().getForPeer(entry.peerNodeId)
                        .firstOrNull { it.outboxId == entry.outboxId }
                        ?.let { db.outboxDao().upsert(it.copy(payload = freshPayload)) }
                }
                val frame = p2pEngine.signFrame(
                    entry.frameType, freshPayload.toByteArray(Charsets.UTF_8)
                )
                if (frame == null) {
                    db.outboxDao().getForPeer(entry.peerNodeId)
                        .firstOrNull { it.outboxId == entry.outboxId }
                        ?.let {
                            db.outboxDao().upsert(
                                it.copy(
                                    lastError = "SIGN_FAILED ts=${System.currentTimeMillis()}"
                                )
                            )
                        }
                    false
                } else {
                    networkAttempted = true
                    notePeerAttempt(peer.nodeId)
                    val settings = settingsRepository.settingsFlow.first()
                    val host = if (settings.torParanoidMode) peer.onionAddress else peer.ipAddress
                    p2pEngine.sendToPeerBestEffort(
                        peer.nodeId, host, peer.port, frame,
                        settings.torSocksBridge, settings.torParanoidMode
                    ) != null
                }
            }
            "CALL_SIGNAL" -> {
                if (System.currentTimeMillis() - entry.createdAt > CALL_SIGNAL_TTL_MS) {
                    db.outboxDao().delete(entry.outboxId)
                    true
                } else {
                    networkAttempted = true
                    deliverEnvelope(
                        peer, entry.payload, null,
                        queueOnFailure = true, existingOutboxId = entry.outboxId
                    )
                }
            }
            else -> true
        }
        if (delivered) {
            // ACK proves they verified us: bundle-known from now on.
            notePeerHoldsOurBundle(entry.peerNodeId)
            db.outboxDao().delete(entry.outboxId)
            markPeerOnline(entry.peerNodeId)
            if (entry.messageId != null) {
                db.messageDao().updateDeliveryStatus(entry.messageId, "SENT")
            }
            if (db.outboxDao().getForPeer(entry.peerNodeId).isEmpty()) {
                setQueuedReason(entry.peerNodeId, null)
            }
            return null
        }
        val current = db.outboxDao().getForPeer(entry.peerNodeId)
            .firstOrNull { it.outboxId == entry.outboxId }
        // Actual NACK reason wins over any generic guess.
        val nackReason = contactRequestId?.let {
            p2pEngine.lastNackReasonFor("CONTACT:$it")
        } ?: if (entry.frameType == "SECURE" || entry.frameType == "CALL_SIGNAL") {
            p2pEngine.lastNackReasonFor(
                "SEC:" + QuantumCryptoEngine.sha256Hex(entry.payload).take(16)
            )
        } else {
            null
        }
        // They lost/never had our bundle: the fresh payload on
        // the next retry re-includes bundle+bundleSig.
        forgetBundleKnownOnNack(entry.peerNodeId, nackReason)
        val baseReason = when {
            nackReason != null -> "NACK:$nackReason"
            current?.lastError?.startsWith("SIGN_FAILED") == true -> "SIGN_FAILED"
            entry.frameType == "SECURE_PENDING" ->
                _queuedReasons.value[entry.peerNodeId] ?: "NO_KEYS"
            _queuedReasons.value[entry.peerNodeId] != null ->
                _queuedReasons.value[entry.peerNodeId]!!
            peer.isOnline ||
                PresencePolicy.isOnline(peer.lastSeenAt, System.currentTimeMillis()) ->
                "NO_ROUTE"
            else -> "OFFLINE"
        }
        if (current != null) {
            val now = System.currentTimeMillis()
            // shouldBurnAttempt (v1.2.1 wiring): sighting/manual
            // forces inside the backoff window must not burn attempts
            // (burning parked live entries); parked entries still burn.
            val burn = networkAttempted && baseReason != "SIGN_FAILED" &&
                OutboxPolicy.shouldBurnAttempt(
                    forced, entry.nextRetryAt, attemptStartMs, current.attempts
                )
            val attempts = if (burn) current.attempts + 1 else current.attempts
            val parked = OutboxPolicy.isParked(attempts)
            db.outboxDao().upsert(
                current.copy(
                    attempts = attempts,
                    // Parked FAILED still timer-retries at cap interval.
                    nextRetryAt = if (parked) {
                        OutboxPolicy.parkedNextRetryAt(now)
                    } else if (burn) {
                        now + OutboxPolicy.backoffMs(attempts)
                    } else {
                        // No burn: keep the earlier of the row's current
                        // schedule and the entry snapshot (never push
                        // a retry later without an attempt).
                        minOf(current.nextRetryAt, entry.nextRetryAt)
                    },
                    // ALWAYS refresh lastError with attempt, timestamp
                    // and the diagnostic tail (v1.1.7: owner saw a
                    // blank/stale error after 34 attempts).
                    lastError = "$baseReason attempt=$attempts ts=$now " +
                        "diag=${p2pEngine.telemetry.value.lastSendDiagnostic.takeLast(160)}"
                )
            )
            if (parked && entry.messageId != null) {
                db.messageDao().updateDeliveryStatus(entry.messageId, "FAILED")
                setQueuedReason(entry.peerNodeId, "NO_ROUTE")
            }
        }
        return baseReason
    }

    suspend fun markChatRead(chatId: String) = sendReadReceipts(chatId)

    fun observeMessageReads(
        chatId: String
    ): kotlinx.coroutines.flow.Flow<List<MessageReadEntity>> =
        db.messageReadDao().observeForChat(chatId)

    /**
     * Receipt resend dedup by messageId (v1.2.1): true only when no
     * receipt for scope|messageId|status was sent in the last 60s.
     * A lost receipt is already queued in the outbox for retry, so
     * re-sending on every duplicate/foreground only floods. Scope
     * is the peer nodeId (direct) or chatId (group fanout).
     */
    private fun claimReceipt(scopeKey: String, messageId: String, status: String): Boolean {
        val now = System.currentTimeMillis()
        val key = "${NodeIdPolicy.canonical(scopeKey) ?: scopeKey}|$messageId|$status"
        val last = lastReceiptSentMs[key] ?: 0L
        if (now - last < RECEIPT_DEDUP_WINDOW_MS) return false
        lastReceiptSentMs[key] = now
        if (lastReceiptSentMs.size > 1024) {
            lastReceiptSentMs.entries.removeIf {
                now - it.value >= RECEIPT_DEDUP_WINDOW_MS
            }
        }
        return true
    }

    /** Media pic/video/audio viewed/played time receipt. */
    suspend fun markMediaViewed(message: MessageEntity) {
        val now = System.currentTimeMillis()
        db.messageDao().markViewedAt(message.messageId, now)
        val settings = settingsRepository.settingsFlow.first()
        if (!settings.shareReadReceipts || message.isFromMe) return
        val chat = db.chatDao().getChat(message.chatId) ?: return
        if (!claimReceipt(
                chat.peerNodeId ?: chat.chatId, message.messageId, "VIEWED"
            )
        ) {
            return
        }
        val payload = JSONObject().put("kind", "receipt")
            .put("messageId", message.messageId).put("status", "VIEWED")
            .put("viewedAt", now).put("readAt", now)
        when (chat.type) {
            ChatType.DIRECT, ChatType.SECRET -> {
                chat.peerNodeId?.let { db.peerDao().getPeer(it) }
                    ?.let { sendSecurePayload(it, payload) }
            }
            ChatType.GROUP, ChatType.CHANNEL -> fanOutMessageOp(chat, payload)
            ChatType.VAULT -> Unit
        }
    }

    private suspend fun sendReadReceipts(chatId: String) {
        val settings = settingsRepository.settingsFlow.first()
        // Reciprocity: if we do not share read receipts, we neither
        // send them nor surface peer read times in the UI.
        if (!settings.shareReadReceipts) return
        val chat = db.chatDao().getChat(chatId) ?: return
        if (chat.type == ChatType.VAULT) return
        val now = System.currentTimeMillis()
        val unread = db.messageDao().getMessagesForChatOnce(chatId)
            .filter { !it.isFromMe && it.readAt == 0L }
            .takeLast(50)
        for (msg in unread) {
            db.messageDao().markReadAt(msg.messageId, now)
            if (!claimReceipt(
                    chat.peerNodeId ?: chat.chatId, msg.messageId, "READ"
                )
            ) {
                continue
            }
            val payload = JSONObject().put("kind", "receipt")
                .put("messageId", msg.messageId).put("status", "READ")
                .put("readAt", now)
            when (chat.type) {
                ChatType.DIRECT, ChatType.SECRET -> {
                    chat.peerNodeId?.let { db.peerDao().getPeer(it) }
                        ?.let { sendSecurePayload(it, payload) }
                }
                ChatType.GROUP, ChatType.CHANNEL ->
                    fanOutMessageOp(chat, payload)
                ChatType.VAULT -> Unit
            }
        }
    }

    // ---------- incoming events ----------

    private fun observeP2pEvents() {
        scope.launch {
            // Collector restart loop: it must never die permanently.
            while (isActive) {
                try {
                    p2pEngine.events.collect { event ->
                        if (event is IncomingP2pEvent.PeerDiscovered) {
                            // Presence conflated/separate: a burst of
                            // HELLOs never stalls CONTACT/SECURE handling.
                            scope.launch {
                                runCatching { handleEvent(event) }
                                    .onFailure { e ->
                                        android.util.Log.w(
                                            "AetherRepo", "presence handle failed: ${e.message}"
                                        )
                                    }
                            }
                        } else {
                            runCatching { handleEvent(event) }
                                .onFailure { e ->
                                    android.util.Log.w(
                                        "AetherRepo", "event handle failed: ${e.message}"
                                    )
                                }
                        }
                    }
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    android.util.Log.w("AetherRepo", "event collector died, restarting: ${e.message}")
                    p2pEngine.recordSendDiagnostic("event collector restarted: ${e.message}")
                    delay(1_000)
                }
            }
        }
    }

    /**
     * Contact frames via engine callback: persist first, ACK after.
     * Returns false only on persist failure. A duplicate CONTACT
     * (same peer+type+requestId) within 60s of a successfully
     * handled one is ACK-only (v1.2.1): no ACCEPT/DECLINE resend
     * race, no outbox force, no re-notify — the first handling
     * already persisted and replied. The timestamp is recorded
     * only on success, so a failed first handling stays retryable.
     */
    private suspend fun handleContactEvent(event: IncomingP2pEvent): Boolean {
        val contactPeerId = when (event) {
            is IncomingP2pEvent.ContactRequestReceived -> event.senderNodeId
            is IncomingP2pEvent.ContactRequestAccepted -> event.peerNodeId
            is IncomingP2pEvent.ContactRequestDeclined -> event.peerNodeId
            else -> null
        }
        val contactType = when (event) {
            is IncomingP2pEvent.ContactRequestReceived -> "CONTACT_REQ"
            is IncomingP2pEvent.ContactRequestAccepted -> "CONTACT_ACCEPT"
            is IncomingP2pEvent.ContactRequestDeclined -> "CONTACT_DECLINE"
            else -> null
        }
        val contactRequestId = when (event) {
            is IncomingP2pEvent.ContactRequestReceived -> event.requestId
            is IncomingP2pEvent.ContactRequestAccepted -> event.requestId
            is IncomingP2pEvent.ContactRequestDeclined -> event.requestId
            else -> null
        }
        val dedupKey = if (contactPeerId != null && contactType != null &&
            contactRequestId != null
        ) {
            "${canonKey(contactPeerId)}|$contactType|$contactRequestId"
        } else {
            null
        }
        if (dedupKey != null) {
            val lastHandled = lastContactHandledMs[dedupKey] ?: 0L
            if (System.currentTimeMillis() - lastHandled <
                CONTACT_DEDUP_WINDOW_MS
            ) {
                p2pEngine.recordSendDiagnostic(
                    "duplicate $contactType peer=" +
                        "${canonKey(contactPeerId!!).take(8)} within 60s; ACK only"
                )
                return true
            }
            // NOTE: no bundle-known note on CONTACT receipt — it
            // proves we hold THEIR bundle, not that they hold ours.
            // ACCEPTED status transitions note it in the handlers.
        }
        val handled = runCatching {
            when (event) {
                is IncomingP2pEvent.ContactRequestReceived -> {
                    val existingPeer = db.peerDao().getPeer(event.senderNodeId)
                    val keyChanged = existingPeer != null &&
                        existingPeer.publicBundle.isNotBlank() &&
                        existingPeer.publicBundle != event.publicBundle
                    if (keyChanged) {
                        // Surface, never silent-drop: pending request is
                        // the user-confirmed path to accept the new key.
                        _keyChangeWarning.value =
                            "Key changed for ${existingPeer.displayName}: " +
                                "review the pending contact request before accepting."
                        p2pEngine.recordSendDiagnostic(
                            "KEY_CHANGED peer=${event.senderNodeId.take(8)} surfaced"
                        )
                    }
                    val existingReq = db.contactRequestDao()
                        .getRequestByPeer(event.senderNodeId)
                    val now = System.currentTimeMillis()
                    when {
                        existingReq?.status == ContactRequestStatus.ACCEPTED -> {
                            // Never downgrade ACCEPTED (either direction):
                            // duplicate REQ after accept resends ACCEPT
                            // for the incoming requestId.
                            val (host, port) = contactEventEndpoint(
                                event.ipAddress, event.port,
                                event.publicIp, event.publicPort, event.listenPort
                            )
                            val peer = upsertPeerFromContact(
                                event.senderNodeId, event.displayName,
                                host, port,
                                event.onionAddress, event.publicBundle
                            )
                            ensureDirectChat(peer)
                            scope.launch {
                                deleteQueuedContactRows(
                                    event.senderNodeId, "CONTACT_REQ", "CONTACT_DECLINE"
                                )
                                sendContactFrame(peer, "CONTACT_ACCEPT", event.requestId)
                                retryOutbox(forcePeerNodeId = event.senderNodeId)
                            }
                        }
                        existingReq?.status == ContactRequestStatus.PENDING &&
                            existingReq.direction == ContactRequestDirection.OUTGOING -> {
                            // Mutual add: we already asked them, now they
                            // ask us — auto-accept both sides instead of
                            // overwriting our outgoing row with a pending
                            // incoming one neither side can resolve.
                            updateRequestStatus(
                                event.senderNodeId, ContactRequestStatus.ACCEPTED, now
                            )
                            if (event.publicBundle.isNotBlank()) {
                                noteKnownBundle(event.senderNodeId, event.publicBundle)
                            }
                            val (host, port) = contactEventEndpoint(
                                event.ipAddress, event.port,
                                event.publicIp, event.publicPort, event.listenPort
                            )
                            val peer = upsertPeerFromContact(
                                event.senderNodeId, event.displayName,
                                host, port,
                                event.onionAddress, event.publicBundle
                            )
                            ensureDirectChat(peer)
                            p2pEngine.recordSendDiagnostic(
                                "mutual contact auto-accepted peer=${event.senderNodeId}"
                            )
                            scope.launch {
                                sendContactFrame(peer, "CONTACT_ACCEPT", event.requestId)
                                retryOutbox(forcePeerNodeId = event.senderNodeId)
                            }
                        }
                        existingReq?.status == ContactRequestStatus.DECLINED &&
                            existingReq.direction == ContactRequestDirection.INCOMING &&
                            existingReq.requestId == event.requestId -> {
                            val (host, port) = contactEventEndpoint(
                                event.ipAddress, event.port,
                                event.publicIp, event.publicPort, event.listenPort
                            )
                            val peer = existingPeer ?: upsertPeerFromContact(
                                event.senderNodeId, event.displayName,
                                host, port,
                                event.onionAddress, event.publicBundle
                            )
                            scope.launch {
                                sendContactFrame(peer, "CONTACT_DECLINE", event.requestId)
                            }
                        }
                        existingReq?.status == ContactRequestStatus.DECLINED &&
                            existingReq.direction == ContactRequestDirection.INCOMING -> {
                            // Fresh requestId after a decline = a NEW
                            // request: surface + notify, never auto-decline
                            // forever (peer could never re-ask).
                            val nowD = System.currentTimeMillis()
                            upsertRequestRow(
                                ContactRequestEntity(
                                    requestId = event.requestId,
                                    peerNodeId = event.senderNodeId,
                                    displayName = event.displayName, bio = event.bio,
                                    ipAddress = event.ipAddress, port = event.port,
                                    publicIp = event.publicIp, publicPort = event.publicPort,
                                    onionAddress = event.onionAddress, publicKeyHex = "",
                                    publicBundle = event.publicBundle,
                                    direction = ContactRequestDirection.INCOMING,
                                    status = ContactRequestStatus.PENDING,
                                    listenPort = event.listenPort,
                                    createdAt = nowD, updatedAt = nowD
                                )
                            )
                            db.contactRequestDao()
                                .deleteOtherRequestsForPeer(event.senderNodeId, event.requestId)
                            if (event.publicBundle.isNotBlank()) {
                                noteKnownBundle(event.senderNodeId, event.publicBundle)
                            }
                            notifyContactRequestSafely(
                                event.requestId, event.senderNodeId, event.displayName, event.bio
                            )
                        }
                        else -> {
                            val row = ContactRequestEntity(
                                requestId = event.requestId,
                                peerNodeId = event.senderNodeId,
                                displayName = event.displayName,
                                bio = event.bio,
                                ipAddress = event.ipAddress,
                                port = event.port,
                                publicIp = event.publicIp,
                                publicPort = event.publicPort,
                                onionAddress = event.onionAddress,
                                publicKeyHex = "",
                                publicBundle = event.publicBundle,
                                direction = ContactRequestDirection.INCOMING,
                                status = ContactRequestStatus.PENDING,
                                listenPort = event.listenPort,
                                createdAt = existingReq?.createdAt ?: now,
                                updatedAt = now
                            )
                            upsertRequestRow(row)
                            // Unique peerNodeId: merge duplicates away.
                            db.contactRequestDao()
                                .deleteOtherRequestsForPeer(event.senderNodeId, event.requestId)
                            if (event.publicBundle.isNotBlank()) {
                                noteKnownBundle(event.senderNodeId, event.publicBundle)
                            }
                            // Repost on every duplicate PENDING arrival.
                            // Notification failure must not fail the
                            // persist (that NACK-looped the sender).
                            notifyContactRequestSafely(
                                event.requestId, event.senderNodeId,
                                event.displayName, event.bio
                            )
                        }
                    }
                    true
                }
                is IncomingP2pEvent.ContactRequestAccepted -> {
                    val existingReq = db.contactRequestDao()
                        .getRequestByPeer(event.peerNodeId)
                    val existingPeer = db.peerDao().getPeer(event.peerNodeId)
                    // One-sided accept (v1.1.9): any requestId applies
                    // for OUTGOING PENDING/ACCEPTED or peer-row-no-row.
                    if (!ContactPolicy.acceptApplies(
                            existingReq?.direction?.name, existingReq?.status?.name,
                            hasPeerRow = existingPeer != null
                        )
                    ) {
                        p2pEngine.recordSendDiagnostic(
                            "CONTACT_ACCEPT ignored peer=${event.peerNodeId} " +
                                "direction=${existingReq?.direction} " +
                                "status=${existingReq?.status} hasPeer=${existingPeer != null}; NACK"
                        )
                        // Ignored accept returns false -> engine NACKs,
                        // sender keeps the row instead of believing a
                        // delivery that never applied.
                        return@runCatching false
                    }
                    val now = System.currentTimeMillis()
                    if (existingReq == null) {
                        upsertRequestRow(
                            ContactRequestEntity(
                                requestId = event.requestId,
                                peerNodeId = event.peerNodeId,
                                displayName = event.displayName, bio = "",
                                ipAddress = event.ipAddress, port = event.port,
                                publicIp = event.publicIp, publicPort = event.publicPort,
                                onionAddress = event.onionAddress, publicKeyHex = "",
                                publicBundle = event.publicBundle,
                                direction = ContactRequestDirection.OUTGOING,
                                status = ContactRequestStatus.ACCEPTED,
                                listenPort = event.listenPort,
                                createdAt = now, updatedAt = now
                            )
                        )
                    } else if (existingReq.status != ContactRequestStatus.ACCEPTED) {
                        updateRequestStatus(
                            event.peerNodeId, ContactRequestStatus.ACCEPTED, now
                        )
                    }
                    val (host, port) = contactEventEndpoint(
                        event.ipAddress, event.port,
                        event.publicIp, event.publicPort, event.listenPort
                    )
                    val peer = upsertPeerFromContact(
                        event.peerNodeId, event.displayName,
                        host, port,
                        event.onionAddress, event.publicBundle
                    )
                    ensureDirectChat(peer)
                    // Accept receipt deletes queued REQ/DECLINE, then
                    // flushes this peer's outbox (queued SECURE goes now).
                    scope.launch {
                        deleteQueuedContactRows(
                            event.peerNodeId, "CONTACT_REQ", "CONTACT_DECLINE"
                        )
                        retryOutbox(forcePeerNodeId = event.peerNodeId)
                    }
                    true
                }
                is IncomingP2pEvent.ContactRequestDeclined -> {
                    val existingReq = db.contactRequestDao()
                        .getRequestByPeer(event.peerNodeId)
                    if (!ContactPolicy.declineApplies(
                            existingReq?.direction?.name, existingReq?.status?.name,
                            existingReq?.requestId, event.requestId
                        )
                    ) {
                        p2pEngine.recordSendDiagnostic(
                            "CONTACT_DECLINE ignored peer=${event.peerNodeId} " +
                                "no matching outgoing PENDING requestId"
                        )
                        return@runCatching true
                    }
                    if (existingReq?.status != ContactRequestStatus.ACCEPTED) {
                        updateRequestStatus(
                            event.peerNodeId, ContactRequestStatus.DECLINED,
                            System.currentTimeMillis()
                        )
                    }
                    true
                }
                else -> true
            }
        }.getOrElse { e ->
            android.util.Log.w("AetherRepo", "contact persist failed: ${e.message}")
            false
        }
        if (handled && dedupKey != null) {
            val now = System.currentTimeMillis()
            lastContactHandledMs[dedupKey] = now
            if (lastContactHandledMs.size > 512) {
                lastContactHandledMs.entries.removeIf {
                    now - it.value >= CONTACT_DEDUP_WINDOW_MS
                }
            }
        }
        return handled
    }

    private suspend fun handleEvent(event: IncomingP2pEvent) {
        when (event) {
            is IncomingP2pEvent.PeerDiscovered -> {
                // Engine-verified bundle (frame signature + nodeId
                // binding checked in verifyFrame).
                noteKnownBundle(event.nodeId, event.publicBundle)
                val existing = db.peerDao().getPeer(event.nodeId)
                if (existing != null) {
                    // TCP ephemeral port never persisted; LAN row uses
                    // listenPort; TCP non-LAN keeps the known pair.
                    // rowPort 0 / poison shape = no usable pair from
                    // this sighting: keep the existing pair atomically
                    // instead of persisting ip:0 or publicIp:42420.
                    val computedRowPort = TcpEndpointPolicy.rowPort(
                        event.ipAddress, event.port, event.listenPort,
                        event.viaTcp, knownPort = existing.port
                    )
                    val keepExistingPair = (event.viaTcp && !event.isLan) ||
                        computedRowPort <= 0 ||
                        EndpointPolicy.isPoisonPublicPair(
                            event.ipAddress, computedRowPort
                        )
                    val rowIp = if (keepExistingPair) existing.ipAddress else event.ipAddress
                    val rowPort = if (keepExistingPair) existing.port else computedRowPort
                    val endpointChanged = existing.ipAddress != rowIp ||
                        existing.port != rowPort
                    val wasOffline = !PresencePolicy.isOnline(
                        existing.lastSeenAt, System.currentTimeMillis()
                    )
                    val now = System.currentTimeMillis()
                    // Verified bundle updates the DB row (v1.2.1):
                    // previously a non-blank stored bundle was never
                    // replaced, so a rotated X25519/ML-KEM bundle
                    // (same Ed25519/nodeId) stayed stale forever and
                    // SECURE NACKed KEY_CHANGED against it. A change
                    // is surfaced, never silent.
                    val bundleChanged = event.publicBundle.isNotBlank() &&
                        existing.publicBundle.isNotBlank() &&
                        existing.publicBundle != event.publicBundle
                    val bundleFilled = existing.publicBundle.isBlank() &&
                        event.publicBundle.isNotBlank()
                    if (bundleChanged) {
                        _keyChangeWarning.value =
                            "Key changed for ${existing.displayName}: " +
                                "verified bundle updated from peer sighting; " +
                                "re-verify the safety number."
                        p2pEngine.recordSendDiagnostic(
                            "KEY_CHANGED peer=${event.nodeId.take(8)} " +
                                "verified bundle updated in DB (sighting)"
                        )
                    }
                    val lastWrite =
                        lastDiscoveryWriteMs[canonKey(event.nodeId)] ?: 0L
                    if (endpointChanged || wasOffline || !existing.isOnline ||
                        bundleChanged || bundleFilled ||
                        now - lastWrite >= 30_000L
                    ) {
                        lastDiscoveryWriteMs[canonKey(event.nodeId)] = now
                        val updated = existing.copy(
                            displayName = if (existing.displayName.isBlank()) {
                                event.displayName
                            } else {
                                existing.displayName
                            },
                            ipAddress = rowIp,
                            port = rowPort,
                            onionAddress = event.onionAddress
                                .takeIf { it.endsWith(".onion") }
                                ?: existing.onionAddress,
                            publicBundle = event.publicBundle
                                .ifBlank { existing.publicBundle },
                            publicKeyHex = PeerPublicKeys
                                .decode(event.publicBundle)
                                ?.ed25519Public?.toHex()
                                ?: existing.publicKeyHex,
                            isOnline = true,
                            lastSeenAt = now
                        )
                        upsertPeerRow(updated)
                        registerPeerCandidate(updated)
                        if (bundleChanged || bundleFilled) {
                            // Keep the contact-request row bundle in
                            // sync too (updatedAt preserved: it drives
                            // resend throttles).
                            db.contactRequestDao()
                                .getRequestByPeer(event.nodeId)
                                ?.takeIf {
                                    it.publicBundle != event.publicBundle
                                }
                                ?.let { req ->
                                    upsertRequestRow(
                                        req.copy(
                                            publicBundle = event.publicBundle
                                        )
                                    )
                                }
                        }
                    }
                    scope.launch {
                        val req = db.contactRequestDao().getRequestByPeer(event.nodeId)
                        if (req != null &&
                            req.direction == ContactRequestDirection.OUTGOING &&
                            req.status == ContactRequestStatus.PENDING &&
                            now - req.updatedAt > 60_000L
                        ) {
                            val peer = db.peerDao().getPeer(event.nodeId)
                            if (peer != null) {
                                // v1.1.9: never rotate requestId on
                                // resend — rotation stranded accepts
                                // addressed to the previous id.
                                upsertRequestRow(
                                    req.copy(updatedAt = now)
                                )
                                sendContactFrame(peer, "CONTACT_REQ", req.requestId)
                            }
                        }
                        // Stale ACCEPTED: peer may have lost our accept
                        // (reinstall/decline race); re-introduce with a
                        // CONTACT_REQ they can auto-accept, throttled.
                        if (req != null && req.status == ContactRequestStatus.ACCEPTED &&
                            now - req.updatedAt > 24L * 60 * 60 * 1000 &&
                            db.outboxDao().getForPeer(event.nodeId).isNotEmpty()
                        ) {
                            val peer = db.peerDao().getPeer(event.nodeId)
                            if (peer != null) {
                                upsertRequestRow(
                                    req.copy(updatedAt = now)
                                )
                                sendContactFrame(peer, "CONTACT_REQ", req.requestId)
                            }
                        }
                        // Sighting-force (v1.2.1 flood discipline):
                        // only offline->online or endpoint change,
                        // >=15s since the last attempt (gate inside
                        // retryOutbox). A steady-state HELLO with a
                        // non-empty outbox no longer forces — the
                        // timer/manual floors own that retry.
                        if (wasOffline || endpointChanged) {
                            retryOutbox(
                                forcePeerNodeId = event.nodeId,
                                kind = ForceKind.SIGHTING,
                                sightingOfflineToOnline = wasOffline,
                                sightingEndpointChanged = endpointChanged
                            )
                        }
                    }
                } else if (event.publicBundle.isNotBlank()) {
                    // No peer row yet: still persist the verified
                    // bundle into a contact-request row if one
                    // exists (key-change surfaced), instead of
                    // keeping it only in memory. No row is created
                    // for a stranger HELLO.
                    db.contactRequestDao().getRequestByPeer(event.nodeId)
                        ?.takeIf { it.publicBundle != event.publicBundle }
                        ?.let { req ->
                            if (req.publicBundle.isNotBlank()) {
                                _keyChangeWarning.value =
                                    "Key changed for ${req.displayName}: " +
                                        "verified bundle updated from peer " +
                                        "sighting; re-verify the safety number."
                                p2pEngine.recordSendDiagnostic(
                                    "KEY_CHANGED peer=${event.nodeId.take(8)} " +
                                        "verified bundle updated in DB (sighting)"
                                )
                            }
                            upsertRequestRow(
                                req.copy(publicBundle = event.publicBundle)
                            )
                        }
                }
            }
            is IncomingP2pEvent.ContactRequestReceived,
            is IncomingP2pEvent.ContactRequestAccepted,
            is IncomingP2pEvent.ContactRequestDeclined -> {
                handleContactEvent(event)
            }
            is IncomingP2pEvent.SecureFrameReceived -> { handleSecureFrame(event) }
            is IncomingP2pEvent.MeshPacketReceived -> {
                AetherMeshVpnService.onInboundSealedPacket(event.senderNodeId, event.sealedBytes)
            }
        }
    }

    private suspend fun upsertPeerFromContact(
        nodeId: String,
        displayName: String,
        ipAddress: String,
        port: Int,
        onionAddress: String,
        publicBundle: String
    ): PeerEntity {
        val existing = db.peerDao().getPeer(nodeId)
        if (publicBundle.isNotBlank()) noteKnownBundle(nodeId, publicBundle)
        // v1.1.7: reject the poison pair (usable public IP + listen
        // port) outright. A good existing pair (LAN or mapped public)
        // is kept atomically; with no good pair the row stores the IP
        // with unknown port 0 so DHT/LAN learning can fill it — never
        // publicIp:42420 as a send primary again.
        val existingPairGood = existing != null &&
            existing.ipAddress.isNotBlank() && existing.port > 0 &&
            !EndpointPolicy.isPoisonPublicPair(existing.ipAddress, existing.port)
        val incomingPoison = EndpointPolicy.isPoisonPublicPair(ipAddress, port)
        val incomingUsable = ipAddress.isNotBlank() && port > 0 && !incomingPoison
        val (rowIp, rowPort) = when {
            incomingUsable -> ipAddress to port
            existingPairGood -> existing!!.ipAddress to existing.port
            ipAddress.isNotBlank() && EndpointPolicy.isUsableLanIp(ipAddress) ->
                ipAddress to EndpointPolicy.LISTEN_PORT
            ipAddress.isNotBlank() -> ipAddress to 0
            existing != null -> existing.ipAddress to existing.port
            else -> "" to 0
        }
        if (incomingPoison) {
            p2pEngine.recordSendDiagnostic(
                "rejected poison endpoint peer=$nodeId $ipAddress:$port " +
                    "kept=$rowIp:$rowPort"
            )
        }
        val peer = PeerEntity(
            nodeId = nodeId,
            displayName = displayName.ifBlank { existing?.displayName ?: "Peer ${nodeId.take(6)}" },
            onionAddress = onionAddress.takeIf { it.endsWith(".onion") } ?: existing?.onionAddress ?: "",
            ipAddress = rowIp,
            port = rowPort,
            meshVirtualIp = MeshAddressing.virtualIpForNode(nodeId),
            publicKeyHex = PeerPublicKeys.decode(publicBundle)?.ed25519Public?.toHex()
                ?: existing?.publicKeyHex ?: "",
            latencyMs = existing?.latencyMs ?: 0,
            isOnline = true,
            isVerified = existing?.isVerified ?: false,
            hopCount = 1,
            lastSeenAt = System.currentTimeMillis(),
            avatarColorHex = existing?.avatarColorHex ?: avatarColorFor(nodeId),
            publicBundle = publicBundle.ifBlank { existing?.publicBundle ?: "" },
            blocked = existing?.blocked ?: false,
            username = existing?.username ?: "",
            bio = existing?.bio ?: "",
            profilePhotoUri = existing?.profilePhotoUri ?: ""
        )
        upsertPeerRow(peer)
        registerPeerCandidate(peer)
        return peer
    }

    private fun avatarColorFor(nodeId: String): Long {
        val palette = listOf(
            0xFF2C6BED, 0xFF00A884, 0xFF7C4DFF, 0xFFE65100,
            0xFF00838F, 0xFFAD1457, 0xFF4527A0, 0xFF2E7D32
        )
        return palette[(nodeId.hashCode() and 0x7FFFFFFF) % palette.size]
    }

    private fun directChatId(peerNodeId: String): String = "direct_${peerNodeId.take(16)}"

    private suspend fun ensureDirectChat(peer: PeerEntity): ChatEntity {
        val chatId = directChatId(peer.nodeId)
        val existing = db.chatDao().getChat(chatId)
        if (existing != null) return existing
        val chat = ChatEntity(
            chatId = chatId,
            title = peer.displayName,
            subtitle = "End-to-end encrypted",
            type = ChatType.DIRECT,
            peerNodeId = peer.nodeId,
            folder = ChatFolder.DIRECT,
            lastMessagePreview = "",
            lastMessageTime = System.currentTimeMillis(),
            unreadCount = 0,
            isPinned = false,
            isMuted = false,
            selfDestructSeconds = 0,
            chainHeadHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
            blockHeight = 0L,
            memberCount = 2,
            avatarColorHex = peer.avatarColorHex
        )
        db.chatDao().upsertChat(chat)
        return chat
    }

    /**
     * Returns true only when the envelope decrypted and was handled;
     * the engine ACKs after decrypt and NACKs on false (dedup marked
     * only on success, so retries stay possible).
     */
    private suspend fun handleSecureFrame(event: IncomingP2pEvent.SecureFrameReceived): Boolean {
        val keys = PeerPublicKeys.decode(event.senderPublicBundle) ?: return false
        if (IdentityCrypto.nodeIdFor(keys.ed25519Public) != event.senderNodeId) return false
        // They encrypted to our bundle: bundle-known from now on.
        notePeerHoldsOurBundle(event.senderNodeId)
        noteKnownBundle(event.senderNodeId, event.senderPublicBundle)
        val peer = db.peerDao().getPeer(event.senderNodeId)
        if (peer?.blocked == true) {
            p2pEngine.recordSendDiagnostic(
                "SECURE dropped: blocked peer=${event.senderNodeId.take(8)}"
            )
            return true // ACK-drop so a blocked sender does not retry-loop
        }
        // Only accept secure payloads from known contacts (or a pending
        // outgoing request we initiated). Unknown senders must go through
        // the contact-request flow first.
        val reqRow = db.contactRequestDao().getRequestByPeer(event.senderNodeId)
        val known = ContactPolicy.secureSenderKnown(
            peer != null, reqRow?.direction?.name, reqRow?.status?.name
        )
        if (!known) {
            // Unknown/unaccepted sender: NACK so the sender keeps the
            // message queued. Create a pending request ONLY when no
            // request row exists — never a synthetic secure- second
            // row beside a real INCOMING/DECLINED row (v1.1.9).
            if (reqRow != null) {
                p2pEngine.recordSendDiagnostic(
                    "SECURE held peer=${event.senderNodeId.take(8)} " +
                        "direction=${reqRow.direction} status=${reqRow.status}; NACK"
                )
                return false
            }
            val now = System.currentTimeMillis()
            val isLan = EndpointPolicy.isPrivateIp(event.remoteIp)
            upsertRequestRow(
                ContactRequestEntity(
                    requestId = "secure-${event.senderNodeId.take(24)}",
                    peerNodeId = event.senderNodeId,
                    displayName = "Peer ${event.senderNodeId.take(6)}",
                    bio = "",
                    ipAddress = event.remoteIp,
                    port = TcpEndpointPolicy.rowPort(
                        event.remoteIp, event.remotePort, event.listenPort, event.viaTcp
                    ),
                    publicIp = if (isLan || event.viaTcp) null else event.remoteIp,
                    publicPort = if (isLan || event.viaTcp) 0 else event.remotePort,
                    listenPort = event.listenPort,
                    onionAddress = "",
                    publicKeyHex = "",
                    publicBundle = event.senderPublicBundle,
                    direction = ContactRequestDirection.INCOMING,
                    status = ContactRequestStatus.PENDING,
                    createdAt = now,
                    updatedAt = now
                )
            )
            noteKnownBundle(event.senderNodeId, event.senderPublicBundle)
            notifyContactRequestSafely(
                "secure-${event.senderNodeId.take(24)}",
                event.senderNodeId, "Peer ${event.senderNodeId.take(6)}", ""
            )
            return false
        }
        if (peer != null && peer.publicBundle.isNotBlank() && peer.publicBundle != event.senderPublicBundle) {
            _keyChangeWarning.value =
                "Key changed for ${peer.displayName}: message held (NACK KEY_CHANGED) " +
                    "until you review the contact."
            p2pEngine.recordSendDiagnostic(
                "KEY_CHANGED secure peer=${event.senderNodeId.take(8)} NACK"
            )
            return false // NACK KEY_CHANGED, never overwrite silently
        }
        var reinitiateSession = false
        val plaintext: ByteArray? = sessionMutex.withLock {
            val mgr = sessionManager ?: return@withLock null
            val result = runCatching {
                mgr.decrypt(event.senderNodeId, keys, event.envelopeBase64)
            }
            val bytes = result.getOrElse { e ->
                // v1.1.7: replay / malformed / signature / unknown-
                // session failures do NOT count toward reset — a
                // retrying peer replays by design and forged frames
                // must not brick a healthy session. Genuine desync
                // (too-far-ahead, AEAD failure) still counts,
                // persisted across death.
                val row = db.ratchetSessionDao().getSession(event.senderNodeId)
                val countIt = DecryptFailurePolicy.shouldCount(
                    e.message, e is IllegalArgumentException
                )
                val failures = if (countIt) {
                    (row?.decryptFailures ?: 0) + 1
                } else {
                    row?.decryptFailures ?: 0
                }
                if (countIt) {
                    decryptTooFarFailures[event.senderNodeId] = failures
                    db.ratchetSessionDao().upsertSession(
                        RatchetSessionEntity(
                            peerNodeId = event.senderNodeId,
                            sessionStateJson = row?.sessionStateJson ?: "",
                            decryptFailures = failures
                        )
                    )
                }
                android.util.Log.w(
                    "AetherRepo",
                    "Decrypt failure #$failures counted=$countIt " +
                        "from ${event.senderNodeId.take(8)}: ${e.message}"
                )
                p2pEngine.recordSendDiagnostic(
                    "decrypt failure #$failures counted=$countIt " +
                        "peer=${event.senderNodeId} ${e.message}"
                )
                if (countIt && failures >= DECRYPT_TOO_FAR_RESET_THRESHOLD) {
                    decryptTooFarFailures.remove(event.senderNodeId)
                    mgr.resetSession(event.senderNodeId)
                    db.ratchetSessionDao().deleteSession(event.senderNodeId)
                    reinitiateSession = true
                }
                return@withLock null
            }
            decryptTooFarFailures.remove(event.senderNodeId)
            // Successful decrypt explicitly clears the failure counter.
            persistSession(event.senderNodeId, decryptFailures = 0)
            bytes
        }
        if (reinitiateSession) {
            // Reset ALWAYS re-initiates; build peer from request row if
            // no peer row exists. forceAdopt wins the tie-break.
            scope.launch {
                runCatching {
                    val target = peer ?: db.contactRequestDao()
                        .getRequestByPeer(event.senderNodeId)?.let { req ->
                            val (host, port) = contactEndpoint(req)
                            upsertPeerFromContact(
                                req.peerNodeId, req.displayName,
                                host, port,
                                req.onionAddress, req.publicBundle
                            )
                        } ?: upsertPeerFromContact(
                            event.senderNodeId, "Peer ${event.senderNodeId.take(6)}",
                            event.remoteIp,
                            TcpEndpointPolicy.rowPort(
                                event.remoteIp, event.remotePort,
                                event.listenPort, event.viaTcp
                            ),
                            "", event.senderPublicBundle
                        )
                    sendSecurePayload(
                        target,
                        JSONObject().put("kind", "session_reset"),
                        forceAdopt = true
                    )
                }.onFailure {
                    android.util.Log.w("AetherRepo", "Session re-initiation failed: ${it.message}")
                }
            }
        }
        if (plaintext == null) return false
        val payload = runCatching { JSONObject(String(plaintext, Charsets.UTF_8)) }.getOrNull()
            ?: return false
        scope.launch {
            runCatching {
                settingsRepository.addDataUsage(0L, event.envelopeBase64.length.toLong())
            }
        }
        val senderPeer = peer ?: upsertPeerFromContact(
            event.senderNodeId, "Peer ${event.senderNodeId.take(6)}",
            event.remoteIp,
            TcpEndpointPolicy.rowPort(
                event.remoteIp, event.remotePort, event.listenPort, event.viaTcp
            ),
            "", event.senderPublicBundle
        )
        if (peer != null) {
            // Authenticated source endpoint (remote IP + remote port as a
            // pair, LAN or public) is the freshest known route; a
            // poison/unknown pair never overwrites the stored pair.
            val computedPort = TcpEndpointPolicy.rowPort(
                event.remoteIp, event.remotePort, event.listenPort,
                event.viaTcp, knownPort = peer.port
            )
            val keepPair = (event.viaTcp &&
                !EndpointPolicy.isUsableLanIp(event.remoteIp)) ||
                computedPort <= 0 ||
                EndpointPolicy.isPoisonPublicPair(event.remoteIp, computedPort)
            upsertPeerRow(
                peer.copy(
                    isOnline = true,
                    lastSeenAt = System.currentTimeMillis(),
                    ipAddress = if (keepPair) peer.ipAddress else event.remoteIp,
                    port = if (keepPair) peer.port else computedPort
                )
            )
        }
        when (payload.optString("kind")) {
            "session_reset" -> {
                p2pEngine.recordSendDiagnostic(
                    "session_reset adopted peer=${event.senderNodeId.take(8)}"
                )
                scope.launch { retryOutbox(forcePeerNodeId = event.senderNodeId) }
            }
            "msg", "media", "poll", "sticker" -> handleIncomingMessage(senderPeer, payload)
            "receipt" -> {
                val messageId = payload.optString("messageId")
                val status = payload.optString("status")
                val now = System.currentTimeMillis()
                if (messageId.isNotBlank() &&
                    status in listOf("DELIVERED", "READ", "VIEWED")
                ) {
                    val deliveredAt = payload.optLong("deliveredAt", now)
                    val readAt = payload.optLong("readAt", now)
                    val viewedAt = payload.optLong("viewedAt", now)
                    when (status) {
                        "DELIVERED" ->
                            db.messageDao().markDeliveredAt(messageId, deliveredAt)
                        "READ" -> {
                            db.messageDao().markDeliveredAt(messageId, deliveredAt)
                            db.messageDao().markReadAt(messageId, readAt)
                        }
                        "VIEWED" -> {
                            db.messageDao().markReadAt(messageId, readAt)
                            db.messageDao().markViewedAt(messageId, viewedAt)
                        }
                    }
                    if (status != "DELIVERED") {
                        val existing = db.messageReadDao()
                            .getForMessage(messageId)
                            .firstOrNull { it.peerNodeId == senderPeer.nodeId }
                        db.messageReadDao().upsert(
                            MessageReadEntity(
                                messageId = messageId,
                                peerNodeId = senderPeer.nodeId,
                                readAt = existing?.readAt
                                    ?.takeIf { it > 0L } ?: readAt,
                                viewedAt = if (status == "VIEWED") viewedAt
                                else existing?.viewedAt ?: 0L
                            )
                        )
                    }
                    if (status != "VIEWED") {
                        db.messageDao().updateDeliveryStatus(messageId, status)
                    }
                    if (status == "DELIVERED" || status == "READ") {
                        db.outboxDao().deleteForMessage(messageId)
                    }
                }
            }
            "reaction" -> {
                val messageId = payload.optString("messageId")
                val emoji = payload.optString("emoji")
                val msg = db.messageDao().getMessage(messageId)
                if (msg != null && emoji.isNotBlank() &&
                    canActOnMessage(senderPeer, msg, payload)
                ) {
                    // Authenticated sender is the userKey; a claimed
                    // userKey in the payload is spoofable and ignored.
                    val userKey = senderPeer.nodeId.take(16)
                    val added = payload.optBoolean("added", true)
                    messageOpMutex.lock()
                    try {
                        val fresh = db.messageDao().getMessage(messageId) ?: msg
                        val entries = FeaturePolicy
                            .parseReactionEntries(fresh.reactions).toMutableList()
                        val entry = "$emoji|$userKey"
                        if (added && entry !in entries) entries.add(entry)
                        if (!added) entries.remove(entry)
                        db.messageDao().updateReactions(
                            messageId, entries.joinToString(";")
                        )
                    } finally {
                        messageOpMutex.unlock()
                    }
                }
            }
            "pin" -> {
                val messageId = payload.optString("messageId")
                val msg = db.messageDao().getMessage(messageId)
                if (msg != null && canActOnMessage(senderPeer, msg, payload)) {
                    db.messageDao().updatePinned(
                        messageId, payload.optBoolean("pinned", true)
                    )
                }
            }
            "edit" -> handleMessageEdit(senderPeer, payload)
            "delete" -> handleMessageDelete(senderPeer, payload)
            "group_invite" -> handleGroupInvite(senderPeer, payload)
            "group_admin" -> handleGroupAdmin(senderPeer, payload)
            "ttl" -> handleTtlSync(senderPeer, payload)
            "profile" -> handleProfileSync(senderPeer, payload)
            "poll_vote" -> handlePollVote(senderPeer, payload)
            "ledger_head" -> handleLedgerHead(senderPeer, payload)
            "call" -> handleCallPayload(senderPeer, payload)
        }
        // Inbound SECURE is proof of a live route: flush our queued
        // rows for this peer now instead of waiting for the timer.
        scope.launch { retryOutbox(forcePeerNodeId = event.senderNodeId) }
        return true
    }

    private fun mergeReaction(existing: String, emoji: String): String =
        FeaturePolicy.toggleReaction(existing, emoji, "legacy").first

    private suspend fun isGroupMember(chatId: String, nodeId: String): Boolean =
        db.groupMemberDao().getMember(chatId, nodeId) != null

    private suspend fun groupRole(chatId: String, nodeId: String): String? =
        db.groupMemberDao().getMember(chatId, nodeId)?.role

    /** H8: message ops are scoped to a chat the sender belongs to. */
    private suspend fun canActOnMessage(
        sender: PeerEntity, message: MessageEntity, payload: JSONObject
    ): Boolean {
        val claimedChat = payload.optString("groupChatId").takeIf { it.isNotBlank() }
        if (claimedChat != null && claimedChat != message.chatId) return false
        val chat = db.chatDao().getChat(message.chatId) ?: return false
        return when (chat.type) {
            ChatType.DIRECT, ChatType.SECRET -> chat.peerNodeId == sender.nodeId
            ChatType.GROUP, ChatType.CHANNEL -> isGroupMember(chat.chatId, sender.nodeId)
            ChatType.VAULT -> false
        }
    }

    private suspend fun handleTtlSync(sender: PeerEntity, payload: JSONObject) {
        val seconds = payload.optInt("seconds", -1)
        if (seconds !in 0..(30 * 24 * 60 * 60)) return
        val chatId = payload.optString("groupChatId").takeIf { it.isNotBlank() }
            ?: payload.optString("chatId").takeIf { it.isNotBlank() }
        val chat = if (chatId != null) {
            db.chatDao().getChat(chatId)
        } else {
            db.chatDao().observeAllChats().first().firstOrNull {
                it.peerNodeId == sender.nodeId &&
                    (it.type == ChatType.DIRECT || it.type == ChatType.SECRET)
            }
        } ?: return
        val authorized = when (chat.type) {
            ChatType.DIRECT, ChatType.SECRET -> chat.peerNodeId == sender.nodeId
            ChatType.GROUP, ChatType.CHANNEL ->
                groupRole(chat.chatId, sender.nodeId) in setOf("owner", "admin")
            ChatType.VAULT -> false
        }
        if (authorized) db.chatDao().setSelfDestruct(chat.chatId, seconds)
    }

    private suspend fun handleProfileSync(sender: PeerEntity, payload: JSONObject) {
        val name = payload.optString("displayName").trim().take(80)
        val bio = payload.optString("bio").trim().take(300)
        val username = payload.optString("username").trim().lowercase()
            .removePrefix("@").take(32)
        var photoUri = sender.profilePhotoUri
        val photoB64 = payload.optString("photoB64").takeIf { it.isNotBlank() }
        if (photoB64 != null && photoB64.length <= 180_000) {
            val bytes = runCatching {
                QuantumCryptoEngine.decodeBase64(photoB64)
            }.getOrNull()
            if (bytes != null && bytes.size <= 128 * 1024) {
                val dir = File(context.filesDir, "profile_photos").apply { mkdirs() }
                val out = File(
                    dir, FeaturePolicy.safeFileStem(sender.nodeId) + ".jpg"
                )
                val canonicalDir = dir.canonicalFile
                if (out.canonicalFile.parentFile == canonicalDir) {
                    out.writeBytes(bytes)
                    photoUri = out.absolutePath
                }
            }
        }
        val updatedAt = payload.optLong("profileUpdatedAt", 0L)
            .takeIf { it > 0L } ?: System.currentTimeMillis()
        if (updatedAt < sender.profileUpdatedAt) return
        db.peerDao().updateProfile(
            sender.nodeId,
            name.ifBlank { sender.displayName },
            bio, username, photoUri, updatedAt
        )
        val direct = db.chatDao().getChat(directChatId(sender.nodeId))
        if (direct != null && name.isNotBlank()) {
            db.chatDao().upsertChat(direct.copy(title = name))
        }
    }

    private suspend fun handlePollVote(sender: PeerEntity, payload: JSONObject) {
        val messageId = payload.optString("messageId").takeIf { it.isNotBlank() }
            ?: return
        val optionIndex = payload.optInt("optionIndex", -1)
        if (optionIndex < 0) return
        val message = db.messageDao().getMessage(messageId) ?: return
        if (!canActOnMessage(sender, message, payload)) return
        val poll = runCatching { JSONObject(message.content) }.getOrNull() ?: return
        if (poll.optString("kind") != "poll") return
        val options = poll.optJSONArray("options") ?: return
        if (optionIndex >= options.length()) return
        messageOpMutex.lock()
        try {
            val fresh = db.messageDao().getMessage(messageId) ?: return
            val freshPoll = runCatching { JSONObject(fresh.content) }
                .getOrNull() ?: return
            if (freshPoll.optString("kind") != "poll") return
            val votes = freshPoll.optJSONObject("votes") ?: JSONObject()
            votes.put(sender.nodeId.take(16), optionIndex)
            freshPoll.put("votes", votes)
            db.messageDao().updateContent(messageId, freshPoll.toString())
        } finally {
            messageOpMutex.unlock()
        }
    }

    private suspend fun handleGroupAdmin(sender: PeerEntity, payload: JSONObject) {
        val chatId = payload.optString("groupChatId").takeIf { it.isNotBlank() }
            ?: payload.optString("chatId").takeIf { it.isNotBlank() } ?: return
        val chat = db.chatDao().getChat(chatId) ?: return
        if (chat.type != ChatType.GROUP && chat.type != ChatType.CHANNEL) return
        val action = payload.optString("action")
        val target = payload.optString("targetNodeId").takeIf { it.isNotBlank() }
        val senderRole = groupRole(chatId, sender.nodeId)
        if (action == "leave") {
            if (target == sender.nodeId) {
                db.groupMemberDao().remove(chatId, sender.nodeId)
                refreshGroupMemberCount(chatId)
            }
            return
        }
        if (senderRole !in setOf("owner", "admin")) return
        when (action) {
            "add" -> if (target != null && NodeIdPolicy.isValidNodeId(target)) {
                db.groupMemberDao().upsert(GroupMemberEntity(chatId, target))
                refreshGroupMemberCount(chatId)
            }
            "remove" -> if (target != null &&
                groupRole(chatId, target) != "owner"
            ) {
                db.groupMemberDao().remove(chatId, target)
                refreshGroupMemberCount(chatId)
            }
            "promote" -> if (target != null) {
                db.groupMemberDao().setRole(chatId, target, "admin")
            }
            "demote" -> if (target != null &&
                groupRole(chatId, target) != "owner"
            ) {
                db.groupMemberDao().setRole(chatId, target, "member")
            }
            "title" -> {
                val title = payload.optString("title").trim().take(80)
                if (title.isNotBlank()) {
                    db.chatDao().upsertChat(chat.copy(title = title))
                }
            }
        }
    }

    private suspend fun refreshGroupMemberCount(chatId: String) {
        val chat = db.chatDao().getChat(chatId) ?: return
        val count = db.groupMemberDao().getMembers(chatId).size
        db.chatDao().upsertChat(chat.copy(memberCount = count.coerceAtLeast(1)))
    }

    private suspend fun handleLedgerHead(sender: PeerEntity, payload: JSONObject) {
        val chatId = payload.optString("chatId").takeIf { it.isNotBlank() } ?: return
        val chat = db.chatDao().getChat(chatId) ?: return
        val authorized = when (chat.type) {
            ChatType.DIRECT, ChatType.SECRET -> chat.peerNodeId == sender.nodeId
            ChatType.GROUP, ChatType.CHANNEL -> isGroupMember(chatId, sender.nodeId)
            ChatType.VAULT -> false
        }
        if (!authorized) return
        val remoteHead = payload.optString("head")
        val remoteHeight = payload.optLong("height", -1L)
        if (remoteHeight == chat.blockHeight &&
            remoteHead.isNotBlank() && remoteHead != chat.chainHeadHash
        ) {
            _ledgerWarning.value =
                "Ledger mismatch in ${chat.title}: same height, different chain head. " +
                    "Verify the conversation before trusting history."
            p2pEngine.recordSendDiagnostic(
                "ledger mismatch chat=${chatId.take(12)} height=$remoteHeight"
            )
        } else {
            p2pEngine.recordSendDiagnostic(
                "ledger cross-check ok chat=${chatId.take(12)} " +
                    "localHeight=${chat.blockHeight} remoteHeight=$remoteHeight"
            )
        }
        if (payload.optBoolean("request", false)) {
            scope.launch {
                runCatching {
                    sendSecurePayload(
                        sender,
                        JSONObject().put("kind", "ledger_head")
                            .put("chatId", chatId)
                            .put("head", chat.chainHeadHash)
                            .put("height", chat.blockHeight)
                            .put("request", false)
                    )
                }
            }
        }
    }

    private fun emitCallSignal(signal: RemoteCallSignal) {
        if (!_remoteCallSignals.tryEmit(signal)) {
            p2pEngine.recordSendDiagnostic("call signal buffer full; signal dropped")
        }
    }

    private suspend fun handleGroupInvite(sender: PeerEntity, payload: JSONObject) {
        val chatId = payload.optString("chatId").takeIf { it.isNotBlank() } ?: return
        val title = payload.optString("title", "Group")
        val type = runCatching { ChatType.valueOf(payload.optString("type", "GROUP")) }
            .getOrDefault(ChatType.GROUP)
        val members = payload.optJSONArray("members") ?: JSONArray()
        if (db.chatDao().getChat(chatId) == null) {
            db.chatDao().upsertChat(
                ChatEntity(
                    chatId = chatId,
                    title = title,
                    subtitle = "Group • end-to-end encrypted",
                    type = type,
                    peerNodeId = null,
                    folder = if (type == ChatType.CHANNEL) ChatFolder.CHANNELS else ChatFolder.GROUPS,
                    lastMessagePreview = "",
                    lastMessageTime = System.currentTimeMillis(),
                    unreadCount = 0,
                    isPinned = false,
                    isMuted = false,
                    selfDestructSeconds = 0,
                    chainHeadHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
                    blockHeight = 0L,
                    memberCount = members.length() + 1,
                    avatarColorHex = avatarColorFor(chatId)
                )
            )
        }
        val roles = payload.optJSONObject("roles")
        for (i in 0 until members.length()) {
            val memberId = members.optString(i)
            if (memberId.isNotBlank() && NodeIdPolicy.isValidNodeId(memberId)) {
                val existingRole = groupRole(chatId, memberId)
                val claimed = roles?.optString(memberId)
                    ?.takeIf { it in setOf("owner", "admin", "member") }
                // Never let an invite silently demote a known owner/admin.
                val role = when {
                    existingRole == "owner" || existingRole == "admin" -> existingRole
                    memberId == sender.nodeId -> claimed ?: "owner"
                    else -> claimed ?: "member"
                }
                db.groupMemberDao().upsert(
                    GroupMemberEntity(chatId, memberId, role = role)
                )
            }
        }
        if (groupRole(chatId, sender.nodeId) == null) {
            db.groupMemberDao().upsert(
                GroupMemberEntity(chatId, sender.nodeId, role = "owner")
            )
        }
        refreshGroupMemberCount(chatId)
    }

    private suspend fun handleCallPayload(sender: PeerEntity, payload: JSONObject) {
        val action = payload.optString("action")
        val callId = payload.optString("callId")
        val isVideo = payload.optBoolean("isVideo", false)
        when (action) {
            "INVITE", "OFFER" -> {
                // Synchronized punching: open our NAT mapping toward the
                // caller while their ICE checks run.
                prepareCallRoute(sender.nodeId)
                if (action == "OFFER" && payload.optBoolean("restart", false)) {
                    // ICE-restart re-offer for a call already in progress:
                    // route to the call engine, no new incoming-call UI.
                    emitCallSignal(
                        RemoteCallSignal.Offer(sender.nodeId, callId, payload.optString("sdp"), isVideo)
                    )
                    return
                }
                val invite = IncomingCallInvite(
                    peerNodeId = sender.nodeId,
                    peerName = sender.displayName,
                    isVideo = isVideo,
                    callId = callId,
                    offerSdp = payload.optString("sdp").takeIf { it.isNotBlank() }
                )
                _incomingCall.value = invite
                CallNotificationManager.showIncomingCall(
                    context, sender.nodeId, sender.displayName, isVideo
                )
                if (action == "OFFER") {
                    emitCallSignal(
                        RemoteCallSignal.Offer(sender.nodeId, callId, payload.optString("sdp"), isVideo)
                    )
                }
            }
            "ACCEPT" -> emitCallSignal(RemoteCallSignal.Accepted(sender.nodeId, isVideo))
            "ANSWER" -> emitCallSignal(
                RemoteCallSignal.Answer(sender.nodeId, callId, payload.optString("sdp"))
            )
            "ICE" -> emitCallSignal(
                RemoteCallSignal.Ice(sender.nodeId, callId, payload.optString("candidate"))
            )
            "ICE_BATCH" -> {
                val candidates = payload.optJSONArray("candidates") ?: JSONArray()
                for (i in 0 until candidates.length()) {
                    val candidate = candidates.optString(i)
                    if (candidate.isNotBlank()) {
                        emitCallSignal(
                            RemoteCallSignal.Ice(sender.nodeId, callId, candidate)
                        )
                    }
                }
            }
            "END" -> {
                if (_incomingCall.value?.peerNodeId == sender.nodeId) {
                    _incomingCall.value = null
                    CallNotificationManager.dismissAll(context)
                }
                emitCallSignal(RemoteCallSignal.Ended(sender.nodeId))
            }
        }
    }

    private suspend fun handleIncomingMessage(sender: PeerEntity, payload: JSONObject) {
        val messageId = payload.optString("messageId").takeIf {
            it.matches(Regex("[A-Za-z0-9_-]{8,128}"))
        } ?: return
        if (db.messageDao().getMessage(messageId) != null) {
            // Duplicate (retry after lost ACK): re-send delivery receipt
            // async so ACK-after-decrypt is not delayed by the receipt.
            scope.launch {
                runCatching {
                    if (claimReceipt(sender.nodeId, messageId, "DELIVERED")) {
                        sendSecurePayload(
                            sender,
                            JSONObject().put("kind", "receipt")
                                .put("messageId", messageId)
                                .put("status", "DELIVERED")
                        )
                    }
                }
            }
            return
        }
        val groupChatId = payload.optString("groupChatId").takeIf { it.isNotBlank() }
        val chat = if (groupChatId != null) {
            db.chatDao().getChat(groupChatId) ?: run {
                handleGroupInvite(
                    sender,
                    JSONObject()
                        .put("chatId", groupChatId)
                        .put("title", payload.optString("groupTitle", "Group"))
                        .put("type", payload.optString("groupType", "GROUP"))
                        .put("members", payload.optJSONArray("groupMembers") ?: JSONArray())
                )
                db.chatDao().getChat(groupChatId)
            }
        } else {
            ensureDirectChat(sender)
        } ?: return

        if (chat.type == ChatType.GROUP || chat.type == ChatType.CHANNEL) {
            if (!isGroupMember(chat.chatId, sender.nodeId)) {
                p2pEngine.recordSendDiagnostic(
                    "group message dropped: sender not a member chat=${chat.chatId.take(12)}"
                )
                return
            }
            if (chat.type == ChatType.CHANNEL) {
                val members = db.groupMemberDao().getMembers(chat.chatId)
                val hasPrivileged = members.any { it.role in setOf("owner", "admin") }
                val senderRole = members.firstOrNull {
                    it.peerNodeId == sender.nodeId
                }?.role
                if (hasPrivileged && senderRole !in setOf("owner", "admin")) {
                    p2pEngine.recordSendDiagnostic(
                        "channel post dropped: sender is not owner/admin"
                    )
                    return
                }
            }
        }

        val isMedia = payload.optString("kind") == "media"
        val type = runCatching { MessageType.valueOf(payload.optString("type", "TEXT")) }
            .getOrDefault(MessageType.TEXT)
        val ts = payload.optLong("ts", System.currentTimeMillis())
        val expiresInSec = payload.optInt("expiresInSec", 0)
        var attachmentUri: String? = null
        var content = payload.optString("content")
        if (isMedia) {
            content = payload.optString("caption")
            val fileName = sanitizeFileName(payload.optString("fileName", "media.bin"))
            val dataB64 = payload.optString("dataB64").takeIf { it.isNotBlank() }
            if (dataB64 != null && dataB64.length <= 4_000_000) {
                val bytes = runCatching { QuantumCryptoEngine.decodeBase64(dataB64) }.getOrNull()
                if (bytes != null && bytes.size <= 3_000_000) {
                    val dir = File(context.filesDir, "chat_media").apply { mkdirs() }
                    val out = File(
                        dir,
                        FeaturePolicy.safeFileStem(messageId) + "_" + fileName
                    )
                    if (out.canonicalFile.parentFile == dir.canonicalFile) {
                        out.writeBytes(bytes)
                        attachmentUri = out.absolutePath
                    }
                }
            }
        }
        val latest = db.messageDao().getLatestMessage(chat.chatId)
        val nextIndex = (latest?.blockIndex ?: -1L) + 1
        val prevHash = latest?.blockHash ?: QuantumCryptoEngine.GENESIS_PREV_HASH
        val blockHash = QuantumCryptoEngine.computeBlockHash(
            nextIndex, prevHash, sender.nodeId, ts,
            QuantumCryptoEngine.sha256Hex("${sender.nodeId}|$ts|$content")
        )
        val isForegroundChat = foregroundChatId == chat.chatId && isAppForeground
        val message = MessageEntity(
            messageId = messageId,
            chatId = chat.chatId,
            senderNodeId = sender.nodeId,
            senderName = sender.displayName,
            isFromMe = false,
            content = content,
            messageType = type,
            attachmentUri = attachmentUri,
            attachmentCid = payload.optString("cid").takeIf { it.isNotBlank() },
            attachmentName = if (isMedia) payload.optString("fileName") else null,
            attachmentSizeBytes = payload.optLong("totalSize", 0L),
            voiceDurationSec = payload.optInt("voiceSec", 0),
            replyToMessageId = payload.optString("replyToId").takeIf { it.isNotBlank() },
            replyToPreview = payload.optString("replyPreview").takeIf { it.isNotBlank() },
            timestamp = ts,
            expiresAt = if (expiresInSec > 0) ts + expiresInSec * 1000L else null,
            blockIndex = nextIndex,
            prevBlockHash = prevHash,
            blockHash = blockHash,
            deliveryStatus = "DELIVERED",
            forwardedFrom = payload.optString("forwardedFrom").take(80)
        )
        db.messageDao().insertMessage(message)
        applyPendingMessageOps(sender, messageId)
        val stored = db.messageDao().getMessage(messageId) ?: message
        db.chatDao().upsertChat(
            chat.copy(
                lastMessagePreview = previewFor(stored),
                lastMessageTime = ts,
                unreadCount = if (isForegroundChat) chat.unreadCount else chat.unreadCount + 1,
                chainHeadHash = blockHash,
                blockHeight = nextIndex + 1
            )
        )
        val mutedNow = chat.mutedUntilMs > System.currentTimeMillis() ||
            (chat.isMuted && chat.mutedUntilMs == 0L)
        if (!isForegroundChat && !mutedNow && chat.notificationsEnabled &&
            !sender.blocked
        ) {
            CallNotificationManager.showMessageNotification(
                context, chat.chatId, sender.displayName, previewFor(message)
            )
        }
        // End-to-end delivery receipt (async: ACK-after-decrypt first).
        scope.launch {
            runCatching {
                if (claimReceipt(sender.nodeId, messageId, "DELIVERED")) {
                    sendSecurePayload(
                        sender,
                        JSONObject().put("kind", "receipt")
                            .put("messageId", messageId)
                            .put("status", "DELIVERED")
                    )
                }
            }
        }
        // Large media: pull pieces from sender with per-piece hash verification.
        val cid = payload.optString("cid").takeIf { it.isNotBlank() }
        if (isMedia && attachmentUri == null && cid != null) {
            val settings = settingsRepository.settingsFlow.first()
            if (settings.autoDownloadMedia) {
                scope.launch { pullMediaPieces(sender, message, payload) }
            } else {
                // Keep resumable metadata for a manual download tap.
                db.pendingMessageOpDao().upsert(
                    PendingMessageOpEntity(
                        opId = "media:$messageId", messageId = messageId,
                        senderNodeId = sender.nodeId, kind = "media_meta",
                        content = payload.toString().take(200_000),
                        opAt = System.currentTimeMillis()
                    )
                )
                p2pEngine.recordSendDiagnostic(
                    "media download deferred (auto-download off) msg=${messageId.take(8)}"
                )
            }
        }
    }

    private fun previewFor(message: MessageEntity): String =
        if (message.hiddenForMe || message.deletedAt > 0L) {
            MessageOpsPolicy.previewAfter(message.content, message.deletedAt, message.hiddenForMe)
        } else previewForVisible(message)

    private fun previewForVisible(message: MessageEntity): String = when (message.messageType) {
        MessageType.TEXT -> when {
            FeaturePolicy.isStickerPayload(message.content) ->
                message.content.removePrefix("sticker:")
            message.content.startsWith("{") -> {
                val poll = runCatching { JSONObject(message.content) }.getOrNull()
                if (poll?.optString("kind") == "poll") {
                    "Poll: " + poll.optString("question").take(70)
                } else {
                    message.content.take(80)
                }
            }
            else -> message.content.take(80)
        }
        MessageType.VOICE -> "Voice message"
        MessageType.IMAGE -> "Photo"
        MessageType.VIDEO -> "Video"
        MessageType.FILE -> message.attachmentName ?: "File"
        MessageType.CALL_LOG -> message.content.take(80)
        MessageType.SYSTEM -> message.content.take(80)
    }

    private fun sanitizeFileName(name: String): String =
        FeaturePolicy.sanitizeFileName(name)

    private suspend fun pullMediaPieces(sender: PeerEntity, message: MessageEntity, payload: JSONObject) {
        val cid = payload.optString("cid")
        val totalSize = payload.optLong("totalSize", 0L)
        val pieceSize = payload.optInt("pieceSize", 256 * 1024)
            .coerceIn(16 * 1024, 4 * 1024 * 1024)
        val hashesJson = payload.optJSONArray("pieceHashes") ?: JSONArray()
        if (cid.isBlank() || totalSize < 0 || totalSize > 2L * 1024 * 1024 * 1024) {
            p2pEngine.recordSendDiagnostic("media pull rejected: bad cid/size")
            return
        }
        val totalPieces = if (hashesJson.length() > 0) hashesJson.length()
        else ((totalSize + pieceSize - 1) / pieceSize).toInt().coerceAtLeast(1)
        if (totalPieces > 100_000) {
            p2pEngine.recordSendDiagnostic("media pull rejected: too many pieces")
            return
        }
        val settings = settingsRepository.settingsFlow.first()
        val dir = File(context.filesDir, "chat_media").apply { mkdirs() }
        val out = File(
            dir,
            FeaturePolicy.safeFileStem(message.messageId) + "_" +
                sanitizeFileName(message.attachmentName ?: "media.bin")
        )
        if (out.canonicalFile.parentFile != dir.canonicalFile) return
        val tmp = File(dir, out.name + ".part")
        val startedAt = System.currentTimeMillis()
        var downloadedThisRun = 0L
        try {
            // Resume: verify the existing .part prefix piece-by-piece and
            // truncate at the first bad/short piece instead of restarting.
            var resumePiece = 0
            if (tmp.exists() && tmp.length() > 0) {
                val existing = tmp.readBytes()
                var offset = 0
                while (resumePiece < totalPieces) {
                    val expectedLen = if (resumePiece == totalPieces - 1 &&
                        totalSize > 0
                    ) {
                        (totalSize - resumePiece.toLong() * pieceSize)
                            .toInt().coerceIn(0, pieceSize)
                    } else {
                        pieceSize
                    }
                    if (offset + expectedLen > existing.size) break
                    val pieceBytes = existing.copyOfRange(offset, offset + expectedLen)
                    val expectedHash = hashesJson.optString(resumePiece)
                    if (expectedHash.isNotBlank() &&
                        QuantumCryptoEngine.sha256(pieceBytes).toHex() != expectedHash
                    ) {
                        break
                    }
                    offset += expectedLen
                    resumePiece++
                }
                java.io.RandomAccessFile(tmp, "rw").use { it.setLength(offset.toLong()) }
                if (resumePiece > 0) {
                    p2pEngine.recordSendDiagnostic(
                        "media pull resuming at piece $resumePiece/$totalPieces"
                    )
                }
            }
            java.io.FileOutputStream(tmp, true).use { sink ->
                for (index in resumePiece until totalPieces) {
                    var piece: ByteArray? = null
                    var attempts = 0
                    while (piece == null && attempts < 4) {
                        attempts++
                        piece = p2pEngine.requestSwarmPiece(
                            host = if (settings.torParanoidMode) sender.onionAddress else sender.ipAddress,
                            port = sender.port,
                            cid = cid,
                            pieceIndex = index,
                            useTorSocks = settings.torSocksBridge || settings.torParanoidMode
                        )
                        if (piece != null && piece.size > pieceSize) piece = null
                        val expectedHash = hashesJson.optString(index)
                        if (piece != null && expectedHash.isNotBlank()) {
                            val actual = QuantumCryptoEngine.sha256(piece).toHex()
                            if (actual != expectedHash) piece = null
                        }
                        if (piece == null) delay(1_000)
                    }
                    val bytes = piece ?: throw IllegalStateException(
                        "Piece $index unavailable"
                    )
                    sink.write(bytes)
                    downloadedThisRun += bytes.size
                    val elapsedSec = ((System.currentTimeMillis() - startedAt) / 1000)
                        .coerceAtLeast(1)
                    db.swarmFileDao().upsertFile(
                        SwarmFileEntity(
                            cid = cid,
                            fileName = message.attachmentName ?: out.name,
                            mimeType = "application/octet-stream",
                            totalSizeBytes = totalSize,
                            pieceSizeBytes = pieceSize,
                            totalPieces = totalPieces,
                            completedPieces = index + 1,
                            pieceBitmap = "1".repeat(index + 1) +
                                "0".repeat((totalPieces - index - 1).coerceAtLeast(0)),
                            seedersCount = 1,
                            leechersCount = 1,
                            uploadRateKbps = 0,
                            downloadRateKbps = (downloadedThisRun / elapsedSec / 1024)
                                .toInt(),
                            isSeeding = false,
                            isPaused = false,
                            isPinnedLocal = false,
                            localUri = Uri.fromFile(tmp).toString(),
                            chatId = message.chatId,
                            createdAt = System.currentTimeMillis()
                        )
                    )
                }
            }
            if (totalSize > 0 && tmp.length() != totalSize) {
                throw IllegalStateException("Size mismatch")
            }
            if (out.exists()) out.delete()
            if (!tmp.renameTo(out)) {
                tmp.copyTo(out, overwrite = true)
                tmp.delete()
            }
            db.messageDao().updateMessageAttachment(message.messageId, out.absolutePath)
            db.pendingMessageOpDao().deleteForMessage(message.messageId)
            val elapsedSec = ((System.currentTimeMillis() - startedAt) / 1000)
                .coerceAtLeast(1)
            db.swarmFileDao().upsertFile(
                SwarmFileEntity(
                    cid = cid,
                    fileName = message.attachmentName ?: out.name,
                    mimeType = "application/octet-stream",
                    totalSizeBytes = out.length(),
                    pieceSizeBytes = pieceSize,
                    totalPieces = totalPieces,
                    completedPieces = totalPieces,
                    pieceBitmap = "1".repeat(totalPieces),
                    seedersCount = 1,
                    leechersCount = 0,
                    uploadRateKbps = 0,
                    downloadRateKbps = (downloadedThisRun / elapsedSec / 1024).toInt(),
                    isSeeding = settings.autoSeedSwarm,
                    isPaused = false,
                    isPinnedLocal = false,
                    localUri = Uri.fromFile(out).toString(),
                    chatId = message.chatId,
                    createdAt = System.currentTimeMillis()
                )
            )
        } catch (e: Exception) {
            // Keep .part + metadata: the next attempt resumes. Surface it.
            db.pendingMessageOpDao().upsert(
                PendingMessageOpEntity(
                    opId = "media:${message.messageId}",
                    messageId = message.messageId,
                    senderNodeId = sender.nodeId, kind = "media_meta",
                    content = payload.toString().take(200_000),
                    opAt = System.currentTimeMillis()
                )
            )
            p2pEngine.recordSendDiagnostic(
                "media pull incomplete msg=${message.messageId.take(8)} " +
                    "kept .part for resume: ${e.message}"
            )
        }
    }

    /** Manual/resume download for a deferred or interrupted media message. */
    suspend fun retryMediaDownload(messageId: String): Boolean {
        val message = db.messageDao().getMessage(messageId) ?: return false
        val op = db.pendingMessageOpDao().getForMessage(messageId)
            .firstOrNull { it.kind == "media_meta" } ?: return false
        val sender = db.peerDao().getPeer(op.senderNodeId) ?: return false
        val payload = runCatching { JSONObject(op.content) }.getOrNull() ?: return false
        scope.launch { pullMediaPieces(sender, message, payload) }
        return true
    }

    // ---------- contacts / identity management ----------

    suspend fun addPeerFromQr(parsedRaw: ParsedPeerQr, torParanoidActive: Boolean): String {
        val canonId = NodeIdPolicy.canonical(parsedRaw.nodeId)
        if (canonId == null) {
            _qrRejection.value = "QR rejected: invalid node ID"
            return ""
        }
        val parsed = parsedRaw.copy(nodeId = canonId)
        val me = db.identityDao().getIdentity()
        if (me != null && NodeIdPolicy.canonical(me.nodeId) == canonId) {
            _qrRejection.value = "That is your own QR code — scan the other phone's QR"
            p2pEngine.recordSendDiagnostic("QR self-scan rejected peer=$canonId")
            return ""
        }
        _qrRejection.value = null
        val keys = PeerPublicKeys.decode(parsed.publicKeyHex)
        if (parsed.publicKeyHex.isNotBlank() &&
            (keys == null || IdentityCrypto.nodeIdFor(keys.ed25519Public) != parsed.nodeId)
        ) {
            _qrRejection.value = "QR rejected: identity key does not match node ID"
            return ""
        }
        if (keys != null && parsed.bundleSig.isBlank()) {
            // Bundle carries X25519/ML-KEM keys: bsig is mandatory,
            // otherwise anyone can substitute those keys in a QR.
            _qrRejection.value = "QR rejected: identity bundle is unsigned"
            return ""
        }
        if (parsed.bundleSig.isNotBlank() &&
            !IdentityCrypto.verifyBundleSignature(parsed.publicKeyHex, parsed.bundleSig)
        ) {
            _qrRejection.value = "QR rejected: signed identity bundle failed verification"
            return ""
        }
        if (keys != null && parsed.fingerprint.isNotBlank() &&
            !IdentityCrypto.fingerprint(keys).equals(
                parsed.fingerprint.trim(), ignoreCase = true
            )
        ) {
            _qrRejection.value = "QR rejected: fingerprint does not match bundle"
            return ""
        }
        // Bundle-less QR (legacy aether://): add by nodeId+endpoint and
        // let CONTACT_REQ/HELLO deliver the bundle; do not reject.
        val bundleLess = keys == null
        // Paranoid QR honored even when scanner is not paranoid.
        val useOnion = TorPolicy.useOnionForContact(
            scannerParanoid = torParanoidActive,
            qrParanoid = parsed.isParanoidQr,
            hasOnion = parsed.onionAddress.endsWith(".onion", true),
            hasClearnetEndpoint = !parsed.ipAddress.isNullOrBlank() || !parsed.publicIp.isNullOrBlank()
        )
        if (useOnion) {
            scope.launch {
                runCatching {
                    torManager.preloadAndStart(p2pEngine.telemetry.value.listenPort)
                }
            }
        }
        val torParanoidActive = torParanoidActive || useOnion
        // LAN pair first for the row when the QR carries one
        // (same-WiFi); both pairs still register as candidates below.
        val qrLanIp = parsed.ipAddress?.takeIf { EndpointPolicy.isUsableLanIp(it) }
        val host = when {
            torParanoidActive -> ""
            qrLanIp != null -> qrLanIp
            else -> parsed.publicIp ?: parsed.ipAddress ?: ""
        }
        val port = when {
            torParanoidActive -> 42420
            qrLanIp != null -> EndpointPolicy.LISTEN_PORT
            parsed.publicPort > 0 && parsed.publicIp != null &&
                !EndpointPolicy.isPoisonPublicPair(parsed.publicIp, parsed.publicPort) ->
                parsed.publicPort
            else -> parsed.port
        }
        val peer = upsertPeerFromContact(
            parsed.nodeId, parsed.displayName, host, port,
            parsed.onionAddress, parsed.publicKeyHex
        )
        // Register BOTH LAN and public candidates from the QR (the row
        // holds only one pair; same-WiFi peers must be reachable by LAN
        // even when the row carries the public endpoint, and vice versa).
        if (!torParanoidActive) {
            val lanIp = parsed.ipAddress?.takeIf { EndpointPolicy.isUsableLanIp(it) }
            val publicIp = parsed.publicIp?.takeIf { EndpointPolicy.isUsablePublicIp(it) }
                ?: parsed.ipAddress?.takeIf { EndpointPolicy.isUsablePublicIp(it) }
            p2pEngine.registerKnownPeer(
                PeerEndpointCandidate(
                    nodeId = parsed.nodeId,
                    displayName = parsed.displayName,
                    lanIp = lanIp,
                    lanPort = if (lanIp != null) EndpointPolicy.LISTEN_PORT else 0,
                    publicIp = publicIp,
                    publicPort = when {
                        publicIp == null -> 0
                        parsed.publicPort > 0 &&
                            !EndpointPolicy.isPoisonPublicPair(publicIp, parsed.publicPort) ->
                            parsed.publicPort
                        publicIp == parsed.ipAddress &&
                            !EndpointPolicy.isPoisonPublicPair(publicIp, parsed.port) ->
                            parsed.port
                        else -> 0
                    },
                    onionAddress = parsed.onionAddress.takeIf { it.endsWith(".onion") },
                    publicKeyHex = parsed.publicKeyHex,
                    // QR scan is not SAS verification.
                    verified = false
                )
            )
        }
        val chat = ensureDirectChat(peer)
        val existingReq = db.contactRequestDao().getRequestByPeer(parsed.nodeId)
        // They already asked us: scanning their QR is acceptance, not
        // a fresh outgoing request overwriting their pending row.
        if (existingReq?.status == ContactRequestStatus.PENDING &&
            existingReq.direction == ContactRequestDirection.INCOMING
        ) {
            return acceptContactRequestEntity(existingReq)
        }
        // Already accepted: never downgrade, never re-send REQ.
        if (existingReq?.status == ContactRequestStatus.ACCEPTED) {
            scope.launch { retryOutbox(forcePeerNodeId = parsed.nodeId) }
            return chat.chatId
        }
        // Outgoing contact-request row so sightings can re-send a stale
        // request and the UI can show it pending (QR path previously
        // created no row, so a lost CONTACT_REQ was never retried).
        val requestId = UUID.randomUUID().toString()
        val now = System.currentTimeMillis()
        // After a DECLINE, a fresh requestId is required or the peer
        // auto-declines the same id forever.
        val effectiveRequestId = if (existingReq?.status == ContactRequestStatus.DECLINED) {
            requestId
        } else {
            existingReq?.requestId ?: requestId
        }
        run {
            upsertRequestRow(
                ContactRequestEntity(
                    requestId = effectiveRequestId,
                    peerNodeId = parsed.nodeId,
                    displayName = parsed.displayName,
                    ipAddress = peer.ipAddress,
                    port = peer.port,
                    publicIp = parsed.publicIp,
                    publicPort = parsed.publicPort,
                    onionAddress = parsed.onionAddress,
                    publicKeyHex = "",
                    publicBundle = parsed.publicKeyHex,
                    direction = ContactRequestDirection.OUTGOING,
                    status = ContactRequestStatus.PENDING,
                    createdAt = existingReq?.createdAt ?: now,
                    updatedAt = now
                )
            )
        }
        // Introduce ourselves so the peer can reply / accept.
        scope.launch {
            sendContactFrame(peer, "CONTACT_REQ", effectiveRequestId)
        }
        return chat.chatId
    }

    /**
     * CONTACT payload. bundle+bundleSig only until the peer is
     * bundle-known (v1.2.1, mirrors HELLO): first contact and
     * UNKNOWN_SENDER retries include them; an accepted/ACKed peer
     * gets the 1-frag frame and verifies against its stored bundle.
     * Retry rebuilds this payload fresh, so re-inclusion is automatic
     * once the peer leaves the bundle-known set.
     */
    private fun contactPayload(
        me: LocalIdentityEntity, requestId: String, peerNodeId: String
    ): String {
        val payload = JSONObject()
            .put("requestId", requestId)
            .put("to", NodeIdPolicy.canonical(peerNodeId) ?: peerNodeId)
            .put("name", me.displayName)
            .put("bio", me.bio)
            .put("port", p2pEngine.telemetry.value.listenPort)
            .put("onion", me.onionAddress)
        if (includeBundleFor(peerNodeId)) {
            payload.put("bundle", me.publicBundle)
            payload.put("bundleSig", p2pEngine.bundleSignature())
        }
        return payload.toString()
    }

    /**
     * Queue-first contact frame: persisted before the attempt, deleted
     * on ACK. Returns null on ACK, or the real failure reason.
     */
    private suspend fun sendContactFrameWithReason(
        peer: PeerEntity,
        type: String,
        requestId: String
    ): String? {
        // Queue BEFORE the identity check (v1.1.8): a contact frame
        // requested during bootstrap was dropped on the floor.
        // Outbox dedup (v1.2.1): reuse an existing peer+type row
        // (attempts/createdAt/nextRetryAt preserved) instead of
        // insert-then-delete-duplicates resetting the backoff.
        val me0 = db.identityDao().getIdentity()
        val payload = if (me0 != null) {
            contactPayload(me0, requestId, peer.nodeId)
        } else {
            JSONObject().put("requestId", requestId)
                .put("to", peer.nodeId).toString()
        }
        val existingRow = db.outboxDao().getForPeer(peer.nodeId)
            .filter { it.frameType == type }
            .maxByOrNull { it.createdAt }
        val outboxId = existingRow?.outboxId ?: UUID.randomUUID().toString()
        if (existingRow != null) {
            db.outboxDao().upsert(
                existingRow.copy(
                    payload = payload,
                    lastError = if (me0 == null) {
                        "QUEUED_IDENTITY_PENDING"
                    } else {
                        "QUEUED"
                    }
                )
            )
        } else {
            db.outboxDao().upsert(
                OutboxEntity(
                    outboxId = outboxId,
                    peerNodeId = peer.nodeId,
                    frameType = type,
                    payload = payload,
                    nextRetryAt = System.currentTimeMillis() + 20_000,
                    lastError = if (me0 == null) {
                        "QUEUED_IDENTITY_PENDING"
                    } else {
                        "QUEUED"
                    }
                )
            )
        }
        me0 ?: return "identity not loaded yet; queued for retry"
        // Supersede any older duplicate contact rows for this peer+type.
        db.outboxDao().deleteDuplicates(peer.nodeId, type, outboxId)
        val frame = p2pEngine.signFrame(type, payload.toByteArray(Charsets.UTF_8))
        if (frame == null) {
            db.outboxDao().getForPeer(peer.nodeId)
                .firstOrNull { it.outboxId == outboxId }
                ?.let {
                    db.outboxDao().upsert(
                        it.copy(lastError = "SIGN_FAILED ts=${System.currentTimeMillis()}")
                    )
                }
            p2pEngine.recordSendDiagnostic(
                "sign failed peer=${peer.nodeId} type=$type; queued"
            )
            return "signing unavailable (identity material not loaded); queued"
        }
        val settings = settingsRepository.settingsFlow.first()
        val host = if (settings.torParanoidMode) peer.onionAddress else peer.ipAddress
        notePeerAttempt(peer.nodeId)
        val rtt = p2pEngine.sendToPeerBestEffort(
            peer.nodeId, host, peer.port, frame,
            settings.torSocksBridge, settings.torParanoidMode
        )
        if (rtt == null) {
            // Actual NACK reason from the peer, not a guess.
            val nack = p2pEngine.lastNackReasonFor("CONTACT:$requestId")
            forgetBundleKnownOnNack(peer.nodeId, nack)
            val reason = when {
                nack != null -> "peer NACK $nack; queued for retry"
                peer.isOnline ||
                    PresencePolicy.isOnline(peer.lastSeenAt, System.currentTimeMillis()) ->
                    "peer seen online but no route ACKed (endpoint/NAT); queued for retry"
                else ->
                    "peer offline / not found on DHT or LAN yet; queued for retry"
            }
            setQueuedReason(peer.nodeId, if (nack != null) "NACK:$nack" else "NO_ROUTE")
            db.outboxDao().getForPeer(peer.nodeId)
                .firstOrNull { it.outboxId == outboxId }
                ?.let {
                    db.outboxDao().upsert(
                        it.copy(
                            lastError = "${if (nack != null) "NACK:$nack" else "NO_ROUTE"} " +
                                "attempt=${it.attempts} ts=${System.currentTimeMillis()} $reason"
                        )
                    )
                }
            p2pEngine.recordSendDiagnostic(
                "contact $type peer=${peer.nodeId} queued: $reason"
            )
            return reason
        }
        // ACK proves they verified us: bundle-known from now on.
        notePeerHoldsOurBundle(peer.nodeId)
        db.outboxDao().delete(outboxId)
        markPeerOnline(peer.nodeId, rtt)
        return null
    }

    private suspend fun sendContactFrame(peer: PeerEntity, type: String, requestId: String): Boolean =
        sendContactFrameWithReason(peer, type, requestId) == null

    suspend fun updateIdentityProfile(
        displayName: String,
        bio: String,
        username: String? = null,
        profilePhotoUri: String? = null
    ) {
        val current = db.identityDao().getIdentity() ?: return
        val cleanUsername = (username ?: current.username).trim().lowercase()
            .removePrefix("@").filter { it.isLetterOrDigit() || it == '_' }
            .take(32)
        val updated = current.copy(
            displayName = displayName.trim().take(80).ifBlank { current.displayName },
            bio = bio.trim().take(300),
            username = cleanUsername,
            profilePhotoUri = profilePhotoUri ?: current.profilePhotoUri
        )
        db.identityDao().saveIdentity(updated)
        p2pEngine.setLocalIdentity(updated)
        // Propagate to accepted contacts over pairwise ratchet channels.
        val photoBytes = readAttachmentBytesCapped(updated.profilePhotoUri, 96 * 1024)
        val payload = JSONObject()
            .put("kind", "profile")
            .put("displayName", updated.displayName)
            .put("bio", updated.bio)
            .put("username", updated.username)
            .put("profileUpdatedAt", System.currentTimeMillis())
        if (photoBytes != null) {
            payload.put("photoB64", QuantumCryptoEngine.encodeBase64(photoBytes))
        }
        val acceptedIds = db.contactRequestDao().observeAllRequests().first()
            .filter { it.status == ContactRequestStatus.ACCEPTED }
            .map { it.peerNodeId }.toSet()
        db.peerDao().observeAllPeers().first()
            .filter { it.nodeId in acceptedIds && !it.blocked }
            .forEach { peer ->
                scope.launch { sendSecurePayload(peer, payload, messageId = null) }
            }
    }

    /**
     * Explicit identity regeneration. Refuses (returns false) when a
     * stored identity with a wrapped private bundle exists and
     * [confirmed] is false — silent regeneration changes the nodeId and
     * bricks every contact. On regeneration, ratchet sessions, outbox
     * and contact requests (all bound to the old identity) are cleared.
     */
    suspend fun regenerateIdentity(confirmed: Boolean = false): Boolean {
        val current = db.identityDao().getIdentity()
        if (current != null && current.privateKeyBundleWrapped.isNotBlank() && !confirmed) {
            _bootstrapError.value =
                "Identity regeneration requires explicit confirmation"
            return false
        }
        val material = IdentityCrypto.generate()
        val identity = buildIdentityEntity(
            material = material,
            displayName = current?.displayName ?: "Aether User",
            bio = current?.bio ?: "Serverless P2P messenger",
            onionAddress = current?.onionAddress ?: "",
            listenPort = current?.listenPort ?: 42420,
            createdAt = System.currentTimeMillis()
        )
        db.identityDao().saveIdentity(identity)
        db.ratchetSessionDao().deleteAllSessions()
        db.outboxDao().deleteAll()
        db.contactRequestDao().deleteAllRequests()
        db.pendingMessageOpDao().deleteAll()
        _identityChangedWarning.value =
            "Identity rotated — your node ID changed; contacts must re-add you."
        decryptTooFarFailures.clear()
        peerHoldsOurBundle.clear()
        lastContactHandledMs.clear()
        lastReceiptSentMs.clear()
        _queuedReasons.value = emptyMap()
        identityMaterial = material
        sessionManager = SecureSessionManager(material, identity.nodeId)
        p2pEngine.setIdentityMaterial(material)
        p2pEngine.setLocalIdentity(identity)
        p2pEngine.refreshGlobalNat()
        _bootstrapError.value = null
        return true
    }

    suspend fun addDirectPeer(name: String, ip: String, port: Int, nodeId: String): String {
        val cleanNodeId = nodeId.trim().lowercase()
        if (!NodeIdPolicy.isValidNodeId(cleanNodeId)) {
            p2pEngine.recordSendDiagnostic(
                "addDirectPeer rejected invalid nodeId (need 40 hex): $cleanNodeId"
            )
            return ""
        }
        if (NodeIdPolicy.canonical(db.identityDao().getIdentity()?.nodeId) == cleanNodeId) {
            _qrRejection.value = "That is your own node ID"
            return ""
        }
        val peer = upsertPeerFromContact(
            cleanNodeId, name.ifBlank { "Peer ${cleanNodeId.take(6)}" },
            ip.trim(), if (port > 0) port else 42420, "",
            db.peerDao().getPeer(cleanNodeId)?.publicBundle ?: ""
        )
        val chat = ensureDirectChat(peer)
        val existingReq = db.contactRequestDao().getRequestByPeer(cleanNodeId)
        // Mutual add: they already asked us — accept instead of
        // overwriting their pending incoming row.
        if (existingReq?.status == ContactRequestStatus.PENDING &&
            existingReq.direction == ContactRequestDirection.INCOMING
        ) {
            return acceptContactRequestEntity(existingReq)
        }
        // Route through outgoing PENDING + CONTACT_REQ flow (v1.1.6):
        // HELLO alone never created a request the peer could accept.
        // Reuse the existing requestId (no rotation); fresh only
        // after a DECLINE, where the same id would auto-decline.
        val requestId = if (existingReq != null &&
            existingReq.status != ContactRequestStatus.DECLINED
        ) {
            existingReq.requestId
        } else {
            UUID.randomUUID().toString()
        }
        if (existingReq?.status == ContactRequestStatus.ACCEPTED) {
            // Re-introduction: they may have lost the accept.
            scope.launch { sendContactFrame(peer, "CONTACT_REQ", requestId) }
        }
        if (existingReq?.status != ContactRequestStatus.ACCEPTED) {
            val now = System.currentTimeMillis()
            upsertRequestRow(
                ContactRequestEntity(
                    requestId = requestId,
                    peerNodeId = cleanNodeId,
                    displayName = peer.displayName,
                    ipAddress = peer.ipAddress,
                    port = peer.port,
                    onionAddress = peer.onionAddress,
                    publicKeyHex = "",
                    publicBundle = peer.publicBundle,
                    direction = ContactRequestDirection.OUTGOING,
                    status = ContactRequestStatus.PENDING,
                    createdAt = existingReq?.createdAt ?: now,
                    updatedAt = now
                )
            )
            db.contactRequestDao().deleteOtherRequestsForPeer(cleanNodeId, requestId)
        }
        scope.launch {
            val me = db.identityDao().getIdentity() ?: return@launch
            val payload = JSONObject()
                .put("name", me.displayName)
                .put("port", p2pEngine.telemetry.value.listenPort)
                .put("bundle", me.publicBundle)
                .put("onion", me.onionAddress)
                .toString()
            val frame = p2pEngine.signFrame("HELLO", payload.toByteArray(Charsets.UTF_8))
            if (frame != null && ip.isNotBlank()) {
                p2pEngine.sendPeerFrame(ip.trim(), if (port > 0) port else 42420, frame, false)
            }
            if (existingReq?.status != ContactRequestStatus.ACCEPTED) {
                sendContactFrame(peer, "CONTACT_REQ", requestId)
            }
        }
        return chat.chatId
    }

    suspend fun createConversation(
        title: String,
        type: ChatType,
        selfDestructSeconds: Int,
        memberNodeIds: List<String> = emptyList()
    ): String {
        val me0 = db.identityDao().getIdentity()
        val distinctMembers = memberNodeIds.distinct()
            .filter { it != me0?.nodeId && NodeIdPolicy.isValidNodeId(it) }
        val directPeerId = if (type == ChatType.DIRECT || type == ChatType.SECRET) {
            distinctMembers.firstOrNull()
        } else {
            null
        }
        if ((type == ChatType.DIRECT || type == ChatType.SECRET) &&
            directPeerId == null
        ) {
            // A secret/direct room without a peer is a dead room; refuse
            // to create it instead of faking a conversation.
            return ""
        }
        val chatId = if (type == ChatType.SECRET) {
            "secret_${directPeerId!!.take(16)}"
        } else if (type == ChatType.DIRECT) {
            directChatId(directPeerId!!)
        } else {
            "chat_${UUID.randomUUID().toString().take(12)}"
        }
        if (type == ChatType.DIRECT || type == ChatType.SECRET) {
            db.chatDao().getChat(chatId)?.let { return it.chatId }
        }
        val folder = when (type) {
            ChatType.GROUP -> ChatFolder.GROUPS
            ChatType.CHANNEL -> ChatFolder.CHANNELS
            ChatType.VAULT -> ChatFolder.VAULT
            else -> ChatFolder.DIRECT
        }
        val directPeer = directPeerId?.let { db.peerDao().getPeer(it) }
        db.chatDao().upsertChat(
            ChatEntity(
                chatId = chatId,
                title = title.ifBlank {
                    directPeer?.displayName ?: "Conversation"
                },
                subtitle = when (type) {
                    ChatType.CHANNEL -> "Channel • only admins post"
                    ChatType.SECRET -> "Secret chat • end-to-end encrypted"
                    ChatType.DIRECT -> "End-to-end encrypted"
                    else -> "Group • end-to-end encrypted"
                },
                type = type,
                peerNodeId = directPeerId,
                folder = folder,
                lastMessagePreview = "",
                lastMessageTime = System.currentTimeMillis(),
                unreadCount = 0,
                isPinned = false,
                isMuted = false,
                selfDestructSeconds = selfDestructSeconds,
                chainHeadHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
                blockHeight = 0L,
                memberCount = distinctMembers.size + 1,
                avatarColorHex = avatarColorFor(chatId)
            )
        )
        val me = db.identityDao().getIdentity()
        if (type == ChatType.GROUP || type == ChatType.CHANNEL) {
            val allMembers = (distinctMembers + listOfNotNull(me?.nodeId)).distinct()
            me?.nodeId?.let { myId ->
                db.groupMemberDao().upsert(
                    GroupMemberEntity(chatId, myId, role = "owner")
                )
            }
            distinctMembers.forEach { memberId ->
                db.groupMemberDao().upsert(
                    GroupMemberEntity(chatId, memberId, role = "member")
                )
            }
            val roles = JSONObject()
            allMembers.forEach { memberId ->
                roles.put(memberId, if (memberId == me?.nodeId) "owner" else "member")
            }
            // Invite members over their pairwise ratchet channels.
            val invite = JSONObject()
                .put("kind", "group_invite")
                .put("chatId", chatId)
                .put("title", title)
                .put("type", type.name)
                .put("members", JSONArray(allMembers))
                .put("roles", roles)
            distinctMembers.forEach { memberId ->
                val peer = db.peerDao().getPeer(memberId)
                if (peer != null && !peer.blocked) {
                    scope.launch { sendSecurePayload(peer, invite) }
                }
            }
        }
        return chatId
    }

    // ---------- sending messages ----------

    suspend fun sendMessage(
        chatId: String,
        content: String,
        messageType: MessageType,
        attachmentUri: String? = null,
        attachmentName: String? = null,
        attachmentCid: String? = null,
        attachmentSizeBytes: Long = 0L,
        voiceDurationSec: Int = 0,
        replyToMessageId: String? = null,
        replyToPreview: String? = null,
        forwardedFrom: String = "",
        scheduledAtMs: Long = 0L,
        wireKind: String = "msg"
    ) {
        val identity = db.identityDao().getIdentity() ?: return
        val chat = db.chatDao().getChat(chatId) ?: return
        val now = System.currentTimeMillis()
        val messageId = UUID.randomUUID().toString()
        val latest = db.messageDao().getLatestMessage(chatId)
        val nextIndex = (latest?.blockIndex ?: -1L) + 1
        val prevHash = latest?.blockHash ?: QuantumCryptoEngine.GENESIS_PREV_HASH
        val blockHash = QuantumCryptoEngine.computeBlockHash(
            nextIndex, prevHash, identity.nodeId, now,
            QuantumCryptoEngine.sha256Hex("${identity.nodeId}|$now|$content")
        )
        val isLocalOnly = chat.type == ChatType.VAULT || messageType == MessageType.SYSTEM ||
            messageType == MessageType.CALL_LOG
        val isScheduled = scheduledAtMs > now + 1_000 && !isLocalOnly
        var localFailure: String? = null
        if (chat.type == ChatType.CHANNEL) {
            val members = db.groupMemberDao().getMembers(chatId)
            val hasPrivileged = members.any { it.role in setOf("owner", "admin") }
            val myRole = members.firstOrNull {
                it.peerNodeId == identity.nodeId
            }?.role
            if (hasPrivileged && myRole !in setOf("owner", "admin")) {
                localFailure = "FAILED"
            }
        }
        if ((chat.type == ChatType.DIRECT || chat.type == ChatType.SECRET) &&
            chat.peerNodeId != null && chat.peerNodeId != identity.nodeId
        ) {
            val peer = db.peerDao().getPeer(chat.peerNodeId)
            if (peer == null || peer.blocked) localFailure = "FAILED"
        }
        if (chat.type == ChatType.GROUP || chat.type == ChatType.CHANNEL) {
            val others = db.groupMemberDao().getMembers(chatId)
                .map { it.peerNodeId }.filter { it != identity.nodeId }
            if (others.isEmpty()) localFailure = "FAILED"
        }
        val message = MessageEntity(
            messageId = messageId,
            chatId = chatId,
            senderNodeId = identity.nodeId,
            senderName = identity.displayName,
            isFromMe = true,
            content = content,
            messageType = messageType,
            attachmentUri = attachmentUri,
            attachmentCid = attachmentCid,
            attachmentName = attachmentName,
            attachmentSizeBytes = attachmentSizeBytes,
            voiceDurationSec = voiceDurationSec,
            replyToMessageId = replyToMessageId,
            replyToPreview = replyToPreview,
            timestamp = now,
            expiresAt = if (chat.selfDestructSeconds > 0) now + chat.selfDestructSeconds * 1000L else null,
            blockIndex = nextIndex,
            prevBlockHash = prevHash,
            blockHash = blockHash,
            deliveryStatus = when {
                localFailure != null -> localFailure
                isScheduled -> "SCHEDULED"
                isLocalOnly -> "SENT"
                else -> "SENDING"
            },
            forwardedFrom = forwardedFrom.take(80),
            scheduledAtMs = if (isScheduled) scheduledAtMs else 0L
        )
        db.messageDao().insertMessage(message)
        db.chatDao().upsertChat(
            chat.copy(
                lastMessagePreview = previewFor(message),
                lastMessageTime = now,
                chainHeadHash = blockHash,
                blockHeight = nextIndex + 1
            )
        )
        if (isLocalOnly || isScheduled || localFailure != null) return

        val isMedia = messageType in listOf(
            MessageType.VOICE, MessageType.IMAGE, MessageType.VIDEO, MessageType.FILE
        )
        val payload = JSONObject()
            .put("kind", if (isMedia) "media" else wireKind)
            .put("messageId", messageId)
            .put("content", content)
            .put("type", messageType.name)
            .put("ts", now)
            .put("expiresInSec", chat.selfDestructSeconds)
        if (replyToMessageId != null) payload.put("replyToId", replyToMessageId)
        if (replyToPreview != null) payload.put("replyPreview", replyToPreview)
        if (forwardedFrom.isNotBlank()) {
            payload.put("forwardedFrom", forwardedFrom.take(80))
        }
        if (isMedia) {
            payload.put("mediaType", messageType.name)
            payload.put("fileName", attachmentName ?: "media.bin")
            payload.put("caption", content)
            payload.put("voiceSec", voiceDurationSec)
            if (attachmentCid != null) payload.put("cid", attachmentCid)
            // Inline bytes for small media; larger files are pulled by pieces.
            val bytes = readAttachmentBytesCapped(attachmentUri, INLINE_MEDIA_MAX_BYTES)
            val totalSize = when {
                attachmentSizeBytes > 0 -> attachmentSizeBytes
                bytes != null -> bytes.size.toLong()
                else -> 0L
            }
            payload.put("totalSize", totalSize)
            if (bytes != null && totalSize <= INLINE_MEDIA_MAX_BYTES) {
                payload.put("dataB64", QuantumCryptoEngine.encodeBase64(bytes))
            }
            if (attachmentCid != null) {
                val swarm = db.swarmFileDao().getFile(attachmentCid)
                if (swarm != null) {
                    payload.put("pieceSize", swarm.pieceSizeBytes)
                    payload.put("pieceHashes", JSONArray(pieceHashesFor(swarm)))
                }
            }
        }

        when (chat.type) {
            ChatType.DIRECT, ChatType.SECRET -> {
                val peerNodeId = chat.peerNodeId ?: run {
                    db.messageDao().updateDeliveryStatus(messageId, "FAILED")
                    return
                }
                if (peerNodeId == identity.nodeId) {
                    db.messageDao().updateDeliveryStatus(messageId, "SENT")
                    return
                }
                val peer = db.peerDao().getPeer(peerNodeId)
                if (peer == null) {
                    db.messageDao().updateDeliveryStatus(messageId, "FAILED")
                    return
                }
                scope.launch { sendSecurePayload(peer, payload, messageId) }
            }
            ChatType.GROUP, ChatType.CHANNEL -> {
                val members = db.groupMemberDao().getMembers(chatId)
                    .map { it.peerNodeId }
                    .filter { it != identity.nodeId }
                if (members.isEmpty()) {
                    // Empty room: honest FAILED, never fake SENT.
                    db.messageDao().updateDeliveryStatus(messageId, "FAILED")
                    return
                }
                val groupPayload = JSONObject(payload.toString())
                    .put("groupChatId", chatId)
                    .put("groupTitle", chat.title)
                    .put("groupType", chat.type.name)
                    .put("groupMembers", JSONArray(members + identity.nodeId))
                val memberPeers = members.mapNotNull { db.peerDao().getPeer(it) }
                    .filter { !it.blocked }
                if (memberPeers.isEmpty()) {
                    db.messageDao().updateDeliveryStatus(messageId, "FAILED")
                    return
                }
                memberPeers.forEach { peer ->
                    scope.launch { sendSecurePayload(peer, groupPayload, messageId) }
                }
            }
            ChatType.VAULT -> Unit
        }
    }

    private suspend fun pieceHashesFor(swarm: SwarmFileEntity): List<String> {
        val uri = swarm.localUri ?: return emptyList()
        val hashes = mutableListOf<String>()
        for (index in 0 until swarm.totalPieces) {
            val bytes = FileChunker.readPieceBytes(context, uri, index, swarm.pieceSizeBytes)
                ?: return emptyList()
            hashes += QuantumCryptoEngine.sha256(bytes).toHex()
        }
        return hashes
    }

    private fun readAttachmentBytesCapped(uriOrPath: String?, maxBytes: Int): ByteArray? {
        if (uriOrPath.isNullOrBlank()) return null
        return runCatching {
            val input = if (uriOrPath.startsWith("content://") || uriOrPath.startsWith("file://")) {
                context.contentResolver.openInputStream(Uri.parse(uriOrPath))
            } else {
                File(uriOrPath).takeIf { it.exists() }?.inputStream()
            } ?: return null
            input.use { stream ->
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(64 * 1024)
                var total = 0
                while (true) {
                    val read = stream.read(buffer)
                    if (read <= 0) break
                    total += read
                    if (total > maxBytes) return null
                    out.write(buffer, 0, read)
                }
                out.toByteArray()
            }
        }.getOrNull()
    }

    // ---------- contact requests ----------

    suspend fun sendContactRequest(
        alias: String,
        hostOrOnion: String,
        port: Int,
        peerNodeId: String
    ): Pair<Boolean, String> {
        val cleanNodeId = peerNodeId.trim().lowercase()
        if (!NodeIdPolicy.isValidNodeId(cleanNodeId)) {
            return false to "Peer node ID must be 40 hex characters"
        }
        if (NodeIdPolicy.canonical(db.identityDao().getIdentity()?.nodeId) == cleanNodeId) {
            return false to "That is your own node ID"
        }
        val isOnion = hostOrOnion.endsWith(".onion", true)
        val peer = upsertPeerFromContact(
            cleanNodeId,
            alias.ifBlank { "Peer ${cleanNodeId.take(6)}" },
            if (isOnion) "" else hostOrOnion.trim(),
            if (port > 0) port else 42420,
            if (isOnion) hostOrOnion.trim() else "",
            db.peerDao().getPeer(cleanNodeId)?.publicBundle ?: ""
        )
        val existingReq = db.contactRequestDao().getRequestByPeer(cleanNodeId)
        // Mutual add: accept their pending incoming request instead of
        // overwriting it with our outgoing one.
        if (existingReq?.status == ContactRequestStatus.PENDING &&
            existingReq.direction == ContactRequestDirection.INCOMING
        ) {
            acceptContactRequestEntity(existingReq)
            return true to "Contact accepted (mutual request)"
        }
        // Already accepted: re-introduce (peer may have lost accept),
        // never downgrade our row.
        if (existingReq?.status == ContactRequestStatus.ACCEPTED) {
            scope.launch {
                sendContactFrame(peer, "CONTACT_REQ", existingReq.requestId)
                retryOutbox(forcePeerNodeId = cleanNodeId)
            }
            return true to "Already accepted — re-introduction sent"
        }
        val requestId = if (existingReq?.status == ContactRequestStatus.DECLINED) {
            UUID.randomUUID().toString()
        } else {
            existingReq?.requestId ?: UUID.randomUUID().toString()
        }
        val now = System.currentTimeMillis()
        upsertRequestRow(
            ContactRequestEntity(
                requestId = requestId,
                peerNodeId = cleanNodeId,
                displayName = peer.displayName,
                ipAddress = peer.ipAddress,
                port = peer.port,
                onionAddress = peer.onionAddress,
                publicKeyHex = "",
                publicBundle = peer.publicBundle,
                direction = ContactRequestDirection.OUTGOING,
                status = ContactRequestStatus.PENDING,
                createdAt = existingReq?.createdAt ?: now,
                updatedAt = now
            )
        )
        db.contactRequestDao().deleteOtherRequestsForPeer(cleanNodeId, requestId)
        val failureReason = sendContactFrameWithReason(peer, "CONTACT_REQ", requestId)
        return if (failureReason == null) {
            true to "Contact request sent"
        } else {
            true to "Contact request queued — $failureReason"
        }
    }

    suspend fun acceptContactRequest(requestId: String): String? {
        val req = db.contactRequestDao().getRequestById(requestId) ?: return null
        return acceptContactRequestEntity(req)
    }

    suspend fun acceptContactRequestByPeer(peerNodeId: String): String? {
        val req = db.contactRequestDao().getRequestByPeer(peerNodeId) ?: return null
        return acceptContactRequestEntity(req)
    }

    private suspend fun acceptContactRequestEntity(req: ContactRequestEntity): String {
        updateRequestStatus(
            req.peerNodeId, ContactRequestStatus.ACCEPTED, System.currentTimeMillis()
        )
        CallNotificationManager.dismissContactRequestNotification(context, req.peerNodeId)
        val (host, port) = contactEndpoint(req)
        val peer = upsertPeerFromContact(
            req.peerNodeId, req.displayName,
            host, port,
            req.onionAddress, req.publicBundle
        )
        val chat = ensureDirectChat(peer)
        scope.launch {
            deleteQueuedContactRows(req.peerNodeId, "CONTACT_REQ", "CONTACT_DECLINE")
            sendContactFrame(peer, "CONTACT_ACCEPT", req.requestId)
            retryOutbox(forcePeerNodeId = req.peerNodeId)
        }
        return chat.chatId
    }

    suspend fun declineContactRequest(requestId: String) {
        val req = db.contactRequestDao().getRequestById(requestId) ?: return
        declineContactRequestEntity(req)
    }

    suspend fun declineContactRequestByPeer(peerNodeId: String) {
        val req = db.contactRequestDao().getRequestByPeer(peerNodeId) ?: return
        declineContactRequestEntity(req)
    }

    private suspend fun declineContactRequestEntity(req: ContactRequestEntity) {
        updateRequestStatus(
            req.peerNodeId, ContactRequestStatus.DECLINED, System.currentTimeMillis()
        )
        CallNotificationManager.dismissContactRequestNotification(context, req.peerNodeId)
        val (host, port) = contactEndpoint(req)
        val peer = db.peerDao().getPeer(req.peerNodeId) ?: upsertPeerFromContact(
            req.peerNodeId, req.displayName, host, port,
            req.onionAddress, req.publicBundle
        )
        scope.launch { sendContactFrame(peer, "CONTACT_DECLINE", req.requestId) }
    }

    suspend fun deleteContactRequest(requestId: String) {
        db.contactRequestDao().deleteRequest(requestId)
    }

    // ---------- call signaling (inside ratchet channel) ----------

    /**
     * Fresh route preparation immediately before call setup: re-run STUN +
     * DHT re-announce (our reflexive endpoint may be stale after a
     * WiFi->mobile-data switch), resolve the peer's newest DHT endpoint,
     * and start synchronized hole-punch bursts. Both sides do this (caller
     * on dial, callee on OFFER), so NAT mappings open simultaneously —
     * the condition hole punching and ICE prflx learning need on carrier
     * NAT. Without it, mobile-data calls failed at the initial check
     * while messaging (which retries) eventually worked.
     */
    fun prepareCallRoute(peerNodeId: String) {
        runCatching { p2pEngine.refreshGlobalNat() }
            .onFailure { android.util.Log.w("AetherCall", "refreshGlobalNat failed: ${it.message}") }
        runCatching { punchPeerForCall(peerNodeId) }
        scope.launch {
          try {
            val resolvedWithVotes = runCatching {
                p2pEngine.globalTransport.resolvePeerViaPublicDhtWithVotes(peerNodeId)
            }.getOrDefault(emptyList())
            val peer = db.peerDao().getPeer(peerNodeId)
            val withVotes = resolvedWithVotes.mapNotNull { (addr, votes) ->
                addr.address?.hostAddress?.let { (it to addr.port) to votes }
            }
            val ranked = EndpointPolicy.rankResolvedEndpoints(
                withVotes.map { it.first },
                p2pEngine.globalTransport.dhtPeers[peerNodeId],
                votes = withVotes.toMap()
            )
            // Register only after ACK: DHT-resolved endpoints are
            // unverified hints; punching them lets PUNCH_ACK/HELLO
            // (authenticated) register the real route. Registering
            // hints directly poisoned the candidate (verified flag).
            val me = db.identityDao().getIdentity()
            val myPort = p2pEngine.telemetry.value.listenPort
            val punchTargets = ranked.take(8).filter { (ip, port) ->
                ranked.none { (h, p) -> !EndpointPolicy.isPoisonPublicPair(h, p) } ||
                    !EndpointPolicy.isPoisonPublicPair(ip, port)
            }
            for ((ip, port) in punchTargets) {
                if (me != null) {
                    p2pEngine.globalTransport.punchEndpoint(ip, port, me.nodeId, myPort)
                }
            }
            p2pEngine.recordSendDiagnostic(
                "prepareCallRoute peer=${peerNodeId.take(8)} dhtRanked=${ranked.size} " +
                    "endpoints=" + ranked.take(4).joinToString(",") { "${it.first}:${it.second}" }
            )
            punchPeerForCall(peerNodeId)
          } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
          } catch (t: Throwable) {
            android.util.Log.w("AetherCall", "prepareCallRoute failed: ${t.message}")
          }
        }
    }

    /** Repeated punch bursts over ~10s while ICE checks run. */
    private fun punchPeerForCall(peerNodeId: String) {
        scope.launch {
          try {
            repeat(5) {
                val peer = db.peerDao().getPeer(peerNodeId)
                val candidate = p2pEngine.globalTransport.dhtPeers[peerNodeId]
                val me = db.identityDao().getIdentity()
                val myPort = p2pEngine.telemetry.value.listenPort
                if (me != null) {
                    // Authenticated first, LAN, public, row primary;
                    // poison skipped when an alternative exists.
                    val endpoints = EndpointPolicy.punchEndpoints(
                        candidate, peer?.ipAddress, peer?.port ?: 0,
                        localLanIp = p2pEngine.telemetry.value.localLanIp
                    )
                    for ((host, port) in endpoints) {
                        p2pEngine.globalTransport.punchEndpoint(host, port, me.nodeId, myPort)
                    }
                }
                delay(2_000)
            }
          } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
          } catch (t: Throwable) {
            android.util.Log.w("AetherCall", "punchPeerForCall failed: ${t.message}")
          }
        }
    }

    suspend fun sendCallSignal(peerNodeId: String?, isVideo: Boolean, isEnd: Boolean) {
        sendCallSignal(peerNodeId, isVideo, if (isEnd) "END" else "INVITE")
    }

    suspend fun sendCallSignal(peerNodeId: String?, isVideo: Boolean, action: String) {
        sendCallPayload(
            peerNodeId,
            JSONObject()
                .put("kind", "call")
                .put("action", action)
                .put("isVideo", isVideo)
                .put("callId", "")
        )
    }

    suspend fun sendCallPayload(peerNodeId: String?, payload: JSONObject) {
        // Call signaling must never crash the process, and must never run
        // on the caller's (main) thread: ratchet crypto, Tor SOCKS
        // blocking sockets and DHT fallback all belong on IO — on main
        // the DHT path died silently with NetworkOnMainThread.
        runCatching {
            kotlinx.coroutines.withContext(Dispatchers.IO) {
                sendCallPayloadInternal(peerNodeId, payload)
            }
        }.onFailure { android.util.Log.w("AetherCall", "sendCallPayload failed: ${it.message}") }
    }

    private suspend fun sendCallPayloadInternal(peerNodeId: String?, payload: JSONObject) {
        if (peerNodeId.isNullOrBlank()) return
        val peer = db.peerDao().getPeer(peerNodeId) ?: return
        if (peer.blocked) return
        if (!payload.has("kind")) payload.put("kind", "call")
        val action = payload.optString("action")
        if (action == "END" || action.isBlank()) {
            sendSecurePayload(peer, payload)
            return
        }
        // Call setup signaling must not sit in the outbox: a stale OFFER/ICE
        // delivered minutes later is worse than none. Retry immediately
        // with backoff, refreshing NAT/DHT routes between attempts — this
        // is what made mobile-data calls fail at the initial check while
        // manual "refresh network" fixed them.
        // Encrypt ONCE, resend the SAME envelope on every retry. The old
        // loop re-encrypted per attempt, burning 3 ratchet counters per
        // call signal; offline-call retries could burn >256 counters and
        // permanently brick the session (MAX_SKIP on the receiver).
        val envelope = runCatching { encryptSecureEnvelope(peer, payload) }.getOrNull()
        if (envelope == null) {
            _callSignalingWarning.value =
                "Signaling not ACKed: session/encrypt error"
            p2pEngine.recordSendDiagnostic(
                "call signaling encrypt failed peer=${peerNodeId.take(8)} action=$action"
            )
            return
        }
        var attempt = 0
        while (attempt < CALL_SIGNAL_ATTEMPTS) {
            val freshPeer = db.peerDao().getPeer(peerNodeId) ?: peer
            if (deliverEnvelope(freshPeer, envelope, messageId = null, queueOnFailure = false)) {
                _callSignalingWarning.value = null
                return
            }
            attempt++
            if (attempt < CALL_SIGNAL_ATTEMPTS) {
                if (attempt == 2) runCatching { p2pEngine.refreshGlobalNat() }
                // Fast profile: sub-second backoff, ~4s total budget.
                delay(250L * attempt + (peerNodeId.hashCode() and 0x7F))
            }
        }
        // Short-TTL queue instead of dropping: a sighting/outbox pass
        // within the TTL can still deliver the OFFER/ICE; after the TTL
        // the entry is discarded (stale signaling is worse than none).
        db.outboxDao().upsert(
            OutboxEntity(
                outboxId = UUID.randomUUID().toString(),
                peerNodeId = peerNodeId,
                frameType = "CALL_SIGNAL",
                payload = envelope,
                nextRetryAt = System.currentTimeMillis() + 5_000,
                lastError = "NO_ROUTE"
            )
        )
        _callSignalingWarning.value =
            "Signaling not ACKed yet — queued briefly, retrying"
        p2pEngine.recordSendDiagnostic(
            "call signaling not ACKed peer=${peerNodeId.take(8)} action=$action; TTL-queued"
        )
    }

    // ---------- chat actions ----------

    // ---------- message edit / delete (v1.1.8) ----------

    private suspend fun refreshChatPreview(chatId: String) {
        val chat = db.chatDao().getChat(chatId) ?: return
        val latest = db.messageDao().getLatestVisibleMessage(chatId)
        db.chatDao().upsertChat(
            chat.copy(
                lastMessagePreview = latest?.let { previewFor(it) } ?: "",
                lastMessageTime = latest?.timestamp ?: chat.lastMessageTime
            )
        )
    }

    private suspend fun fanOutMessageOp(chat: ChatEntity, payload: JSONObject) {
        val me = db.identityDao().getIdentity() ?: return
        when (chat.type) {
            ChatType.DIRECT, ChatType.SECRET -> {
                val peerId = chat.peerNodeId ?: return
                if (peerId == me.nodeId) return
                val peer = db.peerDao().getPeer(peerId) ?: return
                // messageId=null in outbox: passing the original id would
                // downgrade its delivery status / let a receipt delete
                // the queued op row.
                sendSecurePayload(peer, payload, messageId = null)
            }
            ChatType.GROUP, ChatType.CHANNEL -> {
                val members = db.groupMemberDao().getMembers(chat.chatId)
                    .map { it.peerNodeId }.filter { it != me.nodeId }
                val groupPayload = JSONObject(payload.toString())
                    .put("groupChatId", chat.chatId)
                members.forEach { memberId ->
                    val peer = db.peerDao().getPeer(memberId) ?: return@forEach
                    scope.launch { sendSecurePayload(peer, groupPayload, messageId = null) }
                }
            }
            ChatType.VAULT -> Unit
        }
    }

    /** Returns null on success, else a user-visible reason. */
    suspend fun editMessage(message: MessageEntity, newContent: String): String? {
        val trimmed = newContent.trim()
        if (trimmed.isEmpty()) return "Message cannot be empty"
        val current = db.messageDao().getMessage(message.messageId) ?: return "Message not found"
        val now = System.currentTimeMillis()
        if (!MessageOpsPolicy.canEditLocally(current.isFromMe, current.timestamp, current.deletedAt, now)) {
            return "Messages can only be edited within 24 hours"
        }
        db.messageDao().applyEdit(current.messageId, trimmed, now)
        db.messageDao().updateReplyPreviews(current.messageId, trimmed.take(60))
        refreshChatPreview(current.chatId)
        val chat = db.chatDao().getChat(current.chatId) ?: return null
        scope.launch {
            fanOutMessageOp(
                chat,
                JSONObject().put("kind", "edit").put("messageId", current.messageId)
                    .put("content", trimmed).put("editedAt", now)
            )
        }
        return null
    }

    suspend fun deleteMessageForEveryone(message: MessageEntity): String? {
        val current = db.messageDao().getMessage(message.messageId) ?: return "Message not found"
        if (!current.isFromMe) return "Only the sender can delete for everyone"
        val now = System.currentTimeMillis()
        // Purge a still-queued original first so it cannot deliver
        // after the delete op.
        db.outboxDao().deleteForMessage(current.messageId)
        db.messageDao().applyDeleteTombstone(current.messageId, now)
        db.messageDao().updateReplyPreviews(
            current.messageId, MessageOpsPolicy.TOMBSTONE_PREVIEW
        )
        refreshChatPreview(current.chatId)
        val chat = db.chatDao().getChat(current.chatId) ?: return null
        scope.launch {
            fanOutMessageOp(
                chat,
                JSONObject().put("kind", "delete").put("messageId", current.messageId)
                    .put("deletedAt", now)
            )
        }
        return null
    }

    suspend fun deleteMessageForMe(message: MessageEntity) {
        val current = db.messageDao().getMessage(message.messageId) ?: return
        db.messageDao().hideForMe(current.messageId)
        refreshChatPreview(current.chatId)
    }

    private suspend fun handleMessageEdit(sender: PeerEntity, payload: JSONObject) {
        val messageId = payload.optString("messageId").takeIf { it.isNotBlank() } ?: return
        val content = payload.optString("content")
        val editedAt = payload.optLong("editedAt", 0L)
        if (editedAt <= 0L) return
        val target = db.messageDao().getMessage(messageId)
        val decision = MessageOpsPolicy.decideEdit(
            targetKnown = target != null,
            targetSenderNodeId = target?.senderNodeId,
            opSenderNodeId = sender.nodeId,
            targetTs = target?.timestamp ?: 0L,
            currentEditedAt = target?.editedAt ?: 0L,
            targetDeletedAt = target?.deletedAt ?: 0L,
            editedAt = editedAt,
            nowMs = System.currentTimeMillis()
        )
        when (decision) {
            MessageOpsPolicy.Decision.APPLY -> {
                db.messageDao().applyEdit(messageId, content, editedAt)
                db.messageDao().updateReplyPreviews(messageId, content.take(60))
                target?.let { refreshChatPreview(it.chatId) }
            }
            MessageOpsPolicy.Decision.PENDING_UNKNOWN -> {
                trimPendingOps()
                db.pendingMessageOpDao().upsert(
                    PendingMessageOpEntity(
                        opId = "edit:$messageId:$editedAt", messageId = messageId,
                        senderNodeId = sender.nodeId, kind = "edit",
                        content = content, opAt = editedAt
                    )
                )
            }
            else -> p2pEngine.recordSendDiagnostic(
                "edit rejected peer=${sender.nodeId} msg=$messageId decision=$decision"
            )
        }
    }

    private suspend fun handleMessageDelete(sender: PeerEntity, payload: JSONObject) {
        val messageId = payload.optString("messageId").takeIf { it.isNotBlank() } ?: return
        val deletedAt = payload.optLong("deletedAt", 0L)
        if (deletedAt <= 0L) return
        val target = db.messageDao().getMessage(messageId)
        val decision = MessageOpsPolicy.decideDelete(
            targetKnown = target != null,
            targetSenderNodeId = target?.senderNodeId,
            opSenderNodeId = sender.nodeId,
            targetDeletedAt = target?.deletedAt ?: 0L,
            deletedAt = deletedAt,
            nowMs = System.currentTimeMillis()
        )
        when (decision) {
            MessageOpsPolicy.Decision.APPLY -> {
                db.messageDao().applyDeleteTombstone(messageId, deletedAt)
                db.messageDao().updateReplyPreviews(
                    messageId, MessageOpsPolicy.TOMBSTONE_PREVIEW
                )
                target?.let { refreshChatPreview(it.chatId) }
            }
            MessageOpsPolicy.Decision.PENDING_UNKNOWN -> {
                trimPendingOps()
                db.pendingMessageOpDao().upsert(
                    PendingMessageOpEntity(
                        opId = "delete:$messageId:$deletedAt", messageId = messageId,
                        senderNodeId = sender.nodeId, kind = "delete", opAt = deletedAt
                    )
                )
            }
            MessageOpsPolicy.Decision.ALREADY_DELETED -> Unit // idempotent
            else -> p2pEngine.recordSendDiagnostic(
                "delete rejected peer=${sender.nodeId} msg=$messageId decision=$decision"
            )
        }
    }

    /** Apply edit/delete ops that arrived before their original. */
    private suspend fun applyPendingMessageOps(sender: PeerEntity, messageId: String) {
        val ops = db.pendingMessageOpDao().getForMessage(messageId)
        if (ops.isEmpty()) return
        ops.forEach { op ->
            if (NodeIdPolicy.canonical(op.senderNodeId) != NodeIdPolicy.canonical(sender.nodeId)) {
                return@forEach
            }
            when (op.kind) {
                "edit" -> handleMessageEdit(
                    sender,
                    JSONObject().put("messageId", messageId)
                        .put("content", op.content).put("editedAt", op.opAt)
                )
                "delete" -> handleMessageDelete(
                    sender,
                    JSONObject().put("messageId", messageId).put("deletedAt", op.opAt)
                )
            }
        }
        ops.filter { it.kind == "edit" || it.kind == "delete" }
            .forEach { db.pendingMessageOpDao().deleteOp(it.opId) }
    }

    private suspend fun trimPendingOps() {
        val count = db.pendingMessageOpDao().countAll()
        if (count >= FeaturePolicy.MAX_PENDING_OPS) {
            db.pendingMessageOpDao().deleteOldest(
                count - FeaturePolicy.MAX_PENDING_OPS + 1
            )
        }
    }

    suspend fun toggleReaction(message: MessageEntity, emoji: String) {
        val current = db.messageDao().getMessage(message.messageId) ?: message
        val me = db.identityDao().getIdentity() ?: return
        val userKey = me.nodeId.take(16)
        val (merged, added) = FeaturePolicy.toggleReaction(
            current.reactions, emoji, userKey
        )
        db.messageDao().updateReactions(current.messageId, merged)
        val chat = db.chatDao().getChat(current.chatId) ?: return
        scope.launch {
            fanOutMessageOp(
                chat,
                JSONObject().put("kind", "reaction")
                    .put("messageId", current.messageId).put("emoji", emoji)
                    .put("userKey", userKey).put("added", added)
            )
        }
    }

    suspend fun togglePinMessage(message: MessageEntity) {
        val current = db.messageDao().getMessage(message.messageId) ?: message
        val pinned = !current.isPinned
        db.messageDao().updatePinned(current.messageId, pinned)
        val chat = db.chatDao().getChat(current.chatId) ?: return
        scope.launch {
            fanOutMessageOp(
                chat,
                JSONObject().put("kind", "pin")
                    .put("messageId", current.messageId).put("pinned", pinned)
            )
        }
    }

    suspend fun setChatSelfDestruct(chatId: String, seconds: Int) {
        val chat = db.chatDao().getChat(chatId) ?: return
        val clean = seconds.coerceIn(0, 30 * 24 * 60 * 60)
        db.chatDao().setSelfDestruct(chatId, clean)
        scope.launch {
            fanOutMessageOp(
                chat,
                JSONObject().put("kind", "ttl")
                    .put("chatId", chatId).put("seconds", clean)
            )
        }
    }

    suspend fun clearChatUnread(chatId: String) {
        db.chatDao().clearUnread(chatId)
        scope.launch { sendReadReceipts(chatId) }
    }

    suspend fun verifyChatBlockchain(chatId: String): QuantumCryptoEngine.ChainVerificationResult {
        val messages = db.messageDao().getMessagesForChatOnce(chatId)
        return QuantumCryptoEngine.verifyConversationChain(
            messages.map {
                QuantumCryptoEngine.BlockCheckInput(
                    blockIndex = it.blockIndex,
                    prevBlockHash = it.prevBlockHash,
                    blockHash = it.blockHash,
                    senderNodeId = it.senderNodeId,
                    timestamp = it.timestamp,
                    content = it.content,
                    skipContentHash = MessageOpsPolicy.skipContentHash(
                        it.editedAt, it.deletedAt, it.hiddenForMe
                    )
                )
            }
        )
    }

    // ---------- media / swarm ----------

    suspend fun shareUriToSwarmAndChat(uri: Uri, chatId: String?, isImageHint: Boolean): SwarmFileEntity? {
        val settings = settingsRepository.settingsFlow.first()
        val localUri = copyUriToLocalMedia(uri, stripExif = settings.stripExifMetadata && isImageHint)
            ?: return null
        val swarm = FileChunker.ingestUriToSwarm(context, localUri, chatId) ?: return null
        val stored = swarm.copy(
            seedersCount = 1,
            isSeeding = settings.autoSeedSwarm,
            localUri = localUri.toString()
        )
        db.swarmFileDao().upsertFile(stored)
        if (chatId != null) {
            val type = when {
                isImageHint -> MessageType.IMAGE
                stored.mimeType.startsWith("video/") -> MessageType.VIDEO
                stored.mimeType.startsWith("image/") -> MessageType.IMAGE
                stored.mimeType.startsWith("audio/") -> MessageType.VOICE
                else -> MessageType.FILE
            }
            sendMessage(
                chatId = chatId,
                content = "",
                messageType = type,
                attachmentUri = localUri.toString(),
                attachmentName = stored.fileName,
                attachmentCid = stored.cid,
                attachmentSizeBytes = stored.totalSizeBytes
            )
        }
        return stored
    }

    private fun copyUriToLocalMedia(uri: Uri, stripExif: Boolean): Uri? {
        return runCatching {
            val name = resolveDisplayName(uri) ?: "media_${System.currentTimeMillis()}"
            val dir = File(context.filesDir, "chat_media").apply { mkdirs() }
            val out = File(dir, "${System.currentTimeMillis()}_${sanitizeFileName(name)}")
            if (stripExif) {
                val bitmap = context.contentResolver.openInputStream(uri)?.use {
                    BitmapFactory.decodeStream(it)
                }
                if (bitmap != null) {
                    out.outputStream().use { sink ->
                        bitmap.compress(Bitmap.CompressFormat.JPEG, 92, sink)
                    }
                    return Uri.fromFile(out)
                }
            }
            context.contentResolver.openInputStream(uri)?.use { input ->
                out.outputStream().use { sink -> input.copyTo(sink) }
            } ?: return null
            Uri.fromFile(out)
        }.getOrNull()
    }

    private fun resolveDisplayName(uri: Uri): String? {
        if (uri.scheme == "file") return File(uri.path ?: "").name
        return runCatching {
            context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (cursor.moveToFirst() && idx >= 0) cursor.getString(idx) else null
            }
        }.getOrNull()
    }

    suspend fun toggleSwarmPause(file: SwarmFileEntity) {
        val paused = !file.isPaused
        db.swarmFileDao().upsertFile(file.copy(isPaused = paused, isSeeding = !paused))
    }

    suspend fun toggleSwarmPin(file: SwarmFileEntity) {
        db.swarmFileDao().upsertFile(file.copy(isPinnedLocal = !file.isPinnedLocal))
    }

    suspend fun deleteSwarmFile(cid: String) {
        val file = db.swarmFileDao().getFile(cid)
        db.swarmFileDao().deleteFile(cid)
        val localUri = file?.localUri
        if (localUri != null && localUri.startsWith("file://")) {
            runCatching { File(Uri.parse(localUri).path ?: "").delete() }
        }
    }

    suspend fun verifySwarmFile(file: SwarmFileEntity): Pair<Boolean, Int> =
        FileChunker.verifySwarmIntegrity(context, file)

    suspend fun togglePeerVerified(peer: PeerEntity) {
        // Verified is earned by SAS comparison, never flipped manually.
        // Un-verifying remains allowed.
        if (peer.isVerified) {
            db.peerDao().setVerified(peer.nodeId, false)
        } else {
            p2pEngine.recordSendDiagnostic(
                "verified badge refused without SAS confirm peer=${peer.nodeId.take(8)}"
            )
        }
    }

    suspend fun sasCodeForPeer(peer: PeerEntity): String? {
        val me = db.identityDao().getIdentity() ?: return null
        if (me.publicBundle.isBlank() || peer.publicBundle.isBlank()) return null
        return FeaturePolicy.sasCode(me.publicBundle, peer.publicBundle)
    }

    suspend fun confirmSas(peer: PeerEntity, enteredCode: String): Boolean {
        val expected = sasCodeForPeer(peer) ?: return false
        val clean = enteredCode.trim().uppercase().replace(" ", "")
        val ok = clean == expected.replace("-", "") || clean == expected
        if (ok) db.peerDao().setVerified(peer.nodeId, true)
        return ok
    }

    // ---------- v1.2.0 features ----------

    suspend fun sendTyping(chatId: String, isTyping: Boolean) {
        val settings = settingsRepository.settingsFlow.first()
        if (!settings.typingIndicators) return
        val now = System.currentTimeMillis()
        val last = lastTypingSentMs[chatId] ?: 0L
        if (isTyping && !FeaturePolicy.typingShouldSend(last, now, true)) return
        lastTypingSentMs[chatId] = now
        val chat = db.chatDao().getChat(chatId) ?: return
        val me = db.identityDao().getIdentity() ?: return
        when (chat.type) {
            ChatType.DIRECT, ChatType.SECRET -> {
                val peerId = chat.peerNodeId ?: return
                val peer = db.peerDao().getPeer(peerId) ?: return
                if (peer.blocked) return
                p2pEngine.sendTyping(
                    peerId,
                    if (settings.torParanoidMode) peer.onionAddress else peer.ipAddress,
                    peer.port, chatId, isTyping
                )
            }
            ChatType.GROUP, ChatType.CHANNEL -> {
                db.groupMemberDao().getMembers(chatId)
                    .map { it.peerNodeId }
                    .filter { it != me.nodeId }
                    .forEach { memberId ->
                        val peer = db.peerDao().getPeer(memberId) ?: return@forEach
                        if (!peer.blocked) {
                            p2pEngine.sendTyping(
                                memberId,
                                if (settings.torParanoidMode) {
                                    peer.onionAddress
                                } else {
                                    peer.ipAddress
                                },
                                peer.port, chatId, isTyping
                            )
                        }
                    }
            }
            ChatType.VAULT -> Unit
        }
    }

    suspend fun dispatchDueScheduledMessages() {
        val due = db.messageDao().getDueScheduled(System.currentTimeMillis())
        val me = db.identityDao().getIdentity() ?: return
        due.forEach { message ->
            val chat = db.chatDao().getChat(message.chatId) ?: return@forEach
            val now = System.currentTimeMillis()
            val claimed = db.messageDao().markScheduledDispatching(
                message.messageId, "SENDING", now
            )
            if (claimed != 1) return@forEach
            val kind = when {
                FeaturePolicy.isStickerPayload(message.content) -> "sticker"
                runCatching { JSONObject(message.content) }.getOrNull()
                    ?.optString("kind") == "poll" -> "poll"
                else -> "msg"
            }
            val payload = JSONObject()
                .put("kind", kind)
                .put("messageId", message.messageId)
                .put("content", message.content)
                .put("type", message.messageType.name)
                .put("ts", now)
                .put("expiresInSec", chat.selfDestructSeconds)
            if (message.replyToMessageId != null) {
                payload.put("replyToId", message.replyToMessageId)
            }
            if (message.replyToPreview != null) {
                payload.put("replyPreview", message.replyToPreview)
            }
            if (message.forwardedFrom.isNotBlank()) {
                payload.put("forwardedFrom", message.forwardedFrom)
            }
            when (chat.type) {
                ChatType.DIRECT, ChatType.SECRET -> {
                    val peer = chat.peerNodeId?.let { db.peerDao().getPeer(it) }
                    if (peer == null || peer.blocked) {
                        db.messageDao().updateDeliveryStatus(message.messageId, "FAILED")
                    } else {
                        scope.launch {
                            sendSecurePayload(peer, payload, message.messageId)
                        }
                    }
                }
                ChatType.GROUP, ChatType.CHANNEL -> {
                    val members = db.groupMemberDao().getMembers(chat.chatId)
                        .map { it.peerNodeId }.filter { it != me.nodeId }
                    val peers = members.mapNotNull { db.peerDao().getPeer(it) }
                        .filter { !it.blocked }
                    if (peers.isEmpty()) {
                        db.messageDao().updateDeliveryStatus(message.messageId, "FAILED")
                    } else {
                        val groupPayload = JSONObject(payload.toString())
                            .put("groupChatId", chat.chatId)
                            .put("groupTitle", chat.title)
                            .put("groupType", chat.type.name)
                            .put("groupMembers", JSONArray(members + me.nodeId))
                        peers.forEach { peer ->
                            scope.launch {
                                sendSecurePayload(peer, groupPayload, message.messageId)
                            }
                        }
                    }
                }
                ChatType.VAULT -> db.messageDao().updateDeliveryStatus(
                    message.messageId, "SENT"
                )
            }
        }
    }

    suspend fun searchMessages(query: String): List<MessageEntity> {
        val clean = query.trim().replace("%", "").replace("_", "")
            .replace("\\", "")
        if (clean.length < 2) return emptyList()
        return db.messageDao().searchMessages(clean)
    }

    suspend fun searchPeers(query: String): List<PeerEntity> {
        val clean = query.trim().removePrefix("@")
            .replace("%", "").replace("_", "")
        if (clean.isBlank()) return emptyList()
        return db.peerDao().searchPeers(clean.lowercase())
    }

    suspend fun setChatArchived(chatId: String, archived: Boolean) =
        db.chatDao().setArchived(chatId, archived)

    suspend fun setChatPinned(chatId: String, pinned: Boolean) =
        db.chatDao().setPinned(chatId, pinned)

    /** mutedUntilMs is the single source of truth; isMuted is kept
     *  synced only as a display cache. Indefinite mute = MAX_VALUE. */
    suspend fun setChatMuted(chatId: String, muted: Boolean, untilMs: Long = 0L) =
        db.chatDao().setMuted(
            chatId, muted,
            if (!muted) 0L else if (untilMs > 0L) untilMs else Long.MAX_VALUE
        )

    suspend fun setChatDraft(chatId: String, draft: String) =
        db.chatDao().setDraft(chatId, draft.take(4_000))

    suspend fun setChatCustomFolder(chatId: String, folder: String) =
        db.chatDao().setCustomFolder(chatId, folder.trim().take(40))

    suspend fun setChatNotifications(chatId: String, enabled: Boolean) =
        db.chatDao().setNotificationsEnabled(chatId, enabled)

    suspend fun deleteChatLocal(chatId: String) {
        db.messageDao().deleteMessagesForChat(chatId)
        db.groupMemberDao().deleteForChat(chatId)
        db.chatDao().deleteChat(chatId)
    }

    suspend fun leaveChat(chatId: String) {
        val chat = db.chatDao().getChat(chatId) ?: return
        val me = db.identityDao().getIdentity() ?: return
        if (chat.type == ChatType.GROUP || chat.type == ChatType.CHANNEL) {
            fanOutMessageOp(
                chat,
                JSONObject().put("kind", "group_admin")
                    .put("action", "leave").put("targetNodeId", me.nodeId)
            )
            db.groupMemberDao().remove(chatId, me.nodeId)
        }
        db.chatDao().setArchived(chatId, true)
    }

    suspend fun setPeerBlocked(peerNodeId: String, blocked: Boolean) {
        if (db.peerDao().getPeer(peerNodeId) == null) {
            // Stub row so blocking an unknown nodeId sticks.
            upsertPeerRow(
                PeerEntity(
                    nodeId = peerNodeId,
                    displayName = "Peer ${peerNodeId.take(6)}",
                    onionAddress = "", ipAddress = "", port = 0,
                    meshVirtualIp = "", publicKeyHex = peerNodeId,
                    latencyMs = 0, isOnline = false, isVerified = false,
                    hopCount = 0, lastSeenAt = 0L,
                    avatarColorHex = 0xFF607D8B, blocked = blocked
                )
            )
        } else {
            db.peerDao().setBlocked(peerNodeId, blocked)
        }
        if (blocked) {
            _typingByChat.update { current ->
                current.mapValues { (_, peers) -> peers - peerNodeId }
                    .filterValues { it.isNotEmpty() }
            }
            if (_incomingCall.value?.peerNodeId == peerNodeId) {
                clearIncomingCallState()
            }
        }
    }

    suspend fun forwardMessage(message: MessageEntity, targetChatId: String) {
        val poll = runCatching { JSONObject(message.content) }.getOrNull()
        val content = if (poll?.optString("kind") == "poll") {
            JSONObject()
                .put("kind", "poll")
                .put("question", poll.optString("question"))
                .put("options", poll.optJSONArray("options") ?: JSONArray())
                .put("votes", JSONObject())
                .toString()
        } else {
            message.content
        }
        sendMessage(
            chatId = targetChatId,
            content = content,
            messageType = message.messageType,
            attachmentUri = message.attachmentUri,
            attachmentName = message.attachmentName,
            attachmentCid = message.attachmentCid,
            attachmentSizeBytes = message.attachmentSizeBytes,
            voiceDurationSec = message.voiceDurationSec,
            forwardedFrom = message.senderName,
            wireKind = when {
                poll?.optString("kind") == "poll" -> "poll"
                FeaturePolicy.isStickerPayload(message.content) -> "sticker"
                else -> "msg"
            }
        )
    }

    suspend fun createPoll(chatId: String, question: String, options: List<String>) {
        val cleanOptions = options.map { it.trim() }.filter { it.isNotBlank() }
            .take(10)
        if (question.isBlank() || cleanOptions.size < 2) return
        val content = JSONObject()
            .put("kind", "poll")
            .put("question", question.trim().take(300))
            .put("options", JSONArray(cleanOptions))
            .put("votes", JSONObject())
            .toString()
        sendMessage(
            chatId = chatId, content = content,
            messageType = MessageType.TEXT, wireKind = "poll"
        )
    }

    suspend fun votePoll(message: MessageEntity, optionIndex: Int) {
        val current = db.messageDao().getMessage(message.messageId) ?: return
        val poll = runCatching { JSONObject(current.content) }.getOrNull() ?: return
        if (poll.optString("kind") != "poll") return
        val options = poll.optJSONArray("options") ?: return
        if (optionIndex !in 0 until options.length()) return
        val me = db.identityDao().getIdentity() ?: return
        val votes = poll.optJSONObject("votes") ?: JSONObject()
        votes.put(me.nodeId.take(16), optionIndex)
        poll.put("votes", votes)
        db.messageDao().updateContent(current.messageId, poll.toString())
        val chat = db.chatDao().getChat(current.chatId) ?: return
        scope.launch {
            fanOutMessageOp(
                chat,
                JSONObject().put("kind", "poll_vote")
                    .put("messageId", current.messageId)
                    .put("optionIndex", optionIndex)
            )
        }
    }

    suspend fun sendSticker(chatId: String, emoji: String) {
        if (emoji !in FeaturePolicy.STICKER_PACK) return
        sendMessage(
            chatId = chatId, content = "sticker:$emoji",
            messageType = MessageType.TEXT, wireKind = "sticker"
        )
    }

    suspend fun exportChat(chatId: String): String {
        val chat = db.chatDao().getChat(chatId) ?: return ""
        val messages = db.messageDao().getMessagesForChatOnce(chatId)
        val format = java.text.SimpleDateFormat(
            "yyyy-MM-dd HH:mm", java.util.Locale.US
        )
        return buildString {
            appendLine("AetherMesh chat export: ${chat.title}")
            appendLine("Exported: ${format.format(java.util.Date())}")
            appendLine()
            messages.filter { !it.hiddenForMe }.forEach { message ->
                val body = when {
                    message.deletedAt > 0 -> "[deleted]"
                    FeaturePolicy.isStickerPayload(message.content) ->
                        message.content.removePrefix("sticker:")
                    else -> previewFor(message)
                }
                appendLine(
                    "[${format.format(java.util.Date(message.timestamp))}] " +
                        "${message.senderName}: $body"
                )
            }
        }
    }

    data class StorageStats(
        val cacheBytes: Long,
        val mediaBytes: Long,
        val partialBytes: Long
    )

    private fun directoryBytes(dir: File?): Long {
        if (dir == null || !dir.exists()) return 0L
        return dir.walkTopDown().filter { it.isFile }
            .sumOf { runCatching { it.length() }.getOrDefault(0L) }
    }

    fun storageStats(): StorageStats {
        val mediaDir = File(context.filesDir, "chat_media")
        val partial = mediaDir.listFiles()
            ?.filter { it.name.endsWith(".part") }
            ?.sumOf { it.length() } ?: 0L
        return StorageStats(
            cacheBytes = directoryBytes(context.cacheDir),
            mediaBytes = directoryBytes(mediaDir),
            partialBytes = partial
        )
    }

    fun clearCache(): Long {
        val before = storageStats()
        context.cacheDir?.listFiles()?.forEach { it.deleteRecursively() }
        File(context.filesDir, "chat_media").listFiles()
            ?.filter { it.name.endsWith(".part") }
            ?.forEach { it.delete() }
        val after = storageStats()
        return (before.cacheBytes + before.partialBytes -
            after.cacheBytes - after.partialBytes).coerceAtLeast(0L)
    }

    fun observeGroupMembers(chatId: String): Flow<List<GroupMemberEntity>> =
        db.groupMemberDao().observeMembers(chatId)

    suspend fun groupAdminAction(
        chatId: String, action: String, targetNodeId: String? = null,
        title: String? = null
    ): String? {
        val chat = db.chatDao().getChat(chatId) ?: return "Chat not found"
        val me = db.identityDao().getIdentity() ?: return "No identity"
        val myRole = groupRole(chatId, me.nodeId)
        if (myRole !in setOf("owner", "admin")) {
            return "Only group admins can do that"
        }
        when (action) {
            "add" -> {
                if (targetNodeId.isNullOrBlank()) return "No member selected"
                db.groupMemberDao().upsert(
                    GroupMemberEntity(chatId, targetNodeId, role = "member")
                )
                val members = db.groupMemberDao().getMembers(chatId)
                val roles = JSONObject()
                members.forEach { roles.put(it.peerNodeId, it.role) }
                val peer = db.peerDao().getPeer(targetNodeId)
                if (peer != null) {
                    scope.launch {
                        sendSecurePayload(
                            peer,
                            JSONObject().put("kind", "group_invite")
                                .put("chatId", chatId).put("title", chat.title)
                                .put("type", chat.type.name)
                                .put(
                                    "members",
                                    JSONArray(members.map { it.peerNodeId })
                                )
                                .put("roles", roles)
                        )
                    }
                }
            }
            "remove" -> {
                if (targetNodeId.isNullOrBlank()) return "No member selected"
                if (groupRole(chatId, targetNodeId) == "owner") {
                    return "The owner cannot be removed"
                }
                db.groupMemberDao().remove(chatId, targetNodeId)
            }
            "promote" -> {
                if (targetNodeId.isNullOrBlank()) return "No member selected"
                db.groupMemberDao().setRole(chatId, targetNodeId, "admin")
            }
            "demote" -> {
                if (targetNodeId.isNullOrBlank()) return "No member selected"
                if (groupRole(chatId, targetNodeId) == "owner") {
                    return "The owner cannot be demoted"
                }
                db.groupMemberDao().setRole(chatId, targetNodeId, "member")
            }
            "title" -> {
                val clean = title?.trim()?.take(80).orEmpty()
                if (clean.isBlank()) return "Title is empty"
                db.chatDao().upsertChat(chat.copy(title = clean))
            }
            else -> return "Unknown action"
        }
        refreshGroupMemberCount(chatId)
        scope.launch {
            fanOutMessageOp(
                chat,
                JSONObject().put("kind", "group_admin")
                    .put("action", action)
                    .put("targetNodeId", targetNodeId ?: "")
                    .put("title", title ?: "")
            )
        }
        return null
    }

    suspend fun requestLedgerCrossCheck(chatId: String) {
        val chat = db.chatDao().getChat(chatId) ?: return
        _ledgerWarning.value = null
        fanOutMessageOp(
            chat,
            JSONObject().put("kind", "ledger_head")
                .put("chatId", chatId)
                .put("head", chat.chainHeadHash)
                .put("height", chat.blockHeight)
                .put("request", true)
        )
    }


    companion object {
        private const val CALL_SIGNAL_ATTEMPTS = 4
        private const val CALL_SIGNAL_TTL_MS = 60_000L
        private const val DECRYPT_TOO_FAR_RESET_THRESHOLD = 3
        private const val KEYSTORE_ALIAS = "aethermesh_identity_wrap"
        private const val INLINE_MEDIA_MAX_BYTES = 1_500_000
        private val CIRCUIT_BREAKER_REASONS = setOf("NO_ACK", "NO_ROUTE", "OFFLINE")
        // v1.2.1 flood discipline floors/budget.
        private const val SIGHTING_FORCE_FLOOR_MS = 15_000L
        private const val MANUAL_FORCE_FLOOR_MS = 10_000L
        private const val FLOOD_BUDGET_PER_PEER = 4
        private const val FLOOD_BUDGET_DEFER_MS = 15_000L
        private const val CONTACT_DEDUP_WINDOW_MS = 60_000L
        private const val RECEIPT_DEDUP_WINDOW_MS = 60_000L
    }
}

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

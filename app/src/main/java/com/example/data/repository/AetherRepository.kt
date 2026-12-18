package com.example.data.repository

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import androidx.core.content.ContextCompat
import com.example.crypto.QuantumCryptoEngine
import com.example.data.local.AppDatabase
import com.example.data.local.ChatEntity
import com.example.data.local.ChatFolder
import com.example.data.local.ChatType
import com.example.data.local.ContactRequestDirection
import com.example.data.local.ContactRequestEntity
import com.example.data.local.ContactRequestStatus
import com.example.data.local.LocalIdentityEntity
import com.example.data.local.MessageEntity
import com.example.data.local.MessageType
import com.example.data.local.PeerEntity
import com.example.data.local.SwarmFileEntity
import com.example.media.CallNotificationManager
import com.example.p2p.AetherNodeService
import com.example.p2p.FileChunker
import com.example.p2p.IncomingP2pEvent
import com.example.p2p.P2pEngineTelemetry
import com.example.p2p.P2pNetworkEngine
import com.example.p2p.ParsedPeerQr
import com.example.p2p.PeerEndpointCandidate
import com.example.tor.EmbeddedTorManager
import com.example.tor.TorDaemonState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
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
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.File
import java.util.UUID

data class IncomingCallInvite(
    val peerNodeId: String,
    val peerName: String,
    val isVideo: Boolean,
    val receivedAtMs: Long = System.currentTimeMillis()
)

sealed interface RemoteCallSignal {
    data class Accepted(val peerNodeId: String, val isVideo: Boolean) : RemoteCallSignal
    data class Ended(val peerNodeId: String) : RemoteCallSignal
}

class AetherRepository(
    private val context: Context,
    private val db: AppDatabase,
    val settingsRepository: SettingsRepository,
    val p2pEngine: P2pNetworkEngine,
    val torManager: EmbeddedTorManager
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    val identityFlow: Flow<LocalIdentityEntity?> = db.identityDao().observeIdentity()
    val peersFlow: Flow<List<PeerEntity>> = db.peerDao().observeAllPeers()
    val chatsFlow: Flow<List<ChatEntity>> = db.chatDao().observeAllChats()
    val swarmFilesFlow: Flow<List<SwarmFileEntity>> = db.swarmFileDao().observeAllFiles()
    val contactRequestsFlow: Flow<List<ContactRequestEntity>> = db.contactRequestDao().observeAllRequests()
    val pendingIncomingRequestsFlow: Flow<List<ContactRequestEntity>> = db.contactRequestDao().observePendingIncomingRequests()
    val p2pTelemetryFlow: StateFlow<P2pEngineTelemetry> = p2pEngine.telemetry
    val torStateFlow: StateFlow<TorDaemonState> = torManager.state

    @Volatile
    private var foregroundChatId: String? = null

    @Volatile
    private var isAppForeground: Boolean = true

    private val _incomingCall = MutableStateFlow<IncomingCallInvite?>(null)
    val incomingCall: StateFlow<IncomingCallInvite?> = _incomingCall.asStateFlow()

    private val _remoteCallSignals = MutableSharedFlow<RemoteCallSignal>(extraBufferCapacity = 16)
    val remoteCallSignals: SharedFlow<RemoteCallSignal> = _remoteCallSignals.asSharedFlow()

    fun observeChat(chatId: String): Flow<ChatEntity?> = db.chatDao().observeChat(chatId)
    fun observeMessages(chatId: String): Flow<List<MessageEntity>> = db.messageDao().observeMessagesForChat(chatId)

    fun updateForegroundVisibility(chatId: String?, appForeground: Boolean) {
        foregroundChatId = chatId
        isAppForeground = appForeground
        if (chatId != null && appForeground) {
            CallNotificationManager.dismissChatNotification(context, chatId)
        }
    }

    fun startNodeBackgroundServiceIfPermitted() {
        val hasNotifPerm = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        if (!hasNotifPerm && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) return
        val svcIntent = Intent(context, AetherNodeService::class.java)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(svcIntent)
            } else {
                context.startService(svcIntent)
            }
        }
    }

    fun clearIncomingCallState() {
        _incomingCall.value = null
        CallNotificationManager.dismissAll(context)
    }

    fun refreshGlobalNat() {
        p2pEngine.refreshGlobalNat()
    }

    fun setAudioFrameListener(listener: ((senderNodeId: String, pcmBytes: ByteArray) -> Unit)?) {
        p2pEngine.setAudioFrameListener(listener)
    }

    init {
        scope.launch {
            ensureBootstrapped()
            observeP2pEvents()
            observeTorAndSettingsSync()
        }
        scope.launch {
            while (isActive) {
                db.messageDao().deleteExpiredMessages(System.currentTimeMillis())
                delay(5_000)
            }
        }
    }

    private suspend fun ensureBootstrapped() {
        var identity = db.identityDao().getIdentity()
        if (identity == null) {
            val generated = QuantumCryptoEngine.generateNodeIdentity()
            identity = LocalIdentityEntity(
                id = 1,
                nodeId = generated.nodeId,
                onionAddress = generated.onionAddress,
                displayName = "Sovereign Node",
                bio = "Serverless P2P • ML-KEM-768 Quantum Protected",
                publicKeyHex = generated.publicKeyHex,
                pqKemPublicKeyHex = generated.pqKemPublicKeyHex,
                fingerprint = generated.fingerprint,
                listenPort = 42420,
                createdAt = System.currentTimeMillis()
            )
            db.identityDao().saveIdentity(identity)
            ensureQuantumVaultExists(identity)
        }

        val settings = settingsRepository.settingsFlow.first()
        p2pEngine.setSwarmPieceProvider { cid, pieceIndex ->
            val file = db.swarmFileDao().getFile(cid)
            if (file == null || file.isPaused || !file.isSeeding) {
                null
            } else {
                val bytes = FileChunker.readPieceBytes(context, file.localUri, pieceIndex, file.pieceSizeBytes)
                bytes?.let { QuantumCryptoEngine.encodeBase64(it) }
            }
        }
        p2pEngine.startNode(
            identity = identity,
            enableLanDiscovery = settings.lanDiscoveryEnabled,
            useTorSocks = settings.torSocksBridge
        )
        startNodeBackgroundServiceIfPermitted()
        if (!settings.torParanoidMode) {
            db.peerDao().observeAllPeers().first().forEach { peer ->
                p2pEngine.registerKnownPeer(
                    PeerEndpointCandidate(
                        nodeId = peer.nodeId,
                        displayName = peer.displayName,
                        lanIp = peer.ipAddress,
                        lanPort = peer.port,
                        publicIp = if (peer.ipAddress.startsWith("10.") || peer.ipAddress.startsWith("192.168.") || peer.ipAddress.startsWith("172.")) null else peer.ipAddress,
                        publicPort = peer.port,
                        onionAddress = peer.onionAddress,
                        publicKeyHex = peer.publicKeyHex
                    )
                )
            }
        }
        delay(250)
        val boundPort = p2pEngine.telemetry.value.listenPort
        if (settings.preloadTorDaemon || settings.torParanoidMode) {
            torManager.preloadAndStart(boundPort)
        }
    }

    private suspend fun ensureQuantumVaultExists(identity: LocalIdentityEntity) {
        val vaultChatId = "vault_local"
        if (db.chatDao().getChat(vaultChatId) != null) return
        val now = System.currentTimeMillis()
        db.chatDao().upsertChat(
            ChatEntity(
                chatId = vaultChatId,
                title = "Quantum Vault",
                subtitle = "Saved Messages • Local Encrypted Ledger",
                type = ChatType.VAULT,
                peerNodeId = identity.nodeId,
                folder = ChatFolder.VAULT,
                lastMessagePreview = "Genesis block sealed with ML-KEM-768",
                lastMessageTime = now,
                unreadCount = 0,
                isPinned = true,
                isMuted = false,
                selfDestructSeconds = 0,
                chainHeadHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
                blockHeight = 0L,
                memberCount = 1,
                avatarColorHex = 0xFF00FFA3
            )
        )
        sendMessage(
            chatId = vaultChatId,
            content = "Quantum Vault ready. Scan a peer QR code or discover nearby LAN nodes to open encrypted P2P channels.",
            messageType = MessageType.SYSTEM
        )
    }

    private fun observeTorAndSettingsSync() {
        scope.launch {
            combine(
                settingsRepository.settingsFlow,
                torManager.state
            ) { settings, torState ->
                settings to torState
            }.collect { (settings, torState) ->
                if ((settings.preloadTorDaemon || settings.torParanoidMode) &&
                    !torState.isRunning && !torState.isStarting &&
                    torState.statusMessage == "Tor daemon idle"
                ) {
                    torManager.preloadAndStart(p2pEngine.telemetry.value.listenPort)
                }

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
    }

    private fun observeP2pEvents() {
        scope.launch {
            p2pEngine.events.collect { event ->
                when (event) {
                    is IncomingP2pEvent.PeerDiscovered -> {
                        val existing = db.peerDao().getPeer(event.nodeId)
                        val virtualOctet = (event.nodeId.hashCode() and 0x7F).coerceIn(11, 250)
                        val resolvedPubKey = if (event.publicKeyHex != event.nodeId && event.publicKeyHex.length > 16) {
                            event.publicKeyHex
                        } else {
                            existing?.publicKeyHex ?: event.publicKeyHex
                        }
                        val peer = PeerEntity(
                            nodeId = event.nodeId,
                            displayName = event.displayName.ifBlank { existing?.displayName ?: "Peer ${event.nodeId.take(6)}" },
                            onionAddress = event.onionAddress.ifBlank { existing?.onionAddress ?: "${event.nodeId.take(16)}.onion" },
                            ipAddress = event.ipAddress,
                            port = event.port,
                            meshVirtualIp = existing?.meshVirtualIp ?: "10.66.0.$virtualOctet",
                            publicKeyHex = resolvedPubKey,
                            latencyMs = event.measuredLatencyMs,
                            isOnline = true,
                            isVerified = existing?.isVerified ?: false,
                            hopCount = 1,
                            lastSeenAt = System.currentTimeMillis(),
                            avatarColorHex = existing?.avatarColorHex ?: 0xFF38BDF8
                        )
                        db.peerDao().upsertPeer(peer)
                        p2pEngine.registerKnownPeer(
                            PeerEndpointCandidate(
                                nodeId = peer.nodeId,
                                displayName = peer.displayName,
                                lanIp = peer.ipAddress,
                                lanPort = peer.port,
                                publicIp = null,
                                publicPort = 0,
                                onionAddress = peer.onionAddress,
                                publicKeyHex = peer.publicKeyHex
                            )
                        )
                    }
                    is IncomingP2pEvent.ContactRequestReceived -> {
                        val existingPeer = db.peerDao().getPeer(event.senderNodeId)
                        if (existingPeer != null && existingPeer.isVerified) {
                            // Already a verified contact: refresh endpoint + reply ACCEPT automatically
                            db.peerDao().upsertPeer(
                                existingPeer.copy(
                                    ipAddress = event.ipAddress,
                                    port = event.port,
                                    publicKeyHex = event.publicKeyHex.ifBlank { existingPeer.publicKeyHex },
                                    isOnline = true,
                                    lastSeenAt = System.currentTimeMillis()
                                )
                            )
                        } else {
                            val now = System.currentTimeMillis()
                            val req = ContactRequestEntity(
                                requestId = event.requestId,
                                peerNodeId = event.senderNodeId,
                                displayName = event.displayName.ifBlank { "Peer ${event.senderNodeId.take(6)}" },
                                bio = event.bio,
                                ipAddress = event.ipAddress,
                                port = event.port,
                                publicIp = event.publicIp,
                                publicPort = event.publicPort,
                                onionAddress = event.onionAddress,
                                publicKeyHex = event.publicKeyHex,
                                direction = ContactRequestDirection.INCOMING,
                                status = ContactRequestStatus.PENDING,
                                createdAt = now,
                                updatedAt = now
                            )
                            db.contactRequestDao().upsertRequest(req)
                            CallNotificationManager.showContactRequestNotification(
                                context = context,
                                requestId = req.requestId,
                                peerNodeId = req.peerNodeId,
                                peerName = req.displayName,
                                bio = req.bio
                            )
                        }
                    }
                    is IncomingP2pEvent.ContactRequestAccepted -> {
                        val now = System.currentTimeMillis()
                        db.contactRequestDao().updateStatusForPeer(
                            peerNodeId = event.peerNodeId,
                            status = ContactRequestStatus.ACCEPTED,
                            updatedAt = now
                        )
                        val octet = (event.peerNodeId.hashCode() and 0x7F).coerceIn(12, 254)
                        val peer = PeerEntity(
                            nodeId = event.peerNodeId,
                            displayName = event.displayName.ifBlank { "Peer ${event.peerNodeId.take(6)}" },
                            onionAddress = event.onionAddress,
                            ipAddress = event.ipAddress,
                            port = event.port,
                            meshVirtualIp = "10.66.0.$octet",
                            publicKeyHex = event.publicKeyHex.ifBlank { event.peerNodeId },
                            latencyMs = 4,
                            isOnline = true,
                            isVerified = true,
                            hopCount = 1,
                            lastSeenAt = now,
                            avatarColorHex = 0xFF00FFA3
                        )
                        db.peerDao().upsertPeer(peer)
                        val chatId = ensureDirectChatAndSyncPeer(
                            rawChatId = "direct_${peer.nodeId.take(12)}",
                            senderNodeId = peer.nodeId,
                            senderName = peer.displayName,
                            senderPublicKeyHex = peer.publicKeyHex,
                            preview = "Contact request accepted • E2EE live",
                            timestamp = now
                        )
                        appendIncomingMessage(
                            chatId = chatId,
                            messageId = UUID.randomUUID().toString(),
                            senderNodeId = peer.nodeId,
                            senderName = peer.displayName,
                            content = "${peer.displayName} accepted your contact request.",
                            messageType = MessageType.SYSTEM,
                            timestamp = now
                        )
                        CallNotificationManager.showMessageNotification(
                            context = context,
                            chatId = chatId,
                            senderName = peer.displayName,
                            messagePreview = "Accepted your contact request • Tap to message"
                        )
                    }
                    is IncomingP2pEvent.ContactRequestDeclined -> {
                        db.contactRequestDao().updateStatusForPeer(
                            peerNodeId = event.peerNodeId,
                            status = ContactRequestStatus.DECLINED,
                            updatedAt = System.currentTimeMillis()
                        )
                    }
                    is IncomingP2pEvent.MessageReceived -> {
                        val targetChatId = ensureDirectChatAndSyncPeer(
                            event.chatId,
                            event.senderNodeId,
                            event.senderName,
                            event.senderPublicKeyHex,
                            event.plaintextContent,
                            event.timestamp
                        )
                        appendIncomingMessage(
                            chatId = targetChatId,
                            messageId = event.messageId,
                            senderNodeId = event.senderNodeId,
                            senderName = event.senderName,
                            content = event.plaintextContent,
                            messageType = MessageType.TEXT,
                            timestamp = event.timestamp
                        )
                        if (!isAppForeground || foregroundChatId != targetChatId) {
                            CallNotificationManager.showMessageNotification(
                                context = context,
                                chatId = targetChatId,
                                senderName = event.senderName,
                                messagePreview = event.plaintextContent
                            )
                        }
                    }
                    is IncomingP2pEvent.MediaMessageReceived -> {
                        val mType = runCatching { MessageType.valueOf(event.mediaType) }.getOrDefault(MessageType.FILE)
                        val previewLabel = when (mType) {
                            MessageType.IMAGE -> "Photo"
                            MessageType.VIDEO -> "Video"
                            MessageType.VOICE -> "Voice message (${event.voiceDurationSec}s)"
                            else -> event.fileName
                        }
                        val targetChatId = ensureDirectChatAndSyncPeer(
                            event.chatId,
                            event.senderNodeId,
                            event.senderName,
                            event.senderPublicKeyHex,
                            previewLabel,
                            event.timestamp
                        )
                        var localSavedPath: String? = null
                        if (event.mediaBytes != null && event.mediaBytes.isNotEmpty()) {
                            val dir = File(context.filesDir, "chat_media").apply { mkdirs() }
                            val safeName = event.fileName.replace(Regex("[\\\\/:*?\"<>|]"), "_")
                            val outFile = File(dir, "${event.messageId}_$safeName")
                            runCatching {
                                outFile.writeBytes(event.mediaBytes)
                                localSavedPath = outFile.absolutePath
                            }
                        }

                        appendIncomingMessage(
                            chatId = targetChatId,
                            messageId = event.messageId,
                            senderNodeId = event.senderNodeId,
                            senderName = event.senderName,
                            content = event.caption.ifBlank { previewLabel },
                            messageType = mType,
                            attachmentUri = localSavedPath,
                            attachmentCid = event.cid,
                            attachmentName = event.fileName,
                            attachmentSizeBytes = event.totalSizeBytes,
                            voiceDurationSec = event.voiceDurationSec,
                            timestamp = event.timestamp
                        )
                        if (!isAppForeground || foregroundChatId != targetChatId) {
                            CallNotificationManager.showMessageNotification(
                                context = context,
                                chatId = targetChatId,
                                senderName = event.senderName,
                                messagePreview = previewLabel
                            )
                        }

                        // If large media wasn't sent inline, pull its pieces from sender via P2P SWARM_PIECE_REQ
                        if (localSavedPath == null && !event.cid.isNullOrBlank() && event.totalSizeBytes > 0L) {
                            scope.launch {
                                pullMediaPiecesFromPeer(
                                    messageId = event.messageId,
                                    peerNodeId = event.senderNodeId,
                                    cid = event.cid,
                                    fileName = event.fileName,
                                    totalSizeBytes = event.totalSizeBytes
                                )
                            }
                        }
                    }
                    is IncomingP2pEvent.MeshPacketReceived -> {
                        // Telemetry event handled by VPN/Mesh statistics
                    }
                    is IncomingP2pEvent.CallSignalReceived -> {
                        val chatId = "direct_${event.peerNodeId.take(12)}"
                        when (event.action.uppercase()) {
                            "INVITE" -> {
                                _incomingCall.value = IncomingCallInvite(
                                    peerNodeId = event.peerNodeId,
                                    peerName = event.peerName,
                                    isVideo = event.isVideo
                                )
                                CallNotificationManager.showIncomingCall(
                                    context = context,
                                    peerNodeId = event.peerNodeId,
                                    peerName = event.peerName,
                                    isVideo = event.isVideo
                                )
                                if (db.chatDao().getChat(chatId) != null) {
                                    val label = if (event.isVideo) {
                                        "Incoming 4K Video Call from ${event.peerName}"
                                    } else {
                                        "Incoming Audio Call from ${event.peerName}"
                                    }
                                    appendIncomingMessage(
                                        chatId = chatId,
                                        messageId = UUID.randomUUID().toString(),
                                        senderNodeId = event.peerNodeId,
                                        senderName = event.peerName,
                                        content = label,
                                        messageType = MessageType.CALL_LOG,
                                        timestamp = System.currentTimeMillis()
                                    )
                                }
                            }
                            "ACCEPT" -> {
                                _remoteCallSignals.tryEmit(
                                    RemoteCallSignal.Accepted(event.peerNodeId, event.isVideo)
                                )
                            }
                            "END" -> {
                                clearIncomingCallState()
                                _remoteCallSignals.tryEmit(RemoteCallSignal.Ended(event.peerNodeId))
                                if (db.chatDao().getChat(chatId) != null) {
                                    appendIncomingMessage(
                                        chatId = chatId,
                                        messageId = UUID.randomUUID().toString(),
                                        senderNodeId = event.peerNodeId,
                                        senderName = event.peerName,
                                        content = "Peer ended call",
                                        messageType = MessageType.CALL_LOG,
                                        timestamp = System.currentTimeMillis()
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private suspend fun ensureDirectChatAndSyncPeer(
        rawChatId: String,
        senderNodeId: String,
        senderName: String,
        senderPublicKeyHex: String,
        preview: String,
        timestamp: Long
    ): String {
        val existingPeer = db.peerDao().getPeer(senderNodeId)
        if (existingPeer != null && senderPublicKeyHex.length > 16 && existingPeer.publicKeyHex != senderPublicKeyHex) {
            db.peerDao().upsertPeer(existingPeer.copy(publicKeyHex = senderPublicKeyHex, isOnline = true, lastSeenAt = timestamp))
        }
        val targetChatId = if (db.chatDao().getChat(rawChatId) != null) {
            rawChatId
        } else {
            "direct_${senderNodeId.take(12)}"
        }
        if (db.chatDao().getChat(targetChatId) == null) {
            db.chatDao().upsertChat(
                ChatEntity(
                    chatId = targetChatId,
                    title = senderName,
                    subtitle = "Serverless P2P • ${senderNodeId.take(10)}",
                    type = ChatType.DIRECT,
                    peerNodeId = senderNodeId,
                    folder = ChatFolder.DIRECT,
                    lastMessagePreview = preview,
                    lastMessageTime = timestamp,
                    unreadCount = 1,
                    isPinned = false,
                    isMuted = false,
                    selfDestructSeconds = 0,
                    chainHeadHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
                    blockHeight = 0L,
                    memberCount = 2,
                    avatarColorHex = 0xFF00E5FF
                )
            )
        }
        return targetChatId
    }

    private suspend fun pullMediaPiecesFromPeer(
        messageId: String,
        peerNodeId: String,
        cid: String,
        fileName: String,
        totalSizeBytes: Long
    ) {
        val peer = db.peerDao().getPeer(peerNodeId) ?: return
        val settings = settingsRepository.settingsFlow.first()
        val host = if (settings.torParanoidMode) peer.onionAddress else peer.ipAddress
        val port = if (settings.torParanoidMode) 42420 else peer.port
        val pieceSize = 256 * 1024
        val totalPieces = ((totalSizeBytes + pieceSize - 1) / pieceSize).toInt().coerceAtLeast(1)
        val dir = File(context.filesDir, "chat_media").apply { mkdirs() }
        val safeName = fileName.replace(Regex("[\\\\/:*?\"<>|]"), "_")
        val outFile = File(dir, "${messageId}_$safeName")

        var ok = true
        outFile.outputStream().use { out ->
            for (idx in 0 until totalPieces) {
                val chunk = p2pEngine.requestSwarmPiece(host, port, cid, idx, settings.torSocksBridge || settings.torParanoidMode)
                if (chunk == null) {
                    ok = false
                    break
                }
                out.write(chunk)
            }
        }
        if (ok && outFile.length() > 0L) {
            db.messageDao().updateMessageAttachment(messageId, outFile.absolutePath)
        } else {
            runCatching { outFile.delete() }
        }
    }

    suspend fun addPeerFromQr(parsed: ParsedPeerQr, torParanoidActive: Boolean): String {
        val useOnionRoute = torParanoidActive || parsed.isParanoidQr || parsed.ipAddress.isNullOrBlank()
        val effectiveHost = if (useOnionRoute) parsed.onionAddress else parsed.ipAddress!!
        val effectivePort = if (useOnionRoute) 42420 else parsed.port
        val octet = (parsed.nodeId.hashCode() and 0x7F).coerceIn(12, 254)

        val peer = PeerEntity(
            nodeId = parsed.nodeId,
            displayName = parsed.displayName,
            onionAddress = parsed.onionAddress,
            ipAddress = effectiveHost,
            port = effectivePort,
            meshVirtualIp = "10.66.0.$octet",
            publicKeyHex = parsed.publicKeyHex,
            latencyMs = 0,
            isOnline = true,
            isVerified = true,
            hopCount = if (useOnionRoute) 3 else 1,
            lastSeenAt = System.currentTimeMillis(),
            avatarColorHex = if (useOnionRoute) 0xFFA855F7 else 0xFF00FFA3
        )
        db.peerDao().upsertPeer(peer)
        if (!useOnionRoute) {
            p2pEngine.registerKnownPeer(
                PeerEndpointCandidate(
                    nodeId = peer.nodeId,
                    displayName = peer.displayName,
                    lanIp = parsed.ipAddress,
                    lanPort = parsed.port,
                    publicIp = parsed.publicIp,
                    publicPort = parsed.publicPort,
                    onionAddress = peer.onionAddress,
                    publicKeyHex = peer.publicKeyHex
                )
            )
        }

        val chatId = "direct_${parsed.nodeId.take(12)}"
        if (db.chatDao().getChat(chatId) == null) {
            val modeLabel = if (useOnionRoute) "Tor Onion v3" else "${peer.ipAddress}:${peer.port}"
            db.chatDao().upsertChat(
                ChatEntity(
                    chatId = chatId,
                    title = peer.displayName,
                    subtitle = "$modeLabel • QR Key Verified",
                    type = ChatType.DIRECT,
                    peerNodeId = peer.nodeId,
                    folder = ChatFolder.DIRECT,
                    lastMessagePreview = "QR contact added • E2EE verified",
                    lastMessageTime = System.currentTimeMillis(),
                    unreadCount = 0,
                    isPinned = false,
                    isMuted = false,
                    selfDestructSeconds = if (torParanoidActive) 300 else 0,
                    chainHeadHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
                    blockHeight = 0L,
                    memberCount = 2,
                    avatarColorHex = peer.avatarColorHex
                )
            )
            sendMessage(
                chatId = chatId,
                content = "Verified via QR (${if (useOnionRoute) "Tor Onion Mode" else "Direct Global P2P"}). ML-KEM-768 keys paired.",
                messageType = MessageType.SYSTEM
            )
        }

        val me = db.identityDao().getIdentity()
        val settings = settingsRepository.settingsFlow.first()
        if (me != null) {
            scope.launch {
                val frame = "HELLO|${me.nodeId}|${me.displayName}|${p2pEngine.telemetry.value.listenPort}|${me.publicKeyHex}|${me.onionAddress}"
                var rtt = p2pEngine.sendPeerFrame(
                    host = peer.ipAddress,
                    port = peer.port,
                    frame = frame,
                    useTorSocks = useOnionRoute || settings.torSocksBridge
                )
                if (rtt == null && !useOnionRoute && !parsed.publicIp.isNullOrBlank() && parsed.publicPort > 0) {
                    rtt = p2pEngine.sendPeerFrame(
                        host = parsed.publicIp,
                        port = parsed.publicPort,
                        frame = frame,
                        useTorSocks = false
                    )
                }
                if (rtt != null) {
                    db.peerDao().upsertPeer(peer.copy(latencyMs = rtt, isOnline = true, lastSeenAt = System.currentTimeMillis()))
                }
            }
        }
        return chatId
    }

    suspend fun updateIdentityProfile(displayName: String, bio: String) {
        val current = db.identityDao().getIdentity() ?: return
        val updated = current.copy(
            displayName = displayName.trim().ifEmpty { current.displayName },
            bio = bio.trim()
        )
        db.identityDao().saveIdentity(updated)
        p2pEngine.updateIdentity(updated)
    }

    suspend fun regenerateIdentity() {
        val old = db.identityDao().getIdentity()
        val gen = QuantumCryptoEngine.generateNodeIdentity()
        val updated = LocalIdentityEntity(
            id = 1,
            nodeId = gen.nodeId,
            onionAddress = torManager.state.value.realOnionAddress ?: gen.onionAddress,
            displayName = old?.displayName ?: "Sovereign Node",
            bio = old?.bio ?: "Quantum-Resistant Identity",
            publicKeyHex = gen.publicKeyHex,
            pqKemPublicKeyHex = gen.pqKemPublicKeyHex,
            fingerprint = gen.fingerprint,
            listenPort = p2pEngine.telemetry.value.listenPort,
            createdAt = System.currentTimeMillis()
        )
        db.identityDao().saveIdentity(updated)
        p2pEngine.updateIdentity(updated)
    }

    suspend fun addDirectPeer(
        displayName: String,
        ipAddress: String,
        port: Int,
        nodeIdInput: String
    ): String {
        val cleanHost = ipAddress.trim().ifEmpty { "127.0.0.1" }
        val isOnion = cleanHost.endsWith(".onion", ignoreCase = true)
        val cleanNodeId = nodeIdInput.trim().ifEmpty {
            QuantumCryptoEngine.sha256Hex("$cleanHost:$port:${System.currentTimeMillis()}").take(32)
        }
        val octet = (cleanNodeId.hashCode() and 0x7F).coerceIn(12, 254)
        val peer = PeerEntity(
            nodeId = cleanNodeId,
            displayName = displayName.trim().ifEmpty { "Peer ${cleanNodeId.take(6)}" },
            onionAddress = if (isOnion) cleanHost else "${cleanNodeId.take(16).lowercase()}.onion",
            ipAddress = cleanHost,
            port = port,
            meshVirtualIp = "10.66.0.$octet",
            publicKeyHex = cleanNodeId,
            latencyMs = 0,
            isOnline = true,
            isVerified = false,
            hopCount = if (isOnion) 3 else 1,
            lastSeenAt = System.currentTimeMillis(),
            avatarColorHex = if (isOnion) 0xFFA855F7 else 0xFF00E5FF
        )
        db.peerDao().upsertPeer(peer)
        if (!isOnion) {
            p2pEngine.registerKnownPeer(
                PeerEndpointCandidate(
                    nodeId = peer.nodeId,
                    displayName = peer.displayName,
                    lanIp = peer.ipAddress,
                    lanPort = peer.port,
                    publicIp = peer.ipAddress,
                    publicPort = peer.port,
                    onionAddress = peer.onionAddress,
                    publicKeyHex = peer.publicKeyHex
                )
            )
        }

        val chatId = "direct_${cleanNodeId.take(12)}"
        if (db.chatDao().getChat(chatId) == null) {
            db.chatDao().upsertChat(
                ChatEntity(
                    chatId = chatId,
                    title = peer.displayName,
                    subtitle = "${peer.ipAddress}:${peer.port} • E2EE",
                    type = ChatType.DIRECT,
                    peerNodeId = peer.nodeId,
                    folder = ChatFolder.DIRECT,
                    lastMessagePreview = "P2P handshake sent",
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
            )
        }

        val me = db.identityDao().getIdentity()
        val settings = settingsRepository.settingsFlow.first()
        if (me != null) {
            scope.launch {
                val frame = "HELLO|${me.nodeId}|${me.displayName}|${p2pEngine.telemetry.value.listenPort}|${me.publicKeyHex}|${me.onionAddress}"
                val rtt = p2pEngine.sendPeerFrame(peer.ipAddress, peer.port, frame, settings.torSocksBridge || isOnion)
                if (rtt != null) {
                    db.peerDao().upsertPeer(peer.copy(latencyMs = rtt, isOnline = true))
                }
            }
        }
        return chatId
    }

    suspend fun createConversation(
        title: String,
        type: ChatType,
        selfDestructSeconds: Int = 0
    ): String {
        val id = "${type.name.lowercase()}_${UUID.randomUUID().toString().take(8)}"
        val folder = when (type) {
            ChatType.DIRECT, ChatType.SECRET -> ChatFolder.DIRECT
            ChatType.GROUP -> ChatFolder.GROUPS
            ChatType.CHANNEL -> ChatFolder.CHANNELS
            ChatType.VAULT -> ChatFolder.VAULT
        }
        val subtitle = when (type) {
            ChatType.CHANNEL -> "Decentralized Broadcast Channel • P2P Gossip"
            ChatType.GROUP -> "Encrypted Mesh Group • Serverless"
            ChatType.SECRET -> "Secret Quantum Chat • Auto-Destruct ${selfDestructSeconds}s"
            ChatType.DIRECT -> "Direct P2P Tunnel"
            ChatType.VAULT -> "Saved Messages"
        }
        val color = when (type) {
            ChatType.CHANNEL -> 0xFF00E5FF
            ChatType.GROUP -> 0xFF00FFA3
            ChatType.SECRET -> 0xFFA855F7
            else -> 0xFF38BDF8
        }
        db.chatDao().upsertChat(
            ChatEntity(
                chatId = id,
                title = title.trim().ifEmpty { "Untitled ${type.name.lowercase()}" },
                subtitle = subtitle,
                type = type,
                peerNodeId = null,
                folder = folder,
                lastMessagePreview = "Genesis ledger initialized",
                lastMessageTime = System.currentTimeMillis(),
                unreadCount = 0,
                isPinned = false,
                isMuted = false,
                selfDestructSeconds = selfDestructSeconds,
                chainHeadHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
                blockHeight = 0L,
                memberCount = if (type == ChatType.CHANNEL) 1 else 2,
                avatarColorHex = color
            )
        )
        sendMessage(
            chatId = id,
            content = "$subtitle initialized with ML-KEM-768 + ECDH hash-chain.",
            messageType = MessageType.SYSTEM
        )
        return id
    }

    suspend fun sendMessage(
        chatId: String,
        content: String,
        messageType: MessageType = MessageType.TEXT,
        attachmentUri: String? = null,
        attachmentCid: String? = null,
        attachmentName: String? = null,
        attachmentSizeBytes: Long = 0L,
        voiceDurationSec: Int = 0,
        replyToMessageId: String? = null,
        replyToPreview: String? = null
    ) {
        val identity = db.identityDao().getIdentity() ?: return
        val chat = db.chatDao().getChat(chatId) ?: return
        val latest = db.messageDao().getLatestMessage(chatId)
        val nextIndex = (latest?.blockIndex ?: 0L) + 1L
        val prevHash = latest?.blockHash ?: QuantumCryptoEngine.GENESIS_PREV_HASH
        val now = System.currentTimeMillis()
        val peer = chat.peerNodeId?.let { db.peerDao().getPeer(it) }
        val peerKey = peer?.publicKeyHex ?: chat.peerNodeId ?: identity.publicKeyHex
        val (sessionKey, pqFp) = QuantumCryptoEngine.deriveHybridSessionKey(identity.publicKeyHex, peerKey)

        val sealed = QuantumCryptoEngine.sealBlockchainMessage(
            blockIndex = nextIndex,
            prevBlockHash = prevHash,
            senderNodeId = identity.nodeId,
            plaintext = content,
            timestamp = now,
            sessionKey = sessionKey,
            pqFingerprint = pqFp
        )

        val expiresAt = if (chat.selfDestructSeconds > 0 && messageType != MessageType.SYSTEM) {
            now + chat.selfDestructSeconds * 1000L
        } else null

        val msg = MessageEntity(
            messageId = UUID.randomUUID().toString(),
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
            expiresAt = expiresAt,
            blockIndex = nextIndex,
            prevBlockHash = prevHash,
            blockHash = sealed.blockHash,
            pqAlgorithm = "ML-KEM-768 ($pqFp) + AES-256-GCM"
        )
        db.messageDao().insertMessage(msg)

        val previewText = when (messageType) {
            MessageType.VOICE -> "Voice message (${voiceDurationSec}s)"
            MessageType.IMAGE -> "Photo • ${attachmentName ?: "Image"}"
            MessageType.VIDEO -> "Video • ${attachmentName ?: "Clip"}"
            MessageType.FILE -> "File • ${attachmentName ?: "Attachment"}"
            else -> content
        }
        db.chatDao().updateChat(
            chat.copy(
                lastMessagePreview = previewText,
                lastMessageTime = now,
                chainHeadHash = sealed.blockHash,
                blockHeight = nextIndex
            )
        )

        // Dispatch encrypted text or encrypted media bytes over P2P
        if (peer != null && messageType != MessageType.SYSTEM && peer.nodeId != identity.nodeId) {
            val settings = settingsRepository.settingsFlow.first()
            scope.launch {
                val useTor = settings.torSocksBridge || settings.torParanoidMode
                val host = if (settings.torParanoidMode) peer.onionAddress else peer.ipAddress
                val port = if (settings.torParanoidMode) 42420 else peer.port

                val frame = if (messageType in listOf(MessageType.VOICE, MessageType.IMAGE, MessageType.VIDEO, MessageType.FILE)) {
                    val bytes = readAttachmentBytesForWire(attachmentUri, maxBytes = 3 * 1024 * 1024)
                    val envelopeJson = JSONObject().apply {
                        put("mediaType", messageType.name)
                        put("fileName", attachmentName ?: "media.bin")
                        put("caption", content)
                        put("cid", attachmentCid ?: "")
                        put("totalSize", attachmentSizeBytes)
                        put("voiceSec", voiceDurationSec)
                        if (bytes != null) {
                            put("dataB64", QuantumCryptoEngine.encodeBase64(bytes))
                        }
                    }.toString()
                    val encEnvelope = QuantumCryptoEngine.encryptAesGcm(envelopeJson.toByteArray(Charsets.UTF_8), sessionKey)
                    "ENCMEDIA|${msg.messageId}|$chatId|${identity.nodeId}|${identity.publicKeyHex}|${identity.displayName}|$encEnvelope|${sealed.blockHash}|$now|$peerKey"
                } else {
                    "ENCMSG|$chatId|${identity.nodeId}|${identity.publicKeyHex}|${identity.displayName}|${msg.messageId}|${sealed.ciphertextBase64}|${sealed.blockHash}|$now|$peerKey"
                }

                val rtt = p2pEngine.sendToPeerBestEffort(
                    peerNodeId = peer.nodeId,
                    primaryHost = host,
                    primaryPort = port,
                    frame = frame,
                    useTorSocks = useTor,
                    torParanoidMode = settings.torParanoidMode
                )
                if (rtt != null) {
                    db.peerDao().upsertPeer(peer.copy(latencyMs = rtt, isOnline = true, lastSeenAt = System.currentTimeMillis()))
                }
            }
        }
    }

    suspend fun sendContactRequest(
        alias: String,
        hostOrOnionInput: String,
        port: Int,
        peerNodeIdInput: String
    ): Pair<Boolean, String> {
        val me = db.identityDao().getIdentity() ?: return (false to "Local identity unavailable")
        val settings = settingsRepository.settingsFlow.first()
        val cleanHost = hostOrOnionInput.trim()
        val cleanNodeId = peerNodeIdInput.trim().ifEmpty {
            if (cleanHost.isNotEmpty()) {
                QuantumCryptoEngine.sha256Hex("$cleanHost:$port").take(32)
            } else {
                return (false to "Enter a peer Node ID or IP/.onion address")
            }
        }
        val reqId = UUID.randomUUID().toString().take(12)
        val now = System.currentTimeMillis()
        val endpoint = p2pEngine.globalEndpointFlow.value
        val myPort = p2pEngine.telemetry.value.listenPort

        val effectiveHost = when {
            cleanHost.isNotEmpty() -> cleanHost
            !settings.torParanoidMode -> {
                val resolved = p2pEngine.globalTransport.resolvePeerViaPublicDht(cleanNodeId)
                resolved.firstOrNull()?.address?.hostAddress ?: ""
            }
            else -> "${cleanNodeId.take(16).lowercase()}.onion"
        }
        val effectivePort = when {
            cleanHost.endsWith(".onion", true) -> 42420
            cleanHost.isNotEmpty() -> port
            !settings.torParanoidMode -> {
                p2pEngine.globalTransport.dhtPeers[cleanNodeId]?.publicPort?.takeIf { it > 0 } ?: 42420
            }
            else -> 42420
        }

        val reqEntity = ContactRequestEntity(
            requestId = reqId,
            peerNodeId = cleanNodeId,
            displayName = alias.trim().ifEmpty { "Peer ${cleanNodeId.take(6)}" },
            bio = "Awaiting peer approval",
            ipAddress = effectiveHost,
            port = effectivePort,
            publicIp = effectiveHost.takeIf { it.isNotBlank() && !it.endsWith(".onion", true) },
            publicPort = effectivePort,
            onionAddress = if (effectiveHost.endsWith(".onion", true)) effectiveHost else "${cleanNodeId.take(16).lowercase()}.onion",
            publicKeyHex = cleanNodeId,
            direction = ContactRequestDirection.OUTGOING,
            status = ContactRequestStatus.PENDING,
            createdAt = now,
            updatedAt = now
        )
        db.contactRequestDao().upsertRequest(reqEntity)

        val isOnion = effectiveHost.endsWith(".onion", true) || settings.torParanoidMode
        val useTor = settings.torSocksBridge || isOnion
        val safeBio = me.bio.replace("|", " ").take(80)
        val frame = "CONTACT_REQ|$reqId|${me.nodeId}|${me.displayName}|$safeBio|$myPort|${endpoint.publicIp ?: ""}|${endpoint.publicPort}|${me.onionAddress}|${me.publicKeyHex}"
        val rtt = p2pEngine.sendToPeerBestEffort(
            peerNodeId = cleanNodeId,
            primaryHost = effectiveHost.ifBlank { null },
            primaryPort = effectivePort,
            frame = frame,
            useTorSocks = useTor,
            torParanoidMode = settings.torParanoidMode
        )
        return if (rtt != null) {
            true to "Contact request delivered in ${rtt}ms"
        } else {
            true to "Contact request queued (will deliver when peer appears on BEP-5 DHT / Mesh)"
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
        val now = System.currentTimeMillis()
        CallNotificationManager.dismissContactRequestNotification(context, req.peerNodeId)
        db.contactRequestDao().updateStatusForPeer(req.peerNodeId, ContactRequestStatus.ACCEPTED, now)

        val octet = (req.peerNodeId.hashCode() and 0x7F).coerceIn(12, 254)
        val settings = settingsRepository.settingsFlow.first()
        val useOnion = settings.torParanoidMode || req.ipAddress.endsWith(".onion", true)
        val peer = PeerEntity(
            nodeId = req.peerNodeId,
            displayName = req.displayName,
            onionAddress = req.onionAddress.ifBlank { "${req.peerNodeId.take(16).lowercase()}.onion" },
            ipAddress = if (useOnion) req.onionAddress else req.ipAddress.ifBlank { req.publicIp ?: "127.0.0.1" },
            port = if (useOnion) 42420 else req.port,
            meshVirtualIp = "10.66.0.$octet",
            publicKeyHex = req.publicKeyHex.ifBlank { req.peerNodeId },
            latencyMs = 4,
            isOnline = true,
            isVerified = true,
            hopCount = if (useOnion) 3 else 1,
            lastSeenAt = now,
            avatarColorHex = 0xFF00FFA3
        )
        db.peerDao().upsertPeer(peer)
        if (!useOnion) {
            p2pEngine.registerKnownPeer(
                PeerEndpointCandidate(
                    nodeId = peer.nodeId,
                    displayName = peer.displayName,
                    lanIp = peer.ipAddress,
                    lanPort = peer.port,
                    publicIp = req.publicIp ?: peer.ipAddress,
                    publicPort = if (req.publicPort > 0) req.publicPort else peer.port,
                    onionAddress = peer.onionAddress,
                    publicKeyHex = peer.publicKeyHex
                )
            )
        }

        val chatId = "direct_${peer.nodeId.take(12)}"
        if (db.chatDao().getChat(chatId) == null) {
            db.chatDao().upsertChat(
                ChatEntity(
                    chatId = chatId,
                    title = peer.displayName,
                    subtitle = if (useOnion) "Tor Onion v3 • Verified" else "${peer.ipAddress}:${peer.port} • Verified",
                    type = ChatType.DIRECT,
                    peerNodeId = peer.nodeId,
                    folder = ChatFolder.DIRECT,
                    lastMessagePreview = "Contact request accepted • ML-KEM-768 paired",
                    lastMessageTime = now,
                    unreadCount = 0,
                    isPinned = false,
                    isMuted = false,
                    selfDestructSeconds = if (settings.torParanoidMode) 300 else 0,
                    chainHeadHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
                    blockHeight = 0L,
                    memberCount = 2,
                    avatarColorHex = peer.avatarColorHex
                )
            )
            sendMessage(
                chatId = chatId,
                content = "Contact request accepted • ML-KEM-768 + ECDH encryption active.",
                messageType = MessageType.SYSTEM
            )
        }

        val me = db.identityDao().getIdentity()
        if (me != null) {
            scope.launch {
                val ep = p2pEngine.globalEndpointFlow.value
                val myPort = p2pEngine.telemetry.value.listenPort
                val frame = "CONTACT_ACCEPT|${req.requestId}|${me.nodeId}|${me.displayName}|$myPort|${ep.publicIp ?: ""}|${ep.publicPort}|${me.onionAddress}|${me.publicKeyHex}"
                p2pEngine.sendToPeerBestEffort(
                    peerNodeId = peer.nodeId,
                    primaryHost = peer.ipAddress,
                    primaryPort = peer.port,
                    frame = frame,
                    useTorSocks = settings.torSocksBridge || useOnion,
                    torParanoidMode = settings.torParanoidMode
                )
            }
        }
        return chatId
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
        CallNotificationManager.dismissContactRequestNotification(context, req.peerNodeId)
        db.contactRequestDao().updateStatusForPeer(
            req.peerNodeId,
            ContactRequestStatus.DECLINED,
            System.currentTimeMillis()
        )
        val me = db.identityDao().getIdentity() ?: return
        val settings = settingsRepository.settingsFlow.first()
        scope.launch {
            p2pEngine.sendToPeerBestEffort(
                peerNodeId = req.peerNodeId,
                primaryHost = req.ipAddress.ifBlank { null },
                primaryPort = req.port,
                frame = "CONTACT_DECLINE|${req.requestId}|${me.nodeId}",
                useTorSocks = settings.torSocksBridge || settings.torParanoidMode,
                torParanoidMode = settings.torParanoidMode
            )
        }
    }

    suspend fun deleteContactRequest(requestId: String) {
        db.contactRequestDao().deleteRequest(requestId)
    }

    private fun readAttachmentBytesForWire(uriOrPath: String?, maxBytes: Int): ByteArray? {
        if (uriOrPath.isNullOrBlank()) return null
        return runCatching {
            if (uriOrPath.startsWith("/")) {
                val f = File(uriOrPath)
                if (f.exists() && f.length() in 1..maxBytes.toLong()) f.readBytes() else null
            } else {
                val uri = Uri.parse(uriOrPath)
                context.contentResolver.openInputStream(uri)?.use { input ->
                    val raw = input.readBytes()
                    if (raw.size in 1..maxBytes) raw else null
                }
            }
        }.getOrNull()
    }

    suspend fun sendCallSignal(peerNodeId: String?, isVideo: Boolean, isEnd: Boolean) {
        sendCallSignal(peerNodeId, isVideo, if (isEnd) "END" else "INVITE")
    }

    suspend fun sendCallSignal(peerNodeId: String?, isVideo: Boolean, action: String) {
        if (peerNodeId.isNullOrBlank()) return
        val identity = db.identityDao().getIdentity() ?: return
        val dbPeer = db.peerDao().getPeer(peerNodeId)
        val dhtPeer = p2pEngine.globalTransport.dhtPeers[peerNodeId]
        val settings = settingsRepository.settingsFlow.first()
        val mode = if (isVideo) "VIDEO" else "AUDIO"
        val seq = System.currentTimeMillis()
        val frame = "CALL|${identity.nodeId}|${identity.displayName}|$mode|$action|$seq"

        val useTor = settings.torSocksBridge || settings.torParanoidMode
        val host = when {
            settings.torParanoidMode -> dbPeer?.onionAddress ?: dhtPeer?.onionAddress
            dbPeer != null -> dbPeer.ipAddress
            dhtPeer != null -> dhtPeer.publicIp ?: dhtPeer.lanIp
            else -> null
        }
        val port = when {
            settings.torParanoidMode -> 42420
            dbPeer != null -> dbPeer.port
            dhtPeer != null -> if (dhtPeer.publicIp != null && dhtPeer.publicPort > 0) dhtPeer.publicPort else dhtPeer.lanPort
            else -> 42420
        }
        p2pEngine.sendToPeerBestEffort(
            peerNodeId = peerNodeId,
            primaryHost = host,
            primaryPort = port,
            frame = frame,
            useTorSocks = useTor,
            torParanoidMode = settings.torParanoidMode
        )
    }

    suspend fun sendVoiceAudioFrame(peerNodeId: String?, pcmBytes: ByteArray) {
        if (peerNodeId.isNullOrBlank()) return
        val settings = settingsRepository.settingsFlow.first()
        if (settings.torParanoidMode) return
        val dhtPeer = p2pEngine.globalTransport.dhtPeers[peerNodeId]
        val dbPeer = db.peerDao().getPeer(peerNodeId)
        val host = dhtPeer?.publicIp ?: dbPeer?.ipAddress ?: dhtPeer?.lanIp ?: return
        val port = if (dhtPeer?.publicIp != null && dhtPeer.publicPort > 0) dhtPeer.publicPort else (dbPeer?.port ?: dhtPeer?.lanPort ?: 42420)
        p2pEngine.sendVoiceAudioFrame(host, port, pcmBytes)
    }

    private suspend fun appendIncomingMessage(
        chatId: String,
        messageId: String,
        senderNodeId: String,
        senderName: String,
        content: String,
        messageType: MessageType,
        attachmentUri: String? = null,
        attachmentCid: String? = null,
        attachmentName: String? = null,
        attachmentSizeBytes: Long = 0L,
        voiceDurationSec: Int = 0,
        timestamp: Long
    ) {
        val chat = db.chatDao().getChat(chatId) ?: return
        val latest = db.messageDao().getLatestMessage(chatId)
        val nextIndex = (latest?.blockIndex ?: 0L) + 1L
        val prevHash = latest?.blockHash ?: QuantumCryptoEngine.GENESIS_PREV_HASH
        val payloadHash = QuantumCryptoEngine.sha256Hex("$senderNodeId|$timestamp|$content")
        val blockHash = QuantumCryptoEngine.computeBlockHash(
            blockIndex = nextIndex,
            prevBlockHash = prevHash,
            senderNodeId = senderNodeId,
            timestamp = timestamp,
            payloadHash = payloadHash
        )
        db.messageDao().insertMessage(
            MessageEntity(
                messageId = messageId,
                chatId = chatId,
                senderNodeId = senderNodeId,
                senderName = senderName,
                isFromMe = false,
                content = content,
                messageType = messageType,
                attachmentUri = attachmentUri,
                attachmentCid = attachmentCid,
                attachmentName = attachmentName,
                attachmentSizeBytes = attachmentSizeBytes,
                voiceDurationSec = voiceDurationSec,
                timestamp = timestamp,
                blockIndex = nextIndex,
                prevBlockHash = prevHash,
                blockHash = blockHash
            )
        )
        db.chatDao().updateChat(
            chat.copy(
                lastMessagePreview = content,
                lastMessageTime = timestamp,
                unreadCount = chat.unreadCount + 1,
                chainHeadHash = blockHash,
                blockHeight = nextIndex
            )
        )
    }

    suspend fun toggleReaction(message: MessageEntity, emoji: String) {
        val map = linkedMapOf<String, Int>()
        if (message.reactions.isNotBlank()) {
            message.reactions.split(",").forEach { entry ->
                val parts = entry.split(":")
                if (parts.size == 2) {
                    map[parts[0]] = parts[1].toIntOrNull() ?: 1
                }
            }
        }
        val current = map[emoji] ?: 0
        if (current > 0) {
            if (current == 1) map.remove(emoji) else map[emoji] = current - 1
        } else {
            map[emoji] = 1
        }
        val serialized = map.entries.joinToString(",") { "${it.key}:${it.value}" }
        db.messageDao().updateReactions(message.messageId, serialized)
    }

    suspend fun togglePinMessage(message: MessageEntity) {
        db.messageDao().updatePinned(message.messageId, !message.isPinned)
    }

    suspend fun setChatSelfDestruct(chatId: String, seconds: Int) {
        val chat = db.chatDao().getChat(chatId) ?: return
        db.chatDao().updateChat(chat.copy(selfDestructSeconds = seconds))
    }

    suspend fun clearChatUnread(chatId: String) {
        CallNotificationManager.dismissChatNotification(context, chatId)
        db.chatDao().clearUnread(chatId)
    }

    suspend fun verifyChatBlockchain(chatId: String): QuantumCryptoEngine.ChainVerificationResult {
        val msgs = db.messageDao().getMessagesForChatOnce(chatId)
        return QuantumCryptoEngine.verifyConversationChain(
            msgs.map {
                QuantumCryptoEngine.BlockCheckInput(
                    blockIndex = it.blockIndex,
                    prevBlockHash = it.prevBlockHash,
                    blockHash = it.blockHash,
                    senderNodeId = it.senderNodeId,
                    timestamp = it.timestamp,
                    content = it.content
                )
            }
        )
    }

    suspend fun shareUriToSwarmAndChat(uri: Uri, chatId: String?, isImageHint: Boolean): SwarmFileEntity? {
        runCatching {
            context.contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION
            )
        }
        // Copy URI into app-private chat_media storage so temporary Photo Picker URIs never break sender playback/preview!
        val copiedFile = copyUriToLocalMedia(uri)
        val effectiveUri = copiedFile?.let { Uri.fromFile(it) } ?: uri
        val mime = context.contentResolver.getType(uri).orEmpty().lowercase()
        val displayName = resolveDisplayName(uri) ?: copiedFile?.name ?: "media"

        val swarmFile = FileChunker.ingestUriToSwarm(context, effectiveUri, chatId) ?: return null
        db.swarmFileDao().upsertFile(swarmFile)

        if (chatId != null) {
            val resolvedType = when {
                mime.startsWith("image/") || isImageHint && !mime.startsWith("video/") -> MessageType.IMAGE
                mime.startsWith("video/") || listOf(".mp4", ".mkv", ".webm", ".mov", ".avi").any { displayName.endsWith(it, true) } -> MessageType.VIDEO
                mime.startsWith("audio/") -> MessageType.VOICE
                else -> MessageType.FILE
            }
            val cleanCaption = when (resolvedType) {
                MessageType.IMAGE -> displayName
                MessageType.VIDEO -> displayName
                MessageType.VOICE -> "Audio • $displayName"
                else -> displayName
            }
            sendMessage(
                chatId = chatId,
                content = cleanCaption,
                messageType = resolvedType,
                attachmentUri = copiedFile?.absolutePath ?: effectiveUri.toString(),
                attachmentCid = swarmFile.cid,
                attachmentName = swarmFile.fileName,
                attachmentSizeBytes = swarmFile.totalSizeBytes
            )
        }
        return swarmFile
    }

    private fun resolveDisplayName(uri: Uri): String? {
        return runCatching {
            context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (cursor.moveToFirst() && idx >= 0) cursor.getString(idx) else null
            }
        }.getOrNull()
    }

    private fun copyUriToLocalMedia(uri: Uri): File? {
        return runCatching {
            val dir = File(context.filesDir, "chat_media").apply { mkdirs() }
            val name = (resolveDisplayName(uri) ?: "media_${System.currentTimeMillis()}")
                .replace(Regex("[\\\\/:*?\"<>|]"), "_")
            val target = File(dir, "${System.currentTimeMillis()}_$name")
            context.contentResolver.openInputStream(uri)?.use { input ->
                target.outputStream().use { out ->
                    input.copyTo(out)
                }
            }
            if (target.exists() && target.length() > 0L) target else null
        }.getOrNull()
    }

    suspend fun toggleSwarmPause(file: SwarmFileEntity) {
        db.swarmFileDao().upsertFile(
            file.copy(
                isPaused = !file.isPaused,
                isSeeding = file.isPaused
            )
        )
    }

    suspend fun toggleSwarmPin(file: SwarmFileEntity) {
        db.swarmFileDao().upsertFile(file.copy(isPinnedLocal = !file.isPinnedLocal))
    }

    suspend fun deleteSwarmFile(cid: String) {
        db.swarmFileDao().deleteFile(cid)
    }

    suspend fun verifySwarmFile(file: SwarmFileEntity): Pair<Boolean, Int> {
        return FileChunker.verifySwarmIntegrity(context, file)
    }

    suspend fun togglePeerVerified(peer: PeerEntity) {
        db.peerDao().setVerified(peer.nodeId, !peer.isVerified)
    }
}

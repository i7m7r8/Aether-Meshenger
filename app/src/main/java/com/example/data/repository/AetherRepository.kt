package com.example.data.repository

import android.content.Context
import android.content.Intent
import android.net.Uri
import com.example.crypto.QuantumCryptoEngine
import com.example.data.local.AppDatabase
import com.example.data.local.ChatEntity
import com.example.data.local.ChatFolder
import com.example.data.local.ChatType
import com.example.data.local.LocalIdentityEntity
import com.example.data.local.MessageEntity
import com.example.data.local.MessageType
import com.example.data.local.PeerEntity
import com.example.data.local.SwarmFileEntity
import com.example.media.CallNotificationManager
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
    val p2pTelemetryFlow: StateFlow<P2pEngineTelemetry> = p2pEngine.telemetry
    val torStateFlow: StateFlow<TorDaemonState> = torManager.state

    private val _incomingCall = MutableStateFlow<IncomingCallInvite?>(null)
    val incomingCall: StateFlow<IncomingCallInvite?> = _incomingCall.asStateFlow()

    private val _remoteCallSignals = MutableSharedFlow<RemoteCallSignal>(extraBufferCapacity = 16)
    val remoteCallSignals: SharedFlow<RemoteCallSignal> = _remoteCallSignals.asSharedFlow()

    fun observeChat(chatId: String): Flow<ChatEntity?> = db.chatDao().observeChat(chatId)
    fun observeMessages(chatId: String): Flow<List<MessageEntity>> = db.messageDao().observeMessagesForChat(chatId)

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
                        val peer = PeerEntity(
                            nodeId = event.nodeId,
                            displayName = event.displayName,
                            onionAddress = event.onionAddress,
                            ipAddress = event.ipAddress,
                            port = event.port,
                            meshVirtualIp = existing?.meshVirtualIp ?: "10.66.0.$virtualOctet",
                            publicKeyHex = event.publicKeyHex,
                            latencyMs = event.measuredLatencyMs,
                            isOnline = true,
                            isVerified = existing?.isVerified ?: false,
                            hopCount = 1,
                            lastSeenAt = System.currentTimeMillis(),
                            avatarColorHex = 0xFF38BDF8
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
                    is IncomingP2pEvent.MessageReceived -> {
                        val targetChatId = if (db.chatDao().getChat(event.chatId) != null) {
                            event.chatId
                        } else {
                            "direct_${event.senderNodeId.take(12)}"
                        }
                        if (db.chatDao().getChat(targetChatId) == null) {
                            db.chatDao().upsertChat(
                                ChatEntity(
                                    chatId = targetChatId,
                                    title = event.senderName,
                                    subtitle = "Serverless P2P • ${event.senderNodeId.take(10)}",
                                    type = ChatType.DIRECT,
                                    peerNodeId = event.senderNodeId,
                                    folder = ChatFolder.DIRECT,
                                    lastMessagePreview = event.plaintextContent,
                                    lastMessageTime = event.timestamp,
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
                        appendIncomingMessage(
                            chatId = targetChatId,
                            senderNodeId = event.senderNodeId,
                            senderName = event.senderName,
                            content = event.plaintextContent,
                            timestamp = event.timestamp
                        )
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
                                        senderNodeId = event.peerNodeId,
                                        senderName = event.peerName,
                                        content = label,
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
                                        senderNodeId = event.peerNodeId,
                                        senderName = event.peerName,
                                        content = "Peer ended call",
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
            isVerified = true, // Verified via physical/out-of-band QR exchange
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
            MessageType.IMAGE -> "Photo • ${attachmentName ?: "Encrypted"}"
            MessageType.FILE -> "Swarm File • ${attachmentName ?: "CID"}"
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

        // Dispatch AES-GCM encrypted wire frame over TCP / Tor SOCKS5
        if (peer != null && messageType != MessageType.SYSTEM) {
            val settings = settingsRepository.settingsFlow.first()
            scope.launch {
                val host = if (settings.torParanoidMode) peer.onionAddress else peer.ipAddress
                val port = if (settings.torParanoidMode) 42420 else peer.port
                val frame = "ENCMSG|$chatId|${identity.nodeId}|${identity.publicKeyHex}|${identity.displayName}|${msg.messageId}|${sealed.ciphertextBase64}|${sealed.blockHash}|$now"
                val rtt = p2pEngine.sendPeerFrame(host, port, frame, settings.torSocksBridge || settings.torParanoidMode)
                if (rtt != null) {
                    db.peerDao().upsertPeer(peer.copy(latencyMs = rtt, isOnline = true, lastSeenAt = System.currentTimeMillis()))
                }
            }
        }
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
        val frame = "CALL|${identity.nodeId}|${identity.displayName}|$mode|$action"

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
        if (!host.isNullOrBlank()) {
            val rtt = p2pEngine.sendPeerFrame(host, port, frame, useTor)
            if (rtt == null && !settings.torParanoidMode && dhtPeer?.publicIp != null && dhtPeer.publicPort > 0 && dhtPeer.publicIp != host) {
                p2pEngine.sendPeerFrame(dhtPeer.publicIp, dhtPeer.publicPort, frame, false)
            }
        }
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
        senderNodeId: String,
        senderName: String,
        content: String,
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
                messageId = UUID.randomUUID().toString(),
                chatId = chatId,
                senderNodeId = senderNodeId,
                senderName = senderName,
                isFromMe = false,
                content = content,
                messageType = MessageType.TEXT,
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

    suspend fun shareUriToSwarmAndChat(uri: Uri, chatId: String?, isImage: Boolean): SwarmFileEntity? {
        runCatching {
            context.contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION
            )
        }
        val swarmFile = FileChunker.ingestUriToSwarm(context, uri, chatId) ?: return null
        db.swarmFileDao().upsertFile(swarmFile)
        if (chatId != null) {
            sendMessage(
                chatId = chatId,
                content = if (isImage) "Shared encrypted photo (${FileChunker.formatBytes(swarmFile.totalSizeBytes)})" else "Shared decentralized file via P2P Swarm",
                messageType = if (isImage) MessageType.IMAGE else MessageType.FILE,
                attachmentUri = uri.toString(),
                attachmentCid = swarmFile.cid,
                attachmentName = swarmFile.fileName,
                attachmentSizeBytes = swarmFile.totalSizeBytes
            )
        }
        return swarmFile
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

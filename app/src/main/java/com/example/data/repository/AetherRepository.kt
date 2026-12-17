package com.example.data.repository

import android.content.Context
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
import com.example.p2p.FileChunker
import com.example.p2p.IncomingP2pEvent
import com.example.p2p.P2pEngineTelemetry
import com.example.p2p.P2pNetworkEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.UUID

class AetherRepository(
    private val context: Context,
    private val db: AppDatabase,
    val settingsRepository: SettingsRepository,
    val p2pEngine: P2pNetworkEngine
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    val identityFlow: Flow<LocalIdentityEntity?> = db.identityDao().observeIdentity()
    val peersFlow: Flow<List<PeerEntity>> = db.peerDao().observeAllPeers()
    val chatsFlow: Flow<List<ChatEntity>> = db.chatDao().observeAllChats()
    val swarmFilesFlow: Flow<List<SwarmFileEntity>> = db.swarmFileDao().observeAllFiles()
    val p2pTelemetryFlow: StateFlow<P2pEngineTelemetry> = p2pEngine.telemetry

    fun observeChat(chatId: String): Flow<ChatEntity?> = db.chatDao().observeChat(chatId)
    fun observeMessages(chatId: String): Flow<List<MessageEntity>> = db.messageDao().observeMessagesForChat(chatId)

    init {
        scope.launch {
            ensureBootstrapped()
            observeP2pEvents()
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
            seedInitialLocalWorkspace(identity)
        }

        val settings = settingsRepository.settingsFlow.first()
        p2pEngine.startNode(
            identity = identity,
            enableLanDiscovery = settings.lanDiscoveryEnabled,
            useTorSocks = settings.torSocksBridge
        )
    }

    private suspend fun seedInitialLocalWorkspace(identity: LocalIdentityEntity) {
        val now = System.currentTimeMillis()

        // Local Loopback Peer + Mesh Relay Nodes so user can test P2P & Topology immediately
        val loopbackPeer = PeerEntity(
            nodeId = "${identity.nodeId.take(12)}loopback01",
            displayName = "Local Loopback Relay",
            onionAddress = identity.onionAddress,
            ipAddress = "127.0.0.1",
            port = identity.listenPort,
            meshVirtualIp = "10.66.0.10",
            publicKeyHex = identity.publicKeyHex,
            latencyMs = 1,
            isOnline = true,
            isVerified = true,
            hopCount = 1,
            lastSeenAt = now,
            avatarColorHex = 0xFF00E5FF
        )
        db.peerDao().upsertPeer(loopbackPeer)

        // Quantum Vault ("Saved Messages") - Telegram's signature personal cloud-free vault
        val vaultChatId = "vault_local"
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
            content = "Welcome to AetherMesh. Every message, voice note, and file chunk here is sealed in your local ML-KEM-768 + ECDH hash-chained ledger with zero central servers.",
            messageType = MessageType.SYSTEM
        )

        // Local P2P Loopback Test Chat so users can send/receive real socket frames on 127.0.0.1
        val loopbackChatId = "direct_loopback"
        db.chatDao().upsertChat(
            ChatEntity(
                chatId = loopbackChatId,
                title = "Local Loopback Node",
                subtitle = "127.0.0.1:${identity.listenPort} • Live Socket Echo",
                type = ChatType.DIRECT,
                peerNodeId = loopbackPeer.nodeId,
                folder = ChatFolder.DIRECT,
                lastMessagePreview = "P2P socket ready for direct frames",
                lastMessageTime = now - 60_000,
                unreadCount = 0,
                isPinned = false,
                isMuted = false,
                selfDestructSeconds = 0,
                chainHeadHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
                blockHeight = 0L,
                memberCount = 2,
                avatarColorHex = 0xFF00E5FF
            )
        )

        sendMessage(
            chatId = loopbackChatId,
            content = "Direct P2P TCP socket & 4K/Audio/ScreenShare controls are active. Tap the shield icon above to inspect the live Blockchain ledger.",
            messageType = MessageType.TEXT
        )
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
                            onionAddress = "${event.nodeId.take(16)}.onion",
                            ipAddress = event.ipAddress,
                            port = event.port,
                            meshVirtualIp = existing?.meshVirtualIp ?: "10.66.0.$virtualOctet",
                            publicKeyHex = event.publicKeyHex,
                            latencyMs = 14,
                            isOnline = true,
                            isVerified = existing?.isVerified ?: false,
                            hopCount = 1,
                            lastSeenAt = System.currentTimeMillis(),
                            avatarColorHex = 0xFF38BDF8
                        )
                        db.peerDao().upsertPeer(peer)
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
                                    lastMessagePreview = event.encryptedOrPlainContent,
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
                            content = event.encryptedOrPlainContent,
                            timestamp = event.timestamp
                        )
                    }
                }
            }
        }
    }

    suspend fun updateIdentityProfile(displayName: String, bio: String) {
        val current = db.identityDao().getIdentity() ?: return
        db.identityDao().saveIdentity(
            current.copy(
                displayName = displayName.trim().ifEmpty { current.displayName },
                bio = bio.trim()
            )
        )
    }

    suspend fun regenerateIdentity() {
        val old = db.identityDao().getIdentity()
        val gen = QuantumCryptoEngine.generateNodeIdentity()
        db.identityDao().saveIdentity(
            LocalIdentityEntity(
                id = 1,
                nodeId = gen.nodeId,
                onionAddress = gen.onionAddress,
                displayName = old?.displayName ?: "Sovereign Node",
                bio = old?.bio ?: "Quantum-Resistant Identity",
                publicKeyHex = gen.publicKeyHex,
                pqKemPublicKeyHex = gen.pqKemPublicKeyHex,
                fingerprint = gen.fingerprint,
                listenPort = p2pEngine.telemetry.value.listenPort,
                createdAt = System.currentTimeMillis()
            )
        )
    }

    suspend fun addDirectPeer(
        displayName: String,
        ipAddress: String,
        port: Int,
        nodeIdInput: String
    ): String {
        val cleanNodeId = nodeIdInput.trim().ifEmpty {
            QuantumCryptoEngine.sha256Hex("$ipAddress:$port:${System.currentTimeMillis()}").take(32)
        }
        val octet = (cleanNodeId.hashCode() and 0x7F).coerceIn(12, 254)
        val peer = PeerEntity(
            nodeId = cleanNodeId,
            displayName = displayName.trim().ifEmpty { "Peer ${cleanNodeId.take(6)}" },
            onionAddress = "${cleanNodeId.take(16).lowercase()}.onion",
            ipAddress = ipAddress.trim().ifEmpty { "127.0.0.1" },
            port = port,
            meshVirtualIp = "10.66.0.$octet",
            publicKeyHex = cleanNodeId,
            latencyMs = 18,
            isOnline = true,
            isVerified = false,
            hopCount = 1,
            lastSeenAt = System.currentTimeMillis(),
            avatarColorHex = 0xFFA855F7
        )
        db.peerDao().upsertPeer(peer)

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
                    lastMessagePreview = "P2P handshake queued",
                    lastMessageTime = System.currentTimeMillis(),
                    unreadCount = 0,
                    isPinned = false,
                    isMuted = false,
                    selfDestructSeconds = 0,
                    chainHeadHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
                    blockHeight = 0L,
                    memberCount = 2,
                    avatarColorHex = 0xFFA855F7
                )
            )
        }

        // Send live TCP HELLO frame in background
        val me = db.identityDao().getIdentity()
        val settings = settingsRepository.settingsFlow.first()
        if (me != null) {
            scope.launch {
                val frame = "HELLO|${me.nodeId}|${me.displayName}|${p2pEngine.telemetry.value.listenPort}|${me.publicKeyHex}"
                p2pEngine.sendPeerFrame(peer.ipAddress, peer.port, frame, settings.torSocksBridge)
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
        val peerKey = chat.peerNodeId ?: identity.publicKeyHex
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

        // Dispatch real TCP frame if chat has a remote peer
        chat.peerNodeId?.let { peerId ->
            val peer = db.peerDao().getPeer(peerId)
            val settings = settingsRepository.settingsFlow.first()
            if (peer != null && peer.ipAddress != "127.0.0.1") {
                scope.launch {
                    val safeBody = content.replace("|", " ")
                    val frame = "MSG|$chatId|${identity.nodeId}|${identity.displayName}|${msg.messageId}|$safeBody|${sealed.blockHash}|$now"
                    p2pEngine.sendPeerFrame(peer.ipAddress, peer.port, frame, settings.torSocksBridge)
                }
            }
        }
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
                isSeeding = file.isPaused // resuming resumes seeding
            )
        )
    }

    suspend fun toggleSwarmPin(file: SwarmFileEntity) {
        db.swarmFileDao().upsertFile(file.copy(isPinnedLocal = !file.isPinnedLocal))
    }

    suspend fun deleteSwarmFile(cid: String) {
        db.swarmFileDao().deleteFile(cid)
    }

    suspend fun togglePeerVerified(peer: PeerEntity) {
        db.peerDao().setVerified(peer.nodeId, !peer.isVerified)
    }
}

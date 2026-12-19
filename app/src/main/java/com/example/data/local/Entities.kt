package com.example.data.local

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(tableName = "local_identity")
data class LocalIdentityEntity(
    @PrimaryKey val id: Int = 1,
    val nodeId: String,
    val onionAddress: String,
    val displayName: String,
    val bio: String,
    val publicKeyHex: String,
    val pqKemPublicKeyHex: String,
    val fingerprint: String,
    val listenPort: Int,
    val createdAt: Long,
    /** PeerPublicKeys.encode() bundle: Ed25519 + X25519 + ML-KEM-768 public keys. */
    @ColumnInfo(defaultValue = "''") val publicBundle: String = "",
    /** IdentityKeyMaterial private bundle, wrapped with Android Keystore AES-GCM. */
    @ColumnInfo(defaultValue = "''") val privateKeyBundleWrapped: String = "",
    @ColumnInfo(defaultValue = "''") val username: String = "",
    @ColumnInfo(defaultValue = "''") val profilePhotoUri: String = ""
)

@Entity(tableName = "peers")
data class PeerEntity(
    @PrimaryKey val nodeId: String,
    val displayName: String,
    val onionAddress: String,
    val ipAddress: String,
    val port: Int,
    val meshVirtualIp: String,
    val publicKeyHex: String,
    val latencyMs: Int,
    val isOnline: Boolean,
    val isVerified: Boolean,
    val hopCount: Int,
    val lastSeenAt: Long,
    val avatarColorHex: Long,
    /** PeerPublicKeys.encode() bundle; empty for legacy peers without real keys. */
    @ColumnInfo(defaultValue = "''") val publicBundle: String = "",
    @ColumnInfo(defaultValue = "0") val blocked: Boolean = false,
    @ColumnInfo(defaultValue = "''") val username: String = "",
    @ColumnInfo(defaultValue = "''") val bio: String = "",
    @ColumnInfo(defaultValue = "''") val profilePhotoUri: String = "",
    @ColumnInfo(defaultValue = "0") val profileUpdatedAt: Long = 0L
)

enum class ChatType {
    DIRECT, GROUP, CHANNEL, SECRET, VAULT
}

enum class ChatFolder {
    ALL, DIRECT, GROUPS, CHANNELS, VAULT
}

@Entity(tableName = "chats")
data class ChatEntity(
    @PrimaryKey val chatId: String,
    val title: String,
    val subtitle: String,
    val type: ChatType,
    val peerNodeId: String?,
    val folder: ChatFolder,
    val lastMessagePreview: String,
    val lastMessageTime: Long,
    val unreadCount: Int,
    val isPinned: Boolean,
    val isMuted: Boolean,
    val selfDestructSeconds: Int,
    val chainHeadHash: String,
    val blockHeight: Long,
    val memberCount: Int,
    val avatarColorHex: Long,
    @ColumnInfo(defaultValue = "0") val archived: Boolean = false,
    @ColumnInfo(defaultValue = "''") val draft: String = "",
    @ColumnInfo(defaultValue = "0") val mutedUntilMs: Long = 0L,
    @ColumnInfo(defaultValue = "''") val customFolder: String = "",
    @ColumnInfo(defaultValue = "1") val notificationsEnabled: Boolean = true,
    /** private | public (channels) */
    @ColumnInfo(defaultValue = "'private'") val channelVisibility: String = "private"
)

enum class MessageType {
    TEXT, VOICE, IMAGE, VIDEO, FILE, CALL_LOG, SYSTEM
}

@Entity(
    tableName = "messages",
    indices = [Index(value = ["chatId"], name = "index_messages_chatId")]
)
data class MessageEntity(
    @PrimaryKey val messageId: String,
    val chatId: String,
    val senderNodeId: String,
    val senderName: String,
    val isFromMe: Boolean,
    val content: String,
    val messageType: MessageType,
    val attachmentUri: String? = null,
    val attachmentCid: String? = null,
    val attachmentName: String? = null,
    val attachmentSizeBytes: Long = 0L,
    val voiceDurationSec: Int = 0,
    val replyToMessageId: String? = null,
    val replyToPreview: String? = null,
    val reactions: String = "", // format: "🔥:2,⚡:1"
    val isPinned: Boolean = false,
    val timestamp: Long,
    val expiresAt: Long? = null,
    val blockIndex: Long,
    val prevBlockHash: String,
    val blockHash: String,
    val pqAlgorithm: String = "ML-KEM-768 + X25519 PQXDH + Double Ratchet + AES-256-GCM",
    /** SENDING | SENT | DELIVERED | READ | FAILED */
    @ColumnInfo(defaultValue = "'SENT'") val deliveryStatus: String = "SENT",
    @ColumnInfo(defaultValue = "0") val editedAt: Long = 0L,
    @ColumnInfo(defaultValue = "0") val deletedAt: Long = 0L,
    @ColumnInfo(defaultValue = "0") val hiddenForMe: Boolean = false,
    @ColumnInfo(defaultValue = "''") val forwardedFrom: String = "",
    @ColumnInfo(defaultValue = "0") val scheduledAtMs: Long = 0L,
    @ColumnInfo(defaultValue = "0") val deliveredAt: Long = 0L,
    @ColumnInfo(defaultValue = "0") val readAt: Long = 0L,
    @ColumnInfo(defaultValue = "0") val viewedAt: Long = 0L
)

/** Per-peer read/view receipts (group read-by, channel views). */
@Entity(
    tableName = "message_reads",
    primaryKeys = ["messageId", "peerNodeId"],
    indices = [Index(value = ["messageId"], name = "index_message_reads_messageId")]
)
data class MessageReadEntity(
    val messageId: String,
    val peerNodeId: String,
    val readAt: Long = 0L,
    val viewedAt: Long = 0L
)

/** Edit/delete op received before its original message (applied on arrival). */
@Entity(
    tableName = "pending_message_ops",
    indices = [Index(value = ["messageId"], name = "index_pending_message_ops_messageId")]
)
data class PendingMessageOpEntity(
    @PrimaryKey val opId: String,
    val messageId: String,
    val senderNodeId: String,
    val kind: String,
    val content: String = "",
    val opAt: Long = 0L,
    val createdAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "swarm_files")
data class SwarmFileEntity(
    @PrimaryKey val cid: String,
    val fileName: String,
    val mimeType: String,
    val totalSizeBytes: Long,
    val pieceSizeBytes: Int,
    val totalPieces: Int,
    val completedPieces: Int,
    val pieceBitmap: String,
    val seedersCount: Int,
    val leechersCount: Int,
    val uploadRateKbps: Int,
    val downloadRateKbps: Int,
    val isSeeding: Boolean,
    val isPaused: Boolean,
    val isPinnedLocal: Boolean,
    val localUri: String? = null,
    val chatId: String? = null,
    val createdAt: Long
)

enum class ContactRequestDirection {
    INCOMING, OUTGOING
}

enum class ContactRequestStatus {
    PENDING, ACCEPTED, DECLINED
}

@Entity(
    tableName = "contact_requests",
    indices = [Index(value = ["peerNodeId"], name = "index_contact_requests_peerNodeId")]
)
data class ContactRequestEntity(
    @PrimaryKey val requestId: String,
    val peerNodeId: String,
    val displayName: String,
    val bio: String = "",
    val ipAddress: String = "",
    val port: Int = 42420,
    val publicIp: String? = null,
    val publicPort: Int = 0,
    val onionAddress: String = "",
    val publicKeyHex: String = "",
    val direction: ContactRequestDirection,
    @ColumnInfo(defaultValue = "''") val publicBundle: String = "",
    val status: ContactRequestStatus = ContactRequestStatus.PENDING,
    /** Advertised listen port (LAN pair), persisted on accept. */
    @ColumnInfo(defaultValue = "0") val listenPort: Int = 0,
    val createdAt: Long = System.currentTimeMillis(),
    val updatedAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "ratchet_sessions")
data class RatchetSessionEntity(
    @PrimaryKey val peerNodeId: String,
    val sessionStateJson: String,
    val dhGeneration: Int = 0,
    val pqEpoch: Int = 1,
    val sendCount: Int = 0,
    val recvCount: Int = 0,
    /** Persisted authenticated decrypt-failure counter toward reset. */
    @ColumnInfo(defaultValue = "0") val decryptFailures: Int = 0,
    val updatedAt: Long = System.currentTimeMillis()
)


/** Persistent offline queue: secure envelopes waiting for the peer to reappear (DHT/LAN/Tor). */
@Entity(
    tableName = "outbox",
    indices = [Index(value = ["peerNodeId", "nextRetryAt"], name = "index_outbox_peer_nextRetry")]
)
data class OutboxEntity(
    @PrimaryKey val outboxId: String,
    val peerNodeId: String,
    /** SECURE = ratchet envelope frame payload; CONTACT_REQ / CONTACT_ACCEPT / CONTACT_DECLINE = signed JSON payload */
    val frameType: String,
    val payload: String,
    val messageId: String? = null,
    val attempts: Int = 0,
    val nextRetryAt: Long = 0L,
    /** Persisted last error/reason code for DB-derived diagnostics UI. */
    @ColumnInfo(defaultValue = "''") val lastError: String = "",
    val createdAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "group_members", primaryKeys = ["chatId", "peerNodeId"])
data class GroupMemberEntity(
    val chatId: String,
    val peerNodeId: String,
    val addedAt: Long = System.currentTimeMillis(),
    /** owner | admin | member (channel: only owner/admin post). */
    @ColumnInfo(defaultValue = "'member'") val role: String = "member"
)

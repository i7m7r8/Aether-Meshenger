package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface IdentityDao {
    @Query("SELECT * FROM local_identity WHERE id = 1")
    fun observeIdentity(): Flow<LocalIdentityEntity?>

    @Query("SELECT * FROM local_identity WHERE id = 1")
    suspend fun getIdentity(): LocalIdentityEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun saveIdentity(identity: LocalIdentityEntity)
}

@Dao
interface PeerDao {
    @Query("SELECT * FROM peers ORDER BY isOnline DESC, latencyMs ASC")
    fun observeAllPeers(): Flow<List<PeerEntity>>

    @Query("SELECT * FROM peers WHERE nodeId = :nodeId")
    suspend fun getPeer(nodeId: String): PeerEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertPeer(peer: PeerEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertPeers(peers: List<PeerEntity>)

    @Query("UPDATE peers SET isVerified = :verified WHERE nodeId = :nodeId")
    suspend fun setVerified(nodeId: String, verified: Boolean)

    @Query("DELETE FROM peers WHERE nodeId = :nodeId")
    suspend fun deletePeer(nodeId: String)

    @Query("UPDATE peers SET blocked = :blocked WHERE nodeId = :nodeId")
    suspend fun setBlocked(nodeId: String, blocked: Boolean)

    /** Targeted profile update (never REPLACE: a stale copy must not
     *  clobber endpoint/blocked/verified fields). LWW by updatedAt. */
    @Query(
        "UPDATE peers SET displayName = :name, bio = :bio, " +
            "username = :username, profilePhotoUri = :photoUri, " +
            "profileUpdatedAt = :updatedAt WHERE nodeId = :nodeId " +
            "AND profileUpdatedAt <= :updatedAt"
    )
    suspend fun updateProfile(
        nodeId: String, name: String, bio: String, username: String,
        photoUri: String, updatedAt: Long
    ): Int

    @Query("SELECT * FROM peers WHERE username = :username LIMIT 1")
    suspend fun getPeerByUsername(username: String): PeerEntity?

    @Query(
        "SELECT * FROM peers WHERE username LIKE '%' || :query || '%' OR " +
            "displayName LIKE '%' || :query || '%' OR nodeId LIKE :query || '%' " +
            "ORDER BY isOnline DESC LIMIT 50"
    )
    suspend fun searchPeers(query: String): List<PeerEntity>
}

@Dao
interface ChatDao {
    @Query("SELECT * FROM chats ORDER BY isPinned DESC, lastMessageTime DESC")
    fun observeAllChats(): Flow<List<ChatEntity>>

    @Query("SELECT * FROM chats WHERE chatId = :chatId")
    fun observeChat(chatId: String): Flow<ChatEntity?>

    @Query("SELECT * FROM chats WHERE chatId = :chatId")
    suspend fun getChat(chatId: String): ChatEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertChat(chat: ChatEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertChats(chats: List<ChatEntity>)

    @Update
    suspend fun updateChat(chat: ChatEntity)

    @Query("UPDATE chats SET unreadCount = 0 WHERE chatId = :chatId")
    suspend fun clearUnread(chatId: String)

    @Query("DELETE FROM chats WHERE chatId = :chatId")
    suspend fun deleteChat(chatId: String)

    @Query("UPDATE chats SET archived = :archived WHERE chatId = :chatId")
    suspend fun setArchived(chatId: String, archived: Boolean)

    @Query("UPDATE chats SET isPinned = :pinned WHERE chatId = :chatId")
    suspend fun setPinned(chatId: String, pinned: Boolean)

    @Query("UPDATE chats SET isMuted = :muted, mutedUntilMs = :untilMs WHERE chatId = :chatId")
    suspend fun setMuted(chatId: String, muted: Boolean, untilMs: Long)

    @Query("UPDATE chats SET draft = :draft WHERE chatId = :chatId")
    suspend fun setDraft(chatId: String, draft: String)

    @Query("UPDATE chats SET customFolder = :folder WHERE chatId = :chatId")
    suspend fun setCustomFolder(chatId: String, folder: String)

    @Query("UPDATE chats SET notificationsEnabled = :enabled WHERE chatId = :chatId")
    suspend fun setNotificationsEnabled(chatId: String, enabled: Boolean)

    @Query("UPDATE chats SET selfDestructSeconds = :seconds WHERE chatId = :chatId")
    suspend fun setSelfDestruct(chatId: String, seconds: Int)
}

@Dao
interface MessageDao {
    @Query("SELECT * FROM messages WHERE chatId = :chatId AND hiddenForMe = 0 ORDER BY blockIndex ASC, timestamp ASC")
    fun observeMessagesForChat(chatId: String): Flow<List<MessageEntity>>

    @Query("SELECT * FROM messages WHERE chatId = :chatId ORDER BY blockIndex ASC")
    suspend fun getMessagesForChatOnce(chatId: String): List<MessageEntity>

    @Query("SELECT * FROM messages WHERE chatId = :chatId ORDER BY blockIndex DESC LIMIT 1")
    suspend fun getLatestMessage(chatId: String): MessageEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertMessage(message: MessageEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertMessages(messages: List<MessageEntity>)

    @Query("UPDATE messages SET reactions = :reactions WHERE messageId = :messageId")
    suspend fun updateReactions(messageId: String, reactions: String)

    @Query("UPDATE messages SET isPinned = :pinned WHERE messageId = :messageId")
    suspend fun updatePinned(messageId: String, pinned: Boolean)

    @Query("DELETE FROM messages WHERE expiresAt IS NOT NULL AND expiresAt <= :now")
    suspend fun deleteExpiredMessages(now: Long)

    @Query("UPDATE messages SET attachmentUri = :attachmentUri WHERE messageId = :messageId")
    suspend fun updateMessageAttachment(messageId: String, attachmentUri: String)

    @Query("DELETE FROM messages WHERE messageId = :messageId")
    suspend fun deleteMessage(messageId: String)

    @Query("UPDATE messages SET deliveryStatus = :status WHERE messageId = :messageId")
    suspend fun updateDeliveryStatus(messageId: String, status: String)

    @Query("SELECT * FROM messages WHERE messageId = :messageId LIMIT 1")
    suspend fun getMessage(messageId: String): MessageEntity?
    @Query("UPDATE messages SET content = :content, editedAt = :editedAt WHERE messageId = :messageId")
    suspend fun applyEdit(messageId: String, content: String, editedAt: Long)
    @Query("UPDATE messages SET content = '', attachmentUri = NULL, reactions = '', deletedAt = :deletedAt, isPinned = 0 WHERE messageId = :messageId")
    suspend fun applyDeleteTombstone(messageId: String, deletedAt: Long)
    @Query("UPDATE messages SET hiddenForMe = 1 WHERE messageId = :messageId")
    suspend fun hideForMe(messageId: String)
    @Query("UPDATE messages SET replyToPreview = :preview WHERE replyToMessageId = :messageId")
    suspend fun updateReplyPreviews(messageId: String, preview: String?)
    @Query("SELECT * FROM messages WHERE chatId = :chatId AND hiddenForMe = 0 ORDER BY blockIndex DESC LIMIT 1")
    suspend fun getLatestVisibleMessage(chatId: String): MessageEntity?

    @Query(
        "SELECT * FROM messages WHERE hiddenForMe = 0 AND deletedAt = 0 AND " +
            "content LIKE '%' || :query || '%' ORDER BY timestamp DESC LIMIT 100"
    )
    suspend fun searchMessages(query: String): List<MessageEntity>

    @Query("DELETE FROM messages WHERE chatId = :chatId")
    suspend fun deleteMessagesForChat(chatId: String)

    @Query(
        "SELECT * FROM messages WHERE scheduledAtMs > 0 AND scheduledAtMs <= :now " +
            "AND deliveryStatus = 'SCHEDULED' ORDER BY scheduledAtMs ASC LIMIT 50"
    )
    suspend fun getDueScheduled(now: Long): List<MessageEntity>

    @Query("UPDATE messages SET scheduledAtMs = 0 WHERE messageId = :messageId")
    suspend fun clearScheduled(messageId: String)

    @Query("DELETE FROM messages WHERE expiresAt IS NOT NULL AND expiresAt <= :now")
    suspend fun deleteExpired(now: Long): Int

    @Query("UPDATE messages SET content = :content WHERE messageId = :messageId")
    suspend fun updateContent(messageId: String, content: String)

    /** Atomic claim: only one dispatcher wins a SCHEDULED row. */
    @Query(
        "UPDATE messages SET deliveryStatus = :status, scheduledAtMs = 0, " +
            "timestamp = :timestamp WHERE messageId = :messageId " +
            "AND deliveryStatus = 'SCHEDULED'"
    )
    suspend fun markScheduledDispatching(
        messageId: String, status: String, timestamp: Long
    ): Int

    @Query(
        "UPDATE messages SET deliveredAt = CASE WHEN deliveredAt = 0 " +
            "THEN :at ELSE deliveredAt END WHERE messageId = :messageId"
    )
    suspend fun markDeliveredAt(messageId: String, at: Long)

    @Query(
        "UPDATE messages SET readAt = CASE WHEN readAt = 0 THEN :at " +
            "ELSE readAt END, deliveryStatus = 'READ' WHERE messageId = :messageId"
    )
    suspend fun markReadAt(messageId: String, at: Long)

    @Query(
        "UPDATE messages SET viewedAt = CASE WHEN viewedAt = 0 THEN :at " +
            "ELSE viewedAt END WHERE messageId = :messageId"
    )
    suspend fun markViewedAt(messageId: String, at: Long)
}

@Dao
interface PendingMessageOpDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(op: PendingMessageOpEntity)
    @Query("SELECT * FROM pending_message_ops WHERE messageId = :messageId ORDER BY opAt ASC")
    suspend fun getForMessage(messageId: String): List<PendingMessageOpEntity>
    @Query("DELETE FROM pending_message_ops WHERE messageId = :messageId")
    suspend fun deleteForMessage(messageId: String)

    @Query("DELETE FROM pending_message_ops WHERE opId = :opId")
    suspend fun deleteOp(opId: String)
    @Query("DELETE FROM pending_message_ops WHERE createdAt < :cutoff")
    suspend fun deleteOlderThan(cutoff: Long)

    @Query("SELECT COUNT(*) FROM pending_message_ops")
    suspend fun countAll(): Int

    @Query(
        "DELETE FROM pending_message_ops WHERE opId IN " +
            "(SELECT opId FROM pending_message_ops ORDER BY createdAt ASC LIMIT :count)"
    )
    suspend fun deleteOldest(count: Int)
    @Query("DELETE FROM pending_message_ops")
    suspend fun deleteAll()
}

@Dao
interface SwarmFileDao {
    @Query("SELECT * FROM swarm_files ORDER BY createdAt DESC")
    fun observeAllFiles(): Flow<List<SwarmFileEntity>>

    @Query("SELECT * FROM swarm_files WHERE cid = :cid")
    suspend fun getFile(cid: String): SwarmFileEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertFile(file: SwarmFileEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertFiles(files: List<SwarmFileEntity>)

    @Query("DELETE FROM swarm_files WHERE cid = :cid")
    suspend fun deleteFile(cid: String)
}

@Dao
interface ContactRequestDao {
    @Query("SELECT * FROM contact_requests ORDER BY updatedAt DESC")
    fun observeAllRequests(): Flow<List<ContactRequestEntity>>

    @Query("SELECT * FROM contact_requests WHERE direction = 'INCOMING' AND status = 'PENDING' ORDER BY updatedAt DESC")
    fun observePendingIncomingRequests(): Flow<List<ContactRequestEntity>>

    @Query("SELECT * FROM contact_requests WHERE peerNodeId = :peerNodeId ORDER BY updatedAt DESC LIMIT 1")
    suspend fun getRequestByPeer(peerNodeId: String): ContactRequestEntity?

    @Query("SELECT * FROM contact_requests WHERE requestId = :requestId LIMIT 1")
    suspend fun getRequestById(requestId: String): ContactRequestEntity?

    @Query("SELECT * FROM contact_requests WHERE peerNodeId = :peerNodeId ORDER BY updatedAt DESC")
    suspend fun getRequestsByPeer(peerNodeId: String): List<ContactRequestEntity>

    @Query("DELETE FROM contact_requests WHERE peerNodeId = :peerNodeId AND requestId != :keepRequestId")
    suspend fun deleteOtherRequestsForPeer(peerNodeId: String, keepRequestId: String)

    @Query("SELECT * FROM contact_requests WHERE direction = 'INCOMING' AND status = 'PENDING'")
    suspend fun getPendingIncomingOnce(): List<ContactRequestEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertRequest(request: ContactRequestEntity)

    @Query("UPDATE contact_requests SET status = :status, updatedAt = :updatedAt WHERE peerNodeId = :peerNodeId")
    suspend fun updateStatusForPeer(peerNodeId: String, status: ContactRequestStatus, updatedAt: Long)

    @Query("DELETE FROM contact_requests WHERE requestId = :requestId")
    suspend fun deleteRequest(requestId: String)

    @Query("DELETE FROM contact_requests")
    suspend fun deleteAllRequests()
}

@Dao
interface RatchetSessionDao {
    @Query("SELECT * FROM ratchet_sessions ORDER BY updatedAt DESC")
    fun observeAllSessions(): Flow<List<RatchetSessionEntity>>

    @Query("SELECT * FROM ratchet_sessions WHERE peerNodeId = :peerNodeId LIMIT 1")
    fun observeSession(peerNodeId: String): Flow<RatchetSessionEntity?>

    @Query("SELECT * FROM ratchet_sessions WHERE peerNodeId = :peerNodeId LIMIT 1")
    suspend fun getSession(peerNodeId: String): RatchetSessionEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertSession(session: RatchetSessionEntity)

    @Query("DELETE FROM ratchet_sessions WHERE peerNodeId = :peerNodeId")
    suspend fun deleteSession(peerNodeId: String)

    @Query("DELETE FROM ratchet_sessions")
    suspend fun deleteAllSessions()
    @Query("SELECT COUNT(*) FROM ratchet_sessions")
    suspend fun countSessions(): Int
}


@Dao
interface OutboxDao {
    @Query("SELECT * FROM outbox ORDER BY createdAt ASC")
    suspend fun getAll(): List<OutboxEntity>

    @Query("SELECT * FROM outbox WHERE nextRetryAt <= :now ORDER BY createdAt ASC")
    suspend fun getDue(now: Long): List<OutboxEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entry: OutboxEntity)

    @Query("DELETE FROM outbox WHERE outboxId = :outboxId")
    suspend fun delete(outboxId: String)

    @Query("SELECT * FROM outbox ORDER BY createdAt ASC")
    fun observeAll(): Flow<List<OutboxEntity>>

    @Query("DELETE FROM outbox WHERE peerNodeId = :peerNodeId AND frameType = :frameType AND outboxId != :keepId")
    suspend fun deleteDuplicates(peerNodeId: String, frameType: String, keepId: String)

    @Query("DELETE FROM outbox WHERE messageId = :messageId")
    suspend fun deleteForMessage(messageId: String)

    @Query("DELETE FROM outbox WHERE peerNodeId = :peerNodeId AND frameType = :frameType")
    suspend fun deleteForPeerType(peerNodeId: String, frameType: String)

    @Query("SELECT * FROM outbox WHERE peerNodeId = :peerNodeId ORDER BY createdAt ASC")
    suspend fun getForPeer(peerNodeId: String): List<OutboxEntity>

    @Query("DELETE FROM outbox")
    suspend fun deleteAll()
    @Query("SELECT * FROM outbox WHERE messageId = :messageId")
    suspend fun getForMessage(messageId: String): List<OutboxEntity>
}

@Dao
interface GroupMemberDao {
    @Query("SELECT * FROM group_members WHERE chatId = :chatId")
    suspend fun getMembers(chatId: String): List<GroupMemberEntity>

    @Query("SELECT * FROM group_members WHERE chatId = :chatId")
    fun observeMembers(chatId: String): Flow<List<GroupMemberEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(member: GroupMemberEntity)

    @Query("DELETE FROM group_members WHERE chatId = :chatId AND peerNodeId = :peerNodeId")
    suspend fun remove(chatId: String, peerNodeId: String)

    @Query("UPDATE group_members SET role = :role WHERE chatId = :chatId AND peerNodeId = :peerNodeId")
    suspend fun setRole(chatId: String, peerNodeId: String, role: String)

    @Query("SELECT * FROM group_members WHERE chatId = :chatId AND peerNodeId = :peerNodeId LIMIT 1")
    suspend fun getMember(chatId: String, peerNodeId: String): GroupMemberEntity?

    @Query("DELETE FROM group_members WHERE chatId = :chatId")
    suspend fun deleteForChat(chatId: String)
}


@Dao
interface MessageReadDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(read: MessageReadEntity)

    @Query("SELECT * FROM message_reads WHERE messageId = :messageId")
    suspend fun getForMessage(messageId: String): List<MessageReadEntity>

    @Query(
        "SELECT r.* FROM message_reads r JOIN messages m " +
            "ON r.messageId = m.messageId WHERE m.chatId = :chatId"
    )
    fun observeForChat(chatId: String): Flow<List<MessageReadEntity>>
}

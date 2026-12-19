package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverter
import androidx.room.TypeConverters
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

class AetherTypeConverters {
    @TypeConverter
    fun fromChatType(value: ChatType): String = value.name

    @TypeConverter
    fun toChatType(value: String): ChatType = runCatching { ChatType.valueOf(value) }.getOrDefault(ChatType.DIRECT)

    @TypeConverter
    fun fromChatFolder(value: ChatFolder): String = value.name

    @TypeConverter
    fun toChatFolder(value: String): ChatFolder = runCatching { ChatFolder.valueOf(value) }.getOrDefault(ChatFolder.ALL)

    @TypeConverter
    fun fromMessageType(value: MessageType): String = value.name

    @TypeConverter
    fun toMessageType(value: String): MessageType = runCatching { MessageType.valueOf(value) }.getOrDefault(MessageType.TEXT)

    @TypeConverter
    fun fromContactRequestDirection(value: ContactRequestDirection): String = value.name

    @TypeConverter
    fun toContactRequestDirection(value: String): ContactRequestDirection =
        runCatching { ContactRequestDirection.valueOf(value) }
            .getOrDefault(ContactRequestDirection.INCOMING)

    @TypeConverter
    fun fromContactRequestStatus(value: ContactRequestStatus): String = value.name

    @TypeConverter
    fun toContactRequestStatus(value: String): ContactRequestStatus =
        runCatching { ContactRequestStatus.valueOf(value) }
            .getOrDefault(ContactRequestStatus.PENDING)
}

@Database(
    entities = [
        LocalIdentityEntity::class,
        PeerEntity::class,
        ChatEntity::class,
        MessageEntity::class,
        SwarmFileEntity::class,
        ContactRequestEntity::class,
        RatchetSessionEntity::class,
        OutboxEntity::class,
        GroupMemberEntity::class,
        PendingMessageOpEntity::class,
        MessageReadEntity::class
    ],
    version = 7,
    exportSchema = true
)
@TypeConverters(AetherTypeConverters::class)
abstract class AppDatabase : RoomDatabase() {
    abstract fun identityDao(): IdentityDao
    abstract fun peerDao(): PeerDao
    abstract fun chatDao(): ChatDao
    abstract fun messageDao(): MessageDao
    abstract fun swarmFileDao(): SwarmFileDao
    abstract fun contactRequestDao(): ContactRequestDao
    abstract fun ratchetSessionDao(): RatchetSessionDao
    abstract fun outboxDao(): OutboxDao
    abstract fun groupMemberDao(): GroupMemberDao
    abstract fun pendingMessageOpDao(): PendingMessageOpDao
    abstract fun messageReadDao(): MessageReadDao

    companion object {
        @Volatile
        private var INSTANCE: AppDatabase? = null

        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `contact_requests` (
                        `requestId` TEXT NOT NULL,
                        `peerNodeId` TEXT NOT NULL,
                        `displayName` TEXT NOT NULL,
                        `bio` TEXT NOT NULL,
                        `ipAddress` TEXT NOT NULL,
                        `port` INTEGER NOT NULL,
                        `publicIp` TEXT,
                        `publicPort` INTEGER NOT NULL,
                        `onionAddress` TEXT NOT NULL,
                        `publicKeyHex` TEXT NOT NULL,
                        `direction` TEXT NOT NULL,
                        `status` TEXT NOT NULL,
                        `createdAt` INTEGER NOT NULL,
                        `updatedAt` INTEGER NOT NULL,
                        PRIMARY KEY(`requestId`)
                    )
                    """.trimIndent()
                )
            }
        }

        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `ratchet_sessions` (
                        `peerNodeId` TEXT NOT NULL,
                        `sessionStateJson` TEXT NOT NULL,
                        `dhGeneration` INTEGER NOT NULL,
                        `pqEpoch` INTEGER NOT NULL,
                        `sendCount` INTEGER NOT NULL,
                        `recvCount` INTEGER NOT NULL,
                        `updatedAt` INTEGER NOT NULL,
                        PRIMARY KEY(`peerNodeId`)
                    )
                    """.trimIndent()
                )
            }
        }

        val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE local_identity ADD COLUMN publicBundle TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE local_identity ADD COLUMN privateKeyBundleWrapped TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE peers ADD COLUMN publicBundle TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE messages ADD COLUMN deliveryStatus TEXT NOT NULL DEFAULT 'SENT'")
                db.execSQL("ALTER TABLE contact_requests ADD COLUMN publicBundle TEXT NOT NULL DEFAULT ''")
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `outbox` (`outboxId` TEXT NOT NULL, `peerNodeId` TEXT NOT NULL, " +
                        "`frameType` TEXT NOT NULL, `payload` TEXT NOT NULL, `messageId` TEXT, `attempts` INTEGER NOT NULL, " +
                        "`nextRetryAt` INTEGER NOT NULL, `createdAt` INTEGER NOT NULL, PRIMARY KEY(`outboxId`))"
                )
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `group_members` (`chatId` TEXT NOT NULL, `peerNodeId` TEXT NOT NULL, " +
                        "`addedAt` INTEGER NOT NULL, PRIMARY KEY(`chatId`, `peerNodeId`))"
                )
            }
        }

        val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE outbox ADD COLUMN lastError TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE contact_requests ADD COLUMN listenPort INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE ratchet_sessions ADD COLUMN decryptFailures INTEGER NOT NULL DEFAULT 0")
            }
        }

        val MIGRATION_5_6 = object : Migration(5, 6) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE messages ADD COLUMN editedAt INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE messages ADD COLUMN deletedAt INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE messages ADD COLUMN hiddenForMe INTEGER NOT NULL DEFAULT 0")
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `pending_message_ops` (`opId` TEXT NOT NULL, " +
                        "`messageId` TEXT NOT NULL, `senderNodeId` TEXT NOT NULL, `kind` TEXT NOT NULL, " +
                        "`content` TEXT NOT NULL, `opAt` INTEGER NOT NULL, `createdAt` INTEGER NOT NULL, " +
                        "PRIMARY KEY(`opId`))"
                )
            }
        }

        val MIGRATION_6_7 = object : Migration(6, 7) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE local_identity ADD COLUMN username TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE local_identity ADD COLUMN profilePhotoUri TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE peers ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE peers ADD COLUMN username TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE peers ADD COLUMN bio TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE peers ADD COLUMN profilePhotoUri TEXT NOT NULL DEFAULT ''")
            db.execSQL("ALTER TABLE peers ADD COLUMN profileUpdatedAt INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE chats ADD COLUMN archived INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE chats ADD COLUMN draft TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE chats ADD COLUMN mutedUntilMs INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE chats ADD COLUMN customFolder TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE chats ADD COLUMN notificationsEnabled INTEGER NOT NULL DEFAULT 1")
                db.execSQL("ALTER TABLE messages ADD COLUMN forwardedFrom TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE messages ADD COLUMN scheduledAtMs INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE group_members ADD COLUMN role TEXT NOT NULL DEFAULT 'member'")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_chatId ON messages(chatId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_message_ops_messageId ON pending_message_ops(messageId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_contact_requests_peerNodeId ON contact_requests(peerNodeId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_outbox_peer_nextRetry ON outbox(peerNodeId, nextRetryAt)")
                db.execSQL("ALTER TABLE chats ADD COLUMN channelVisibility TEXT NOT NULL DEFAULT 'private'")
                db.execSQL("ALTER TABLE messages ADD COLUMN deliveredAt INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE messages ADD COLUMN readAt INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE messages ADD COLUMN viewedAt INTEGER NOT NULL DEFAULT 0")
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS message_reads (" +
                        "messageId TEXT NOT NULL, peerNodeId TEXT NOT NULL, " +
                        "readAt INTEGER NOT NULL DEFAULT 0, " +
                        "viewedAt INTEGER NOT NULL DEFAULT 0, " +
                        "PRIMARY KEY(messageId, peerNodeId))"
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS index_message_reads_messageId ON message_reads(messageId)")
            }
        }

        fun getInstance(context: Context): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "aethermesh_vault.db"
                )
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5, MIGRATION_5_6, MIGRATION_6_7)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}

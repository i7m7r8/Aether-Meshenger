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
    fun toChatType(value: String): ChatType = ChatType.valueOf(value)

    @TypeConverter
    fun fromChatFolder(value: ChatFolder): String = value.name

    @TypeConverter
    fun toChatFolder(value: String): ChatFolder = ChatFolder.valueOf(value)

    @TypeConverter
    fun fromMessageType(value: MessageType): String = value.name

    @TypeConverter
    fun toMessageType(value: String): MessageType = MessageType.valueOf(value)

    @TypeConverter
    fun fromContactRequestDirection(value: ContactRequestDirection): String = value.name

    @TypeConverter
    fun toContactRequestDirection(value: String): ContactRequestDirection =
        ContactRequestDirection.valueOf(value)

    @TypeConverter
    fun fromContactRequestStatus(value: ContactRequestStatus): String = value.name

    @TypeConverter
    fun toContactRequestStatus(value: String): ContactRequestStatus =
        ContactRequestStatus.valueOf(value)
}

@Database(
    entities = [
        LocalIdentityEntity::class,
        PeerEntity::class,
        ChatEntity::class,
        MessageEntity::class,
        SwarmFileEntity::class,
        ContactRequestEntity::class,
        RatchetSessionEntity::class
    ],
    version = 3,
    exportSchema = false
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

        fun getInstance(context: Context): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "aethermesh_vault.db"
                )
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}

package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverter
import androidx.room.TypeConverters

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
}

@Database(
    entities = [
        LocalIdentityEntity::class,
        PeerEntity::class,
        ChatEntity::class,
        MessageEntity::class,
        SwarmFileEntity::class
    ],
    version = 1,
    exportSchema = false
)
@TypeConverters(AetherTypeConverters::class)
abstract class AppDatabase : RoomDatabase() {
    abstract fun identityDao(): IdentityDao
    abstract fun peerDao(): PeerDao
    abstract fun chatDao(): ChatDao
    abstract fun messageDao(): MessageDao
    abstract fun swarmFileDao(): SwarmFileDao

    companion object {
        @Volatile
        private var INSTANCE: AppDatabase? = null

        fun getInstance(context: Context): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "aethermesh_vault.db"
                ).build().also { INSTANCE = it }
            }
        }
    }
}

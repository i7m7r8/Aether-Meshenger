package com.example.p2p

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.example.crypto.QuantumCryptoEngine
import com.example.data.local.SwarmFileEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.MessageDigest

object FileChunker {

    private const val PIECE_SIZE_BYTES = 256 * 1024 // 256 KB BitTorrent-style chunks

    suspend fun ingestUriToSwarm(
        context: Context,
        uri: Uri,
        chatId: String? = null
    ): SwarmFileEntity? = withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        var fileName = "aether_blob_${System.currentTimeMillis()}"
        var fileSize = 0L

        resolver.query(uri, null, null, null, null)?.use { cursor ->
            val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
            if (cursor.moveToFirst()) {
                if (nameIdx >= 0) fileName = cursor.getString(nameIdx) ?: fileName
                if (sizeIdx >= 0) fileSize = cursor.getLong(sizeIdx)
            }
        }

        val mimeType = resolver.getType(uri) ?: "application/octet-stream"
        val pieceHashes = mutableListOf<String>()
        var measuredSize = 0L

        resolver.openInputStream(uri)?.use { input ->
            val buffer = ByteArray(PIECE_SIZE_BYTES)
            while (true) {
                var readTotal = 0
                while (readTotal < PIECE_SIZE_BYTES) {
                    val r = input.read(buffer, readTotal, PIECE_SIZE_BYTES - readTotal)
                    if (r <= 0) break
                    readTotal += r
                }
                if (readTotal <= 0) break
                measuredSize += readTotal
                val pieceBytes = if (readTotal == PIECE_SIZE_BYTES) buffer else buffer.copyOf(readTotal)
                val digest = QuantumCryptoEngine.sha256(pieceBytes)
                pieceHashes += digest.joinToString("") { "%02x".format(it) }
            }
        } ?: return@withContext null

        val finalSize = if (measuredSize > 0L) measuredSize else fileSize
        val totalPieces = pieceHashes.size.coerceAtLeast(1)
        val merkleRoot = if (pieceHashes.isEmpty()) {
            QuantumCryptoEngine.sha256Hex(fileName + finalSize)
        } else {
            val md = MessageDigest.getInstance("SHA-256")
            pieceHashes.forEach { md.update(it.toByteArray()) }
            md.digest().joinToString("") { "%02x".format(it) }
        }

        val cid = "bafy${merkleRoot.take(36)}"
        SwarmFileEntity(
            cid = cid,
            fileName = fileName,
            mimeType = mimeType,
            totalSizeBytes = finalSize,
            pieceSizeBytes = PIECE_SIZE_BYTES,
            totalPieces = totalPieces,
            completedPieces = totalPieces,
            pieceBitmap = "1".repeat(totalPieces),
            seedersCount = 1,
            leechersCount = 0,
            uploadRateKbps = 0,
            downloadRateKbps = 0,
            isSeeding = true,
            isPaused = false,
            isPinnedLocal = true,
            localUri = uri.toString(),
            chatId = chatId,
            createdAt = System.currentTimeMillis()
        )
    }

    suspend fun readPieceBytes(
        context: Context,
        uriString: String?,
        pieceIndex: Int,
        pieceSizeBytes: Int = PIECE_SIZE_BYTES
    ): ByteArray? = withContext(Dispatchers.IO) {
        if (uriString.isNullOrBlank() || pieceIndex < 0) return@withContext null
        runCatching {
            val uri = Uri.parse(uriString)
            context.contentResolver.openInputStream(uri)?.use { input ->
                val targetOffset = pieceIndex.toLong() * pieceSizeBytes.toLong()
                var skipped = 0L
                while (skipped < targetOffset) {
                    val s = input.skip(targetOffset - skipped)
                    if (s <= 0L) {
                        if (input.read() == -1) return@withContext null
                        skipped++
                    } else {
                        skipped += s
                    }
                }
                val buf = ByteArray(pieceSizeBytes)
                var readTotal = 0
                while (readTotal < pieceSizeBytes) {
                    val r = input.read(buf, readTotal, pieceSizeBytes - readTotal)
                    if (r <= 0) break
                    readTotal += r
                }
                if (readTotal <= 0) null else if (readTotal == pieceSizeBytes) buf else buf.copyOf(readTotal)
            }
        }.getOrNull()
    }

    suspend fun verifySwarmIntegrity(
        context: Context,
        file: SwarmFileEntity
    ): Pair<Boolean, Int> = withContext(Dispatchers.IO) {
        val uriStr = file.localUri ?: return@withContext (false to 0)
        val recomputed = runCatching { ingestUriToSwarm(context, Uri.parse(uriStr), file.chatId) }.getOrNull()
            ?: return@withContext (false to 0)
        (recomputed.cid == file.cid) to recomputed.totalPieces
    }

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024) return "%.1f KB".format(kb)
        val mb = kb / 1024.0
        if (mb < 1024) return "%.1f MB".format(mb)
        val gb = mb / 1024.0
        return "%.2f GB".format(gb)
    }
}

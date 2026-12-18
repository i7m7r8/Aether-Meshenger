package com.example.download

import android.content.Context
import android.net.Uri
import android.os.Environment
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.net.URLDecoder
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

enum class DownloadStatus {
    QUEUED,
    DOWNLOADING,
    PAUSED,
    COMPLETED,
    FAILED
}

data class ChunkState(
    val index: Int,
    val startByte: Long,
    val endByte: Long,
    val downloadedBytes: Long = 0L
) {
    val totalBytes: Long get() = (endByte - startByte + 1L).coerceAtLeast(1L)
    val progress: Float get() = (downloadedBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
}

data class MultiChunkDownloadItem(
    val id: String,
    val title: String,
    val url: String,
    val localFilePath: String,
    val totalBytes: Long = 0L,
    val downloadedBytes: Long = 0L,
    val speedBytesPerSec: Long = 0L,
    val status: DownloadStatus = DownloadStatus.QUEUED,
    val chunks: List<ChunkState> = emptyList(),
    val headers: Map<String, String> = emptyMap(),
    val supportsRanges: Boolean = false,
    val errorMessage: String? = null
) {
    val progress: Float
        get() = if (totalBytes > 0L) (downloadedBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f) else 0f
}

class MultiChunkDownloader(
    private val context: Context,
    private val onDownloadCompleted: suspend (File, MultiChunkDownloadItem) -> Unit = { _, _ -> }
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val httpClient = OkHttpClient.Builder()
        .followRedirects(true)
        .followSslRedirects(true)
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(25, TimeUnit.SECONDS)
        .build()

    private val activeJobs = ConcurrentHashMap<String, Job>()
    private val _downloads = MutableStateFlow<List<MultiChunkDownloadItem>>(emptyList())
    val downloads: StateFlow<List<MultiChunkDownloadItem>> = _downloads.asStateFlow()

    fun enqueueDownload(
        url: String,
        suggestedName: String? = null,
        chunkCount: Int = DEFAULT_CHUNK_COUNT,
        headers: Map<String, String> = emptyMap()
    ): String {
        val cleanUrl = url.trim()
        val id = UUID.randomUUID().toString().take(10)
        val fileName = sanitizeFileName(suggestedName ?: deriveFileName(cleanUrl, id))
        val dir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: context.filesDir
        dir.mkdirs()
        val targetFile = uniqueFile(dir, fileName)

        val item = MultiChunkDownloadItem(
            id = id,
            title = fileName,
            url = cleanUrl,
            localFilePath = targetFile.absolutePath,
            status = DownloadStatus.QUEUED,
            headers = headers
        )
        _downloads.update { listOf(item) + it }
        launchDownloadJob(id, chunkCount.coerceIn(1, 8))
        return id
    }

    fun pause(id: String) {
        activeJobs.remove(id)?.cancel()
        updateItem(id) { it.copy(status = DownloadStatus.PAUSED, speedBytesPerSec = 0L) }
    }

    fun resume(id: String) {
        val existing = _downloads.value.firstOrNull { it.id == id } ?: return
        if (existing.status == DownloadStatus.DOWNLOADING || existing.status == DownloadStatus.COMPLETED) return
        val count = existing.chunks.size.takeIf { it > 0 } ?: DEFAULT_CHUNK_COUNT
        launchDownloadJob(id, count)
    }

    fun remove(id: String) {
        activeJobs.remove(id)?.cancel()
        val existing = _downloads.value.firstOrNull { it.id == id }
        _downloads.update { list -> list.filterNot { it.id == id } }
        existing?.let { runCatching { File(it.localFilePath).delete() } }
    }

    private fun launchDownloadJob(id: String, requestedChunks: Int) {
        activeJobs.remove(id)?.cancel()
        val job = scope.launch {
            try {
                updateItem(id) { it.copy(status = DownloadStatus.DOWNLOADING, errorMessage = null) }
                val current = _downloads.value.firstOrNull { it.id == id } ?: return@launch
                val file = File(current.localFilePath)

                val probe = if (current.totalBytes <= 0L || current.chunks.isEmpty()) {
                    probeRemoteFile(current.url, current.headers)
                } else {
                    RemoteProbe(current.totalBytes, current.supportsRanges)
                }

                val chunkList = if (current.chunks.isNotEmpty() && current.totalBytes == probe.totalBytes) {
                    current.chunks
                } else if (probe.supportsRanges && probe.totalBytes >= 512 * 1024L && requestedChunks > 1) {
                    val partSize = probe.totalBytes / requestedChunks
                    (0 until requestedChunks).map { idx ->
                        val start = idx * partSize
                        val end = if (idx == requestedChunks - 1) probe.totalBytes - 1L else (start + partSize - 1L)
                        ChunkState(index = idx, startByte = start, endByte = end, downloadedBytes = 0L)
                    }
                } else {
                    val end = if (probe.totalBytes > 0L) probe.totalBytes - 1L else 0L
                    listOf(ChunkState(index = 0, startByte = 0L, endByte = end, downloadedBytes = 0L))
                }

                if (probe.totalBytes > 0L) {
                    RandomAccessFile(file, "rw").use { raf ->
                        raf.setLength(probe.totalBytes)
                    }
                }

                val chunkProgressMap = ConcurrentHashMap<Int, ChunkState>()
                chunkList.forEach { chunkProgressMap[it.index] = it }
                val sessionDownloaded = AtomicLong(chunkList.sumOf { it.downloadedBytes })

                updateItem(id) {
                    it.copy(
                        totalBytes = probe.totalBytes,
                        supportsRanges = probe.supportsRanges,
                        chunks = chunkList,
                        downloadedBytes = sessionDownloaded.get()
                    )
                }

                val ticker = launch {
                    var prevBytes = sessionDownloaded.get()
                    var prevTime = System.currentTimeMillis()
                    while (isActive) {
                        delay(350)
                        val nowBytes = sessionDownloaded.get()
                        val now = System.currentTimeMillis()
                        val dt = (now - prevTime).coerceAtLeast(1L)
                        val speed = ((nowBytes - prevBytes).coerceAtLeast(0L) * 1000L) / dt
                        prevBytes = nowBytes
                        prevTime = now
                        val orderedChunks = chunkProgressMap.values.sortedBy { it.index }
                        updateItem(id) {
                            it.copy(
                                downloadedBytes = nowBytes,
                                speedBytesPerSec = speed,
                                chunks = orderedChunks
                            )
                        }
                    }
                }

                try {
                    if (probe.supportsRanges && chunkList.size > 1) {
                        coroutineScope {
                            chunkList.map { initialChunk ->
                                async(Dispatchers.IO) {
                                    downloadSingleRange(
                                        url = current.url,
                                        headers = current.headers,
                                        file = file,
                                        initialChunk = initialChunk,
                                        onDelta = { delta, updatedChunk ->
                                            chunkProgressMap[updatedChunk.index] = updatedChunk
                                            sessionDownloaded.addAndGet(delta)
                                        }
                                    )
                                }
                            }.awaitAll()
                        }
                    } else {
                        downloadWholeStream(
                            url = current.url,
                            headers = current.headers,
                            file = file,
                            onDelta = { totalSoFar ->
                                sessionDownloaded.set(totalSoFar)
                                chunkProgressMap[0] = ChunkState(
                                    index = 0,
                                    startByte = 0L,
                                    endByte = (probe.totalBytes - 1L).coerceAtLeast(totalSoFar),
                                    downloadedBytes = totalSoFar
                                )
                            }
                        )
                    }
                } finally {
                    ticker.cancel()
                }

                val finalSize = file.length()
                val completedChunks = chunkProgressMap.values.sortedBy { it.index }
                updateItem(id) {
                    it.copy(
                        totalBytes = maxOf(it.totalBytes, finalSize),
                        downloadedBytes = finalSize,
                        speedBytesPerSec = 0L,
                        status = DownloadStatus.COMPLETED,
                        chunks = completedChunks
                    )
                }
                val finalItem = _downloads.value.firstOrNull { it.id == id }
                if (finalItem != null) {
                    runCatching { onDownloadCompleted(file, finalItem) }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                updateItem(id) {
                    it.copy(
                        status = DownloadStatus.FAILED,
                        speedBytesPerSec = 0L,
                        errorMessage = e.message ?: "Download error"
                    )
                }
            } finally {
                activeJobs.remove(id)
            }
        }
        activeJobs[id] = job
    }

    private fun downloadSingleRange(
        url: String,
        headers: Map<String, String>,
        file: File,
        initialChunk: ChunkState,
        onDelta: (delta: Long, updatedChunk: ChunkState) -> Unit
    ) {
        val currentPos = initialChunk.startByte + initialChunk.downloadedBytes
        if (currentPos > initialChunk.endByte) return

        val reqBuilder = Request.Builder()
            .url(url)
            .header("Range", "bytes=$currentPos-${initialChunk.endByte}")
        headers.forEach { (k, v) -> reqBuilder.header(k, v) }

        httpClient.newCall(reqBuilder.build()).execute().use { resp ->
            if (!resp.isSuccessful && resp.code != 206) {
                throw IOException("Chunk ${initialChunk.index} HTTP ${resp.code}")
            }
            val body = resp.body ?: throw IOException("Empty chunk body")
            RandomAccessFile(file, "rw").use { raf ->
                raf.seek(currentPos)
                val buf = ByteArray(16_384)
                var downloadedInChunk = initialChunk.downloadedBytes
                body.byteStream().use { input ->
                    while (true) {
                        val count = input.read(buf)
                        if (count < 0) break
                        raf.write(buf, 0, count)
                        downloadedInChunk += count
                        onDelta(
                            count.toLong(),
                            initialChunk.copy(downloadedBytes = downloadedInChunk)
                        )
                    }
                }
            }
        }
    }

    private fun downloadWholeStream(
        url: String,
        headers: Map<String, String>,
        file: File,
        onDelta: (totalSoFar: Long) -> Unit
    ) {
        val reqBuilder = Request.Builder().url(url)
        headers.forEach { (k, v) -> reqBuilder.header(k, v) }
        httpClient.newCall(reqBuilder.build()).execute().use { resp ->
            if (!resp.isSuccessful) throw IOException("HTTP ${resp.code}")
            val body = resp.body ?: throw IOException("Empty stream body")
            var written = 0L
            file.outputStream().use { out ->
                val buf = ByteArray(16_384)
                body.byteStream().use { input ->
                    while (true) {
                        val count = input.read(buf)
                        if (count < 0) break
                        out.write(buf, 0, count)
                        written += count
                        onDelta(written)
                    }
                }
            }
        }
    }

    private data class RemoteProbe(val totalBytes: Long, val supportsRanges: Boolean)

    private fun probeRemoteFile(url: String, headers: Map<String, String>): RemoteProbe {
        val headReq = Request.Builder().url(url).head().apply {
            headers.forEach { (k, v) -> header(k, v) }
        }.build()
        runCatching {
            httpClient.newCall(headReq).execute().use { resp ->
                if (resp.isSuccessful) {
                    val len = resp.header("Content-Length")?.toLongOrNull() ?: 0L
                    val acceptRanges = resp.header("Accept-Ranges")?.contains("bytes", ignoreCase = true) == true
                    if (len > 0L) return RemoteProbe(len, acceptRanges)
                }
            }
        }
        val rangeReq = Request.Builder().url(url).header("Range", "bytes=0-0").apply {
            headers.forEach { (k, v) -> header(k, v) }
        }.build()
        return runCatching {
            httpClient.newCall(rangeReq).execute().use { resp ->
                val cr = resp.header("Content-Range")
                val totalFromRange = cr?.substringAfter("/")?.toLongOrNull()
                if (resp.code == 206 && totalFromRange != null && totalFromRange > 0L) {
                    RemoteProbe(totalFromRange, true)
                } else {
                    val len = resp.header("Content-Length")?.toLongOrNull() ?: 0L
                    RemoteProbe(len, false)
                }
            }
        }.getOrDefault(RemoteProbe(0L, false))
    }

    private fun updateItem(id: String, transform: (MultiChunkDownloadItem) -> MultiChunkDownloadItem) {
        _downloads.update { list ->
            list.map { if (it.id == id) transform(it) else it }
        }
    }

    private fun deriveFileName(url: String, id: String): String {
        val pathSegment = Uri.parse(url).lastPathSegment?.substringBefore("?")
        val decoded = pathSegment?.let { runCatching { URLDecoder.decode(it, "UTF-8") }.getOrNull() }
        return decoded?.takeIf { it.isNotBlank() && it.length <= 80 } ?: "aether_media_$id.mp4"
    }

    private fun sanitizeFileName(raw: String): String {
        return raw.replace(Regex("[\\\\/:*?\"<>|]"), "_").trim().ifBlank { "aether_download.bin" }
    }

    private fun uniqueFile(dir: File, name: String): File {
        var candidate = File(dir, name)
        var counter = 1
        while (candidate.exists()) {
            val dot = name.lastIndexOf('.')
            val base = if (dot > 0) name.substring(0, dot) else name
            val ext = if (dot > 0) name.substring(dot) else ""
            candidate = File(dir, "${base}_$counter$ext")
            counter++
        }
        return candidate
    }

    companion object {
        private const val DEFAULT_CHUNK_COUNT = 6
    }
}

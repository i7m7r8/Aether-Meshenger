package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FolderZip
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.PlayCircle
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.SwarmFileEntity
import com.example.download.DownloadStatus
import com.example.download.MultiChunkDownloadItem
import com.example.p2p.FileChunker
import com.example.ui.components.StatusPill
import com.example.ui.components.TorrentPieceGrid
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianSurfaceHigh
import com.example.ui.theme.ObsidianSurfaceVariant
import com.example.ui.theme.QuantumCyan

@Composable
fun SwarmScreen(
    files: List<SwarmFileEntity>,
    downloads: List<MultiChunkDownloadItem>,
    onAddFileToSwarm: (Uri) -> Unit,
    onStartMultiChunkUrlDownload: (url: String, title: String?) -> Unit,
    onPauseDownload: (String) -> Unit,
    onResumeDownload: (String) -> Unit,
    onRemoveDownload: (String) -> Unit,
    onPlayInVlc: (urlOrPath: String, title: String) -> Unit,
    onTogglePause: (SwarmFileEntity) -> Unit,
    onTogglePin: (SwarmFileEntity) -> Unit,
    onVerifyFile: (SwarmFileEntity) -> Unit,
    onDeleteFile: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val filePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        uri?.let(onAddFileToSwarm)
    }

    var showUrlDownloadDialog by remember { mutableStateOf(false) }

    val totalSize = files.sumOf { it.totalSizeBytes }
    val activeSeeds = files.count { it.isSeeding && !it.isPaused }
    val activeDownloads = downloads.count { it.status == DownloadStatus.DOWNLOADING }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        floatingActionButton = {
            Column(
                horizontalAlignment = Alignment.End,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                FloatingActionButton(
                    onClick = { showUrlDownloadDialog = true },
                    containerColor = QuantumCyan,
                    contentColor = MaterialTheme.colorScheme.onPrimary,
                    modifier = Modifier.testTag("add_multichunk_url_fab")
                ) {
                    Icon(Icons.Filled.CloudDownload, contentDescription = "Start multi-chunk URL download")
                }
                FloatingActionButton(
                    onClick = { filePicker.launch(arrayOf("*/*")) },
                    containerColor = MaterialTheme.colorScheme.secondary,
                    contentColor = MaterialTheme.colorScheme.onSecondary,
                    modifier = Modifier.testTag("add_swarm_file_fab")
                ) {
                    Icon(Icons.Filled.Add, contentDescription = "Seed file into decentralized swarm")
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 16.dp)
        ) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Swarm & Multi-Chunk DL",
                style = MaterialTheme.typography.headlineMedium
            )
            Text(
                text = "Parallel HTTP Range Chunks • SHA-256 Merkle Swarm • Bundled VLC",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Spacer(modifier = Modifier.height(12.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatusPill(label = "$activeDownloads ACTIVE DL", color = QuantumCyan)
                StatusPill(label = "$activeSeeds SEEDING", color = MeshEmerald)
                StatusPill(label = FileChunker.formatBytes(totalSize), color = MaterialTheme.colorScheme.tertiary)
            }

            Spacer(modifier = Modifier.height(14.dp))

            if (files.isEmpty() && downloads.isEmpty()) {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            Icons.Filled.CloudUpload,
                            contentDescription = null,
                            tint = MeshEmerald,
                            modifier = Modifier.size(52.dp)
                        )
                        Text("No Active Downloads or Swarm Blobs", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "Start a 6-thread Multi-Chunk URL download or seed local files with SHA-256 Merkle chunks.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    contentPadding = PaddingValues(bottom = 120.dp)
                ) {
                    if (downloads.isNotEmpty()) {
                        item {
                            Text(
                                text = "Multi-Chunk Downloads",
                                style = MaterialTheme.typography.titleSmall,
                                color = QuantumCyan
                            )
                        }
                        items(downloads, key = { "dl_${it.id}" }) { dl ->
                            MultiChunkDownloadCard(
                                item = dl,
                                onPause = { onPauseDownload(dl.id) },
                                onResume = { onResumeDownload(dl.id) },
                                onDelete = { onRemoveDownload(dl.id) },
                                onPlayVlc = { onPlayInVlc(dl.localFilePath, dl.title) }
                            )
                        }
                    }

                    if (files.isNotEmpty()) {
                        item {
                            Text(
                                text = "P2P Merkle Swarm Storage",
                                style = MaterialTheme.typography.titleSmall,
                                color = MeshEmerald
                            )
                        }
                        items(files, key = { it.cid }) { file ->
                            SwarmFileCard(
                                file = file,
                                onTogglePause = { onTogglePause(file) },
                                onTogglePin = { onTogglePin(file) },
                                onVerify = { onVerifyFile(file) },
                                onPlayVlc = {
                                    file.localUri?.let { uri -> onPlayInVlc(uri, file.fileName) }
                                },
                                onDelete = { onDeleteFile(file.cid) }
                            )
                        }
                    }
                }
            }
        }
    }

    if (showUrlDownloadDialog) {
        var url by remember { mutableStateOf("") }
        var name by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showUrlDownloadDialog = false },
            title = { Text("New Multi-Chunk Download") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "Splits file across 6 concurrent HTTP Range threads and auto-seeds completed media in Swarm.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = url,
                        onValueChange = { url = it },
                        label = { Text("Direct Video / File URL (https://...)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text("Filename (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        onStartMultiChunkUrlDownload(url, name.ifBlank { null })
                        showUrlDownloadDialog = false
                    },
                    enabled = url.startsWith("http", ignoreCase = true)
                ) {
                    Text("Download (6 Chunks)")
                }
            },
            dismissButton = {
                TextButton(onClick = { showUrlDownloadDialog = false }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun MultiChunkDownloadCard(
    item: MultiChunkDownloadItem,
    onPause: () -> Unit,
    onResume: () -> Unit,
    onDelete: () -> Unit,
    onPlayVlc: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.CloudDownload, contentDescription = null, tint = QuantumCyan, modifier = Modifier.size(26.dp))
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(item.title, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(
                        text = "${FileChunker.formatBytes(item.downloadedBytes)} / ${FileChunker.formatBytes(item.totalBytes)} • ${item.chunks.size.coerceAtLeast(1)} Chunks",
                        style = MaterialTheme.typography.labelSmall,
                        color = QuantumCyan
                    )
                }
                if (item.status == DownloadStatus.DOWNLOADING) {
                    IconButton(onClick = onPause) {
                        Icon(Icons.Filled.Pause, contentDescription = "Pause download", tint = QuantumCyan)
                    }
                } else if (item.status == DownloadStatus.PAUSED || item.status == DownloadStatus.FAILED) {
                    IconButton(onClick = onResume) {
                        Icon(Icons.Filled.PlayArrow, contentDescription = "Resume download", tint = MeshEmerald)
                    }
                }
                if (item.status == DownloadStatus.COMPLETED) {
                    IconButton(onClick = onPlayVlc) {
                        Icon(Icons.Filled.PlayCircle, contentDescription = "Play in LibVLC", tint = MeshEmerald)
                    }
                }
                IconButton(onClick = onDelete) {
                    Icon(Icons.Filled.Delete, contentDescription = "Delete download", tint = CrimsonAlert)
                }
            }

            LinearProgressIndicator(
                progress = { item.progress },
                modifier = Modifier.fillMaxWidth(),
                color = if (item.status == DownloadStatus.COMPLETED) MeshEmerald else QuantumCyan
            )

            // Per-chunk concurrent progress strip
            if (item.chunks.size > 1) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    item.chunks.forEach { chunk ->
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .height(6.dp)
                                .clip(RoundedCornerShape(3.dp))
                                .background(ObsidianSurfaceHigh)
                        ) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth(chunk.progress)
                                    .height(6.dp)
                                    .background(if (item.status == DownloadStatus.COMPLETED) MeshEmerald else QuantumCyan)
                            )
                        }
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = when (item.status) {
                        DownloadStatus.DOWNLOADING -> "${FileChunker.formatBytes(item.speedBytesPerSec)}/s • ${if (item.supportsRanges) "Range Multi-Chunk" else "Single Stream"}"
                        DownloadStatus.COMPLETED -> "Completed • Added to Swarm"
                        DownloadStatus.PAUSED -> "Paused"
                        DownloadStatus.QUEUED -> "Probing server..."
                        DownloadStatus.FAILED -> item.errorMessage ?: "Failed"
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = if (item.status == DownloadStatus.FAILED) CrimsonAlert else MeshEmerald
                )
                Text(
                    text = "${(item.progress * 100).toInt()}%",
                    style = MaterialTheme.typography.labelSmall,
                    color = Color.White
                )
            }
        }
    }
}

@Composable
private fun SwarmFileCard(
    file: SwarmFileEntity,
    onTogglePause: () -> Unit,
    onTogglePin: () -> Unit,
    onVerify: () -> Unit,
    onPlayVlc: () -> Unit,
    onDelete: () -> Unit
) {
    val progress = if (file.totalPieces > 0) {
        file.completedPieces.toFloat() / file.totalPieces.toFloat()
    } else 1f
    val isPlayableMedia = remember(file.fileName, file.mimeType) {
        file.mimeType.startsWith("video/", true) ||
            file.mimeType.startsWith("audio/", true) ||
            listOf(".mp4", ".mkv", ".webm", ".avi", ".mov", ".m3u8", ".mp3").any { file.fileName.endsWith(it, true) }
    }

    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    Icons.Filled.FolderZip,
                    contentDescription = null,
                    tint = QuantumCyan,
                    modifier = Modifier.size(28.dp)
                )
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = file.fileName,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "CID: ${file.cid}",
                        style = MaterialTheme.typography.labelSmall,
                        color = QuantumCyan,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                if (isPlayableMedia && !file.localUri.isNullOrBlank()) {
                    IconButton(onClick = onPlayVlc) {
                        Icon(
                            Icons.Filled.PlayCircle,
                            contentDescription = "Play in LibVLC",
                            tint = QuantumCyan
                        )
                    }
                }
                IconButton(onClick = onTogglePause) {
                    Icon(
                        if (file.isPaused) Icons.Filled.PlayArrow else Icons.Filled.Pause,
                        contentDescription = if (file.isPaused) "Resume seeding" else "Pause seeding",
                        tint = if (file.isPaused) MaterialTheme.colorScheme.onSurfaceVariant else MeshEmerald
                    )
                }
                IconButton(onClick = onVerify) {
                    Icon(
                        Icons.Filled.VerifiedUser,
                        contentDescription = "Verify SHA-256 pieces",
                        tint = MeshEmerald
                    )
                }
                IconButton(onClick = onTogglePin) {
                    Icon(
                        Icons.Filled.PushPin,
                        contentDescription = "Pin locally",
                        tint = if (file.isPinnedLocal) QuantumCyan else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                IconButton(onClick = onDelete) {
                    Icon(
                        Icons.Filled.Delete,
                        contentDescription = "Remove from swarm",
                        tint = CrimsonAlert
                    )
                }
            }

            LinearProgressIndicator(
                progress = { progress },
                modifier = Modifier.fillMaxWidth(),
                color = if (file.isPaused) MaterialTheme.colorScheme.onSurfaceVariant else MeshEmerald
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "${FileChunker.formatBytes(file.totalSizeBytes)} • ${file.completedPieces}/${file.totalPieces} pieces",
                    style = MaterialTheme.typography.labelMedium
                )
                Text(
                    text = if (file.isPaused) "PAUSED" else "SEEDING • ${file.seedersCount} seeds",
                    style = MaterialTheme.typography.labelMedium,
                    color = if (file.isPaused) MaterialTheme.colorScheme.onSurfaceVariant else MeshEmerald
                )
            }

            TorrentPieceGrid(pieceBitmap = file.pieceBitmap)
        }
    }
}

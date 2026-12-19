package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.SwarmFileEntity
import com.example.download.DownloadStatus
import com.example.download.MultiChunkDownloadItem
import com.example.p2p.FileChunker
import com.example.ui.components.StatusPill
import com.example.ui.components.TorrentPieceGrid
import com.example.ui.theme.JetBrainsMonoFontFamily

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
    onPlayTorrentMagnet: (String) -> Unit = {},
    modifier: Modifier = Modifier
) {
    val scheme = MaterialTheme.colorScheme
    val filePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        uri?.let(onAddFileToSwarm)
    }

    var showUrlDownloadDialog by rememberSaveable { mutableStateOf(false) }
    var showMagnetDialog by rememberSaveable { mutableStateOf(false) }
    var magnetText by rememberSaveable { mutableStateOf("") }

    // All counts below are computed from the lists passed in — local state,
    // labelled as such. No seeder/rate numbers are shown for shared files.
    val totalSize = files.sumOf { it.totalSizeBytes }
    val sharingCount = files.count { it.isSeeding && !it.isPaused }
    val activeDownloads = downloads.count { it.status == DownloadStatus.DOWNLOADING }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = scheme.background,
        floatingActionButton = {
            Column(
                horizontalAlignment = Alignment.End,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                FloatingActionButton(
                    onClick = { showUrlDownloadDialog = true },
                    containerColor = scheme.primaryContainer,
                    contentColor = scheme.onPrimaryContainer,
                    modifier = Modifier.testTag("add_multichunk_url_fab")
                ) {
                    Icon(
                        Icons.Filled.CloudDownload,
                        contentDescription = stringResource(R.string.files_add_from_url)
                    )
                }
                FloatingActionButton(
                    onClick = { showMagnetDialog = true },
                    containerColor = scheme.secondaryContainer,
                    contentColor = scheme.onSecondaryContainer,
                    modifier = Modifier.testTag("add_magnet_fab")
                ) {
                    Icon(
                        Icons.Filled.PlayCircle,
                        contentDescription = "Torrent magnet"
                    )
                }
                FloatingActionButton(
                    onClick = { filePicker.launch(arrayOf("*/*")) },
                    containerColor = scheme.primary,
                    contentColor = scheme.onPrimary,
                    modifier = Modifier.testTag("add_swarm_file_fab")
                ) {
                    Icon(
                        Icons.Filled.Add,
                        contentDescription = stringResource(R.string.files_add_file)
                    )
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
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = stringResource(R.string.files_title),
                style = MaterialTheme.typography.headlineMedium
            )
            Text(
                text = stringResource(R.string.files_subtitle),
                style = MaterialTheme.typography.bodyMedium,
                color = scheme.onSurfaceVariant
            )

            Spacer(modifier = Modifier.height(14.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatusPill(
                    label = stringResource(R.string.files_active_downloads, activeDownloads),
                    color = scheme.primary
                )
                StatusPill(
                    label = stringResource(R.string.files_sharing_count, sharingCount),
                    color = scheme.secondary
                )
                StatusPill(
                    label = stringResource(
                        R.string.files_total_size,
                        FileChunker.formatBytes(totalSize)
                    ),
                    color = scheme.onSurfaceVariant
                )
            }

            Spacer(modifier = Modifier.height(16.dp))

            if (files.isEmpty() && downloads.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 24.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            Icons.Filled.CloudUpload,
                            contentDescription = null,
                            tint = scheme.secondary,
                            modifier = Modifier.size(52.dp)
                        )
                        Text(
                            stringResource(R.string.files_empty_title),
                            style = MaterialTheme.typography.titleMedium,
                            textAlign = TextAlign.Center
                        )
                        Text(
                            text = stringResource(R.string.files_empty_body),
                            style = MaterialTheme.typography.bodyMedium,
                            color = scheme.onSurfaceVariant,
                            textAlign = TextAlign.Center
                        )
                    }
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    contentPadding = PaddingValues(bottom = 140.dp)
                ) {
                    if (downloads.isNotEmpty()) {
                        item {
                            SectionTitle(stringResource(R.string.files_section_downloads))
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
                            SectionTitle(stringResource(R.string.files_section_shared))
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
        var url by rememberSaveable { mutableStateOf("") }
        var name by rememberSaveable { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showUrlDownloadDialog = false },
            title = { Text(stringResource(R.string.files_new_download_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        stringResource(R.string.files_new_download_body),
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = url,
                        onValueChange = { url = it },
                        label = { Text(stringResource(R.string.files_url_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(stringResource(R.string.files_filename_optional_label)) },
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
                    Text(stringResource(R.string.files_action_download))
                }
            },
            dismissButton = {
                TextButton(onClick = { showUrlDownloadDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }
    if (showMagnetDialog) {
        AlertDialog(
            onDismissRequest = { showMagnetDialog = false },
            title = { Text("Torrent magnet") },
            text = {
                OutlinedTextField(
                    value = magnetText,
                    onValueChange = { magnetText = it },
                    label = { Text("magnet:?xt=urn:btih:…") },
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                Button(onClick = {
                    onPlayTorrentMagnet(magnetText)
                    showMagnetDialog = false
                }) { Text(stringResource(R.string.download_play)) }
            },
            dismissButton = {
                TextButton(onClick = { showMagnetDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(top = 4.dp)
    )
}

@Composable
private fun MultiChunkDownloadCard(
    item: MultiChunkDownloadItem,
    onPause: () -> Unit,
    onResume: () -> Unit,
    onDelete: () -> Unit,
    onPlayVlc: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainerLow),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    Icons.Filled.CloudDownload,
                    contentDescription = null,
                    tint = scheme.primary,
                    modifier = Modifier.size(26.dp)
                )
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        item.title,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    val progressText = stringResource(
                        R.string.download_progress_of,
                        FileChunker.formatBytes(item.downloadedBytes),
                        FileChunker.formatBytes(item.totalBytes)
                    )
                    Text(
                        text = if (item.chunks.size > 1) {
                            "$progressText · " +
                                stringResource(R.string.download_parts_count, item.chunks.size)
                        } else {
                            progressText
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.onSurfaceVariant
                    )
                }
                when (item.status) {
                    DownloadStatus.DOWNLOADING -> IconButton(onClick = onPause) {
                        Icon(
                            Icons.Filled.Pause,
                            contentDescription = stringResource(R.string.download_pause),
                            tint = scheme.primary
                        )
                    }
                    DownloadStatus.PAUSED, DownloadStatus.FAILED -> IconButton(onClick = onResume) {
                        Icon(
                            Icons.Filled.PlayArrow,
                            contentDescription = stringResource(R.string.download_resume),
                            tint = scheme.secondary
                        )
                    }
                    DownloadStatus.COMPLETED -> IconButton(onClick = onPlayVlc) {
                        Icon(
                            Icons.Filled.PlayCircle,
                            contentDescription = stringResource(R.string.download_play),
                            tint = scheme.secondary
                        )
                    }
                    DownloadStatus.QUEUED -> Unit
                }
                IconButton(onClick = onDelete) {
                    Icon(
                        Icons.Filled.Delete,
                        contentDescription = stringResource(R.string.download_delete),
                        tint = scheme.error
                    )
                }
            }

            LinearProgressIndicator(
                progress = { item.progress },
                modifier = Modifier.fillMaxWidth(),
                color = if (item.status == DownloadStatus.COMPLETED) {
                    scheme.secondary
                } else {
                    scheme.primary
                },
                trackColor = scheme.surfaceContainerHighest
            )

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
                                .background(scheme.surfaceContainerHighest)
                        ) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth(chunk.progress)
                                    .height(6.dp)
                                    .background(
                                        if (item.status == DownloadStatus.COMPLETED) {
                                            scheme.secondary
                                        } else {
                                            scheme.primary
                                        }
                                    )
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
                        DownloadStatus.DOWNLOADING -> stringResource(
                            if (item.supportsRanges) {
                                R.string.download_speed_parallel
                            } else {
                                R.string.download_speed_single
                            },
                            "${FileChunker.formatBytes(item.speedBytesPerSec)}"
                        )
                        DownloadStatus.COMPLETED -> stringResource(R.string.download_completed)
                        DownloadStatus.PAUSED -> stringResource(R.string.download_paused)
                        DownloadStatus.QUEUED -> stringResource(R.string.download_queued)
                        DownloadStatus.FAILED ->
                            item.errorMessage ?: stringResource(R.string.download_failed)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = if (item.status == DownloadStatus.FAILED) {
                        scheme.error
                    } else {
                        scheme.onSurfaceVariant
                    },
                    modifier = Modifier.weight(1f),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${(item.progress * 100).toInt()}%",
                    style = MaterialTheme.typography.labelMedium,
                    color = scheme.onSurface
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
    val scheme = MaterialTheme.colorScheme
    val progress = if (file.totalPieces > 0) {
        file.completedPieces.toFloat() / file.totalPieces.toFloat()
    } else {
        1f
    }
    val isPlayableMedia = remember(file.fileName, file.mimeType) {
        file.mimeType.startsWith("video/", true) ||
            file.mimeType.startsWith("audio/", true) ||
            listOf(".mp4", ".mkv", ".webm", ".avi", ".mov", ".m3u8", ".mp3")
                .any { file.fileName.endsWith(it, true) }
    }

    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainerLow),
        border = BorderStroke(1.dp, scheme.outlineVariant),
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
                    tint = scheme.primary,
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
                        text = stringResource(R.string.swarm_content_id, file.cid.take(24)),
                        style = MaterialTheme.typography.labelSmall.copy(
                            fontFamily = JetBrainsMonoFontFamily
                        ),
                        color = scheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                if (isPlayableMedia && !file.localUri.isNullOrBlank()) {
                    IconButton(onClick = onPlayVlc) {
                        Icon(
                            Icons.Filled.PlayCircle,
                            contentDescription = stringResource(R.string.download_play),
                            tint = scheme.primary
                        )
                    }
                }
                IconButton(onClick = onTogglePause) {
                    Icon(
                        if (file.isPaused) Icons.Filled.PlayArrow else Icons.Filled.Pause,
                        contentDescription = stringResource(
                            if (file.isPaused) {
                                R.string.swarm_resume_sharing
                            } else {
                                R.string.swarm_pause_sharing
                            }
                        ),
                        tint = if (file.isPaused) scheme.onSurfaceVariant else scheme.secondary
                    )
                }
                IconButton(onClick = onVerify) {
                    Icon(
                        Icons.Filled.VerifiedUser,
                        contentDescription = stringResource(R.string.swarm_verify_pieces),
                        tint = scheme.secondary
                    )
                }
                IconButton(onClick = onTogglePin) {
                    Icon(
                        Icons.Filled.PushPin,
                        contentDescription = stringResource(R.string.swarm_pin_local),
                        tint = if (file.isPinnedLocal) scheme.primary else scheme.onSurfaceVariant
                    )
                }
                IconButton(onClick = onDelete) {
                    Icon(
                        Icons.Filled.Delete,
                        contentDescription = stringResource(R.string.swarm_remove),
                        tint = scheme.error
                    )
                }
            }

            LinearProgressIndicator(
                progress = { progress },
                modifier = Modifier.fillMaxWidth(),
                color = if (file.isPaused) scheme.onSurfaceVariant else scheme.secondary,
                trackColor = scheme.surfaceContainerHighest
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = stringResource(
                        R.string.swarm_pieces_on_device,
                        FileChunker.formatBytes(file.totalSizeBytes),
                        file.completedPieces,
                        file.totalPieces
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f)
                )
                // Local state only — the entity's seeder/rate fields are not
                // measured from the network, so they are not displayed.
                Text(
                    text = stringResource(
                        when {
                            file.isPaused -> R.string.swarm_status_paused
                            file.isSeeding -> R.string.swarm_status_sharing
                            else -> R.string.swarm_status_stored
                        }
                    ),
                    style = MaterialTheme.typography.labelMedium,
                    color = if (file.isPaused) scheme.onSurfaceVariant else scheme.secondary
                )
            }

            TorrentPieceGrid(pieceBitmap = file.pieceBitmap)
        }
    }
}

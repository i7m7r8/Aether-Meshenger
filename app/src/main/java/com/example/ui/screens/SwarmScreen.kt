package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FolderZip
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.SwarmFileEntity
import com.example.p2p.FileChunker
import com.example.ui.components.StatusPill
import com.example.ui.components.TorrentPieceGrid
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianSurfaceVariant
import com.example.ui.theme.QuantumCyan

@Composable
fun SwarmScreen(
    files: List<SwarmFileEntity>,
    onAddFileToSwarm: (Uri) -> Unit,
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

    val totalSize = files.sumOf { it.totalSizeBytes }
    val activeSeeds = files.count { it.isSeeding && !it.isPaused }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        floatingActionButton = {
            FloatingActionButton(
                onClick = { filePicker.launch(arrayOf("*/*")) },
                containerColor = MaterialTheme.colorScheme.secondary,
                contentColor = MaterialTheme.colorScheme.onSecondary,
                modifier = Modifier.testTag("add_swarm_file_fab")
            ) {
                Icon(Icons.Filled.Add, contentDescription = "Seed file into decentralized swarm")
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
                text = "Decentralized Swarm",
                style = MaterialTheme.typography.headlineMedium
            )
            Text(
                text = "BitTorrent / IPFS 256 KB SHA-256 Merkle Storage",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Spacer(modifier = Modifier.height(12.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatusPill(
                    label = "${files.size} BLOBS",
                    color = QuantumCyan
                )
                StatusPill(
                    label = "$activeSeeds SEEDING",
                    color = MeshEmerald
                )
                StatusPill(
                    label = FileChunker.formatBytes(totalSize),
                    color = MaterialTheme.colorScheme.tertiary
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            if (files.isEmpty()) {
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
                        Text("No files in local P2P Swarm", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "Tap + to chunk any document or media into SHA-256 Merkle pieces for serverless P2P distribution.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    contentPadding = PaddingValues(bottom = 88.dp)
                ) {
                    items(files, key = { it.cid }) { file ->
                        SwarmFileCard(
                            file = file,
                            onTogglePause = { onTogglePause(file) },
                            onTogglePin = { onTogglePin(file) },
                            onVerify = { onVerifyFile(file) },
                            onDelete = { onDeleteFile(file.cid) }
                        )
                    }
                }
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
    onDelete: () -> Unit
) {
    val progress = if (file.totalPieces > 0) {
        file.completedPieces.toFloat() / file.totalPieces.toFloat()
    } else 1f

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

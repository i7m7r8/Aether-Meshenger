package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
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
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import com.example.data.local.LocalIdentityEntity
import com.example.data.repository.SecurityAndNetworkSettings
import com.example.p2p.GlobalEndpointInfo
import com.example.p2p.P2pEngineTelemetry
import com.example.tor.TorDaemonState
import com.example.ui.components.KeyFingerprintCard
import com.example.ui.components.NodeAvatar
import com.example.ui.components.StatusPill
import com.example.ui.theme.JamiTeal
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianBg
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.ObsidianSurfaceHigh
import com.example.ui.theme.ObsidianSurfaceVariant
import com.example.ui.theme.QuantumCyan
import com.example.ui.theme.SignalCobaltBright
import com.example.ui.theme.TorViolet
import com.example.ui.theme.TorVioletContainer

@Composable
fun NodeTorScreen(
    identity: LocalIdentityEntity?,
    p2pTelemetry: P2pEngineTelemetry,
    globalEndpoint: GlobalEndpointInfo,
    torState: TorDaemonState,
    settings: SecurityAndNetworkSettings,
    onUpdateProfile: (String, String) -> Unit,
    onRotateKeys: () -> Unit,
    onRefreshGlobalNat: () -> Unit,
    onOpenMyQrCard: () -> Unit,
    onOpenQrScanner: () -> Unit,
    onTogglePreloadTor: (Boolean) -> Unit,
    onRequestNewTorCircuit: () -> Unit,
    onToggleTorParanoid: (Boolean) -> Unit,
    onToggleTorSocks: (Boolean) -> Unit,
    onSetCircuitHops: (Int) -> Unit,
    onToggleScreenshotProtection: (Boolean) -> Unit,
    onToggleStripExif: (Boolean) -> Unit,
    onToggle4kVideo: (Boolean) -> Unit,
    onToggleAutoSeed: (Boolean) -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    @Suppress("DEPRECATION")
    val clipboard = LocalClipboardManager.current
    var showEditDialog by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = 88.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Text("Node Identity & DHT", style = MaterialTheme.typography.headlineMedium)
            Text(
                text = "Zero-Server Public BitTorrent BEP-5 DHT • STUN/UPnP • Optional Tor",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        // Jami-inspired Local Account Identity Card + Signal Grouped Actions
        item {
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            NodeAvatar(
                                title = identity?.displayName ?: "Node",
                                accentHex = if (settings.torParanoidMode) 0xFFA855F7 else 0xFF3B7BF6,
                                size = 50.dp,
                                isOnline = true
                            )
                            Column {
                                Text(
                                    text = identity?.displayName ?: "Sovereign Node",
                                    style = MaterialTheme.typography.titleLarge
                                )
                                Text(
                                    text = identity?.bio ?: "",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        IconButton(onClick = { showEditDialog = true }) {
                            Icon(Icons.Filled.Edit, contentDescription = "Edit node profile")
                        }
                    }

                    KeyFingerprintCard(
                        title = "PUBLIC BIT-TORRENT DHT NODE ID & MULTIADDR",
                        value = if (globalEndpoint.publicIp != null && globalEndpoint.publicPort > 0) {
                            "aether://${identity?.nodeId ?: "..."}@${globalEndpoint.publicIp}:${globalEndpoint.publicPort}"
                        } else {
                            "aether://${identity?.nodeId ?: "..."}@${p2pTelemetry.localLanIp}:${p2pTelemetry.listenPort}"
                        },
                        accent = SignalCobaltBright
                    )

                    KeyFingerprintCard(
                        title = if (torState.realOnionAddress != null) "LIVE TOR ONION v3 HIDDEN SERVICE" else "TOR ONION v3 RENDEZVOUS (OPTIONAL)",
                        value = torState.realOnionAddress ?: identity?.onionAddress ?: "generating...",
                        accent = TorViolet
                    )

                    KeyFingerprintCard(
                        title = "ML-KEM-768 + ECDH FINGERPRINT",
                        value = identity?.fingerprint ?: "...",
                        accent = JamiTeal
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Button(
                            onClick = onOpenMyQrCard,
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                        ) {
                            Icon(Icons.Filled.QrCode2, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("My QR Card")
                        }
                        OutlinedButton(
                            onClick = onOpenQrScanner,
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                        ) {
                            Icon(Icons.Filled.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Scan QR")
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        OutlinedButton(
                            onClick = {
                                val host = globalEndpoint.publicIp ?: p2pTelemetry.localLanIp
                                val port = if (globalEndpoint.publicIp != null && globalEndpoint.publicPort > 0) globalEndpoint.publicPort else p2pTelemetry.listenPort
                                val addr = "aether://${identity?.nodeId}@$host:$port"
                                clipboard.setText(AnnotatedString(addr))
                                onShowMessage("Copied P2P Multiaddr to clipboard")
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                        ) {
                            Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Copy Address")
                        }
                        OutlinedButton(
                            onClick = onRotateKeys,
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("rotate_keys_button")
                        ) {
                            Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Rotate Keys")
                        }
                    }
                }
            }
        }

        // Public BitTorrent BEP-5 DHT + Low-Latency Pooled Transport Card
        item {
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
                border = BorderStroke(
                    1.dp,
                    if (globalEndpoint.publicDhtBootstrapped) JamiTeal.copy(alpha = 0.65f)
                    else SignalCobaltBright.copy(alpha = 0.45f)
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(40.dp)
                                    .clip(CircleShape)
                                    .background(JamiTeal.copy(alpha = 0.18f)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(Icons.Filled.Hub, contentDescription = null, tint = JamiTeal)
                            }
                            Column {
                                Text("Public BitTorrent BEP-5 DHT", style = MaterialTheme.typography.titleMedium)
                                Text(
                                    text = "Free forever decentralized peer discovery & NAT punch",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        StatusPill(
                            label = if (globalEndpoint.publicDhtBootstrapped) "DHT LIVE" else if (globalEndpoint.natTraversalReady) "WAN READY" else "PROBING",
                            color = if (globalEndpoint.publicDhtBootstrapped) JamiTeal else QuantumCyan
                        )
                    }

                    Text(
                        text = globalEndpoint.publicDhtStatus,
                        style = MaterialTheme.typography.labelMedium,
                        color = JamiTeal
                    )
                    Text(
                        text = globalEndpoint.routeStatus,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        StatusPill(label = "Kademlia: ${globalEndpoint.publicDhtNodesCount}", color = JamiTeal)
                        StatusPill(label = "Pooled: ${p2pTelemetry.activePooledLinks}", color = SignalCobaltBright)
                        StatusPill(
                            label = if (p2pTelemetry.lastRttMs > 0) "${p2pTelemetry.lastRttMs}ms RTT" else "UDP :${globalEndpoint.udpListenPort}",
                            color = QuantumCyan
                        )
                    }

                    OutlinedButton(
                        onClick = onRefreshGlobalNat,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("refresh_nat_button")
                    ) {
                        Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Refresh BEP-5 DHT, STUN & UPnP")
                    }
                }
            }
        }

        // Optional Embedded Tor Daemon Preload & Circuit Card
        item {
            Card(
                shape = RoundedCornerShape(22.dp),
                colors = CardDefaults.cardColors(
                    containerColor = if (settings.torParanoidMode) TorVioletContainer.copy(alpha = 0.72f) else ObsidianSurfaceVariant
                ),
                border = BorderStroke(
                    width = 1.5.dp,
                    color = if (torState.isBootstrapped || settings.torParanoidMode) TorViolet else ObsidianOutline
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(42.dp)
                                    .clip(CircleShape)
                                    .background(TorViolet.copy(alpha = 0.25f)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(Icons.Filled.VisibilityOff, contentDescription = null, tint = TorViolet)
                            }
                            Column {
                                Text("Ultra-Paranoid Tor Mode", style = MaterialTheme.typography.titleMedium)
                                Text(
                                    text = "Optional onion-only routing, disables clearnet DHT, FLAG_SECURE",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        Switch(
                            checked = settings.torParanoidMode,
                            onCheckedChange = onToggleTorParanoid,
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = Color.White,
                                checkedTrackColor = TorViolet
                            ),
                            modifier = Modifier.testTag("tor_paranoid_switch")
                        )
                    }

                    // Live Tor Bootstrap & SOCKS5 Status
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = ObsidianBg.copy(alpha = 0.7f),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("OPTIONAL EMBEDDED TOR", style = MaterialTheme.typography.labelSmall, color = TorViolet)
                                StatusPill(
                                    label = if (torState.isBootstrapped) {
                                        "100% • SOCKS5 :${torState.socksPort}"
                                    } else if (torState.isRunning || torState.isStarting) {
                                        "BOOTSTRAP ${torState.bootstrapPercent}%"
                                    } else {
                                        "STANDBY (OFF)"
                                    },
                                    color = if (torState.isBootstrapped) MeshEmerald else TorViolet
                                )
                            }
                            LinearProgressIndicator(
                                progress = { (torState.bootstrapPercent / 100f).coerceIn(0f, 1f) },
                                modifier = Modifier.fillMaxWidth(),
                                color = if (torState.isBootstrapped) MeshEmerald else TorViolet
                            )
                            Text(
                                text = torState.statusMessage,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            if (torState.recentLogs.isNotEmpty()) {
                                Surface(
                                    color = ObsidianSurfaceHigh,
                                    shape = RoundedCornerShape(8.dp),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = torState.recentLogs.takeLast(3).joinToString("\n"),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = QuantumCyan,
                                        modifier = Modifier.padding(8.dp)
                                    )
                                }
                            }
                            if (torState.isRunning) {
                                OutlinedButton(
                                    onClick = onRequestNewTorCircuit,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(48.dp)
                                ) {
                                    Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("New Tor Identity (NewNym)")
                                }
                            }
                        }
                    }

                    OnionCircuitBar(
                        hops = settings.torCircuitHops,
                        active = settings.torParanoidMode || torState.isBootstrapped,
                        socksPort = torState.socksPort
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        listOf(3, 4, 5).forEach { hops ->
                            FilterChip(
                                selected = settings.torCircuitHops == hops,
                                onClick = { onSetCircuitHops(hops) },
                                label = { Text("$hops-Hop") }
                            )
                        }
                    }

                    ToggleRow(
                        title = "Enable & Preload Tor Daemon",
                        subtitle = "Optional: off by default so standalone P2P starts instantly",
                        checked = settings.preloadTorDaemon,
                        onCheckedChange = onTogglePreloadTor
                    )
                    ToggleRow(
                        title = "Route Peer Traffic via Tor SOCKS5",
                        subtitle = if (torState.socksPort > 0) "Active on ${torState.socksHost}:${torState.socksPort}" else "Direct Global P2P + BEP-5 DHT active",
                        checked = settings.torSocksBridge,
                        onCheckedChange = onToggleTorSocks
                    )
                    ToggleRow(
                        title = "Block Screenshots & Screen Capture",
                        subtitle = "Enforces Android FLAG_SECURE on app window",
                        checked = settings.screenshotProtection,
                        onCheckedChange = onToggleScreenshotProtection
                    )
                    ToggleRow(
                        title = "Strip EXIF & Media Metadata",
                        subtitle = "Scrub camera/GPS metadata before Swarm chunking",
                        checked = settings.stripExifMetadata,
                        onCheckedChange = onToggleStripExif
                    )
                }
            }
        }

        // Media & Swarm Preferences
        item {
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text("Call & Swarm Engine", style = MaterialTheme.typography.titleMedium)
                    ToggleRow(
                        title = "4K UHD Video Call Target (2160p)",
                        subtitle = "Prioritize 3840x2160 CameraX stream when hardware supports",
                        checked = settings.videoCall4kTarget,
                        onCheckedChange = onToggle4kVideo
                    )
                    ToggleRow(
                        title = "Auto-Seed Shared Swarm Pieces",
                        subtitle = "Actively seed SHA-256 chunks to mesh peers",
                        checked = settings.autoSeedSwarm,
                        onCheckedChange = onToggleAutoSeed
                    )
                }
            }
        }
    }

    if (showEditDialog) {
        var name by remember { mutableStateOf(identity?.displayName ?: "") }
        var bio by remember { mutableStateOf(identity?.bio ?: "") }
        AlertDialog(
            onDismissRequest = { showEditDialog = false },
            title = { Text("Edit Local Node Profile") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text("Display Name") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = bio,
                        onValueChange = { bio = it },
                        label = { Text("Node Bio") },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    onUpdateProfile(name, bio)
                    showEditDialog = false
                }) { Text("Save") }
            },
            dismissButton = {
                TextButton(onClick = { showEditDialog = false }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun OnionCircuitBar(hops: Int, active: Boolean, socksPort: Int) {
    val accent = if (active) TorViolet else SignalCobaltBright
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = ObsidianSurfaceHigh,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.4f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("ONION ROUTE", style = MaterialTheme.typography.labelSmall, color = accent)
                StatusPill(
                    label = if (socksPort > 0) "SOCKS5 :$socksPort" else "OPTIONAL STANDBY",
                    color = if (socksPort > 0) MeshEmerald else accent
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                val labels = listOf("You", "Guard", "Relay", "Relay 2", "Exit").take(hops + 1)
                labels.forEachIndexed { idx, step ->
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Box(
                            modifier = Modifier
                                .size(24.dp)
                                .clip(CircleShape)
                                .background(accent.copy(alpha = if (active) 0.35f else 0.15f))
                                .border(1.dp, accent, CircleShape),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                if (idx == 0) Icons.Filled.Lock else Icons.Filled.Security,
                                contentDescription = null,
                                tint = accent,
                                modifier = Modifier.size(12.dp)
                            )
                        }
                        Spacer(Modifier.height(2.dp))
                        Text(step, style = MaterialTheme.typography.labelSmall)
                    }
                    if (idx < labels.lastIndex) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .height(2.dp)
                                .background(accent.copy(alpha = 0.5f))
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

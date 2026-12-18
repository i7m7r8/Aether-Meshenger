package com.example.ui.screens

import android.app.Activity
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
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
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.PeerEntity
import com.example.data.repository.SecurityAndNetworkSettings
import com.example.p2p.FileChunker
import com.example.p2p.P2pEngineTelemetry
import com.example.ui.components.NodeAvatar
import com.example.ui.components.StatusPill
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianBg
import com.example.ui.theme.ObsidianSurfaceHigh
import com.example.ui.theme.ObsidianSurfaceVariant
import com.example.ui.theme.QuantumCyan
import com.example.ui.theme.TorViolet
import com.example.vpn.MeshVpnState
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

@Composable
fun MeshVpnScreen(
    vpnState: MeshVpnState,
    p2pTelemetry: P2pEngineTelemetry,
    peers: List<PeerEntity>,
    settings: SecurityAndNetworkSettings,
    onStartVpn: () -> Unit,
    onStopVpn: () -> Unit,
    onToggleKillSwitch: (Boolean) -> Unit,
    onToggleSplitTunnel: (Boolean) -> Unit,
    onAddPeer: (String, String, Int, String) -> Unit,
    onOpenQrScanner: () -> Unit,
    onTogglePeerVerified: (PeerEntity) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var showAddPeerDialog by remember { mutableStateOf(false) }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            onStartVpn()
        }
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = 88.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Card(
                shape = RoundedCornerShape(22.dp),
                colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Box(modifier = Modifier.fillMaxWidth()) {
                    Image(
                        painter = painterResource(id = R.drawable.img_mesh_hero_1797490348481),
                        contentDescription = "Decentralized mesh network topology",
                        contentScale = ContentScale.Crop,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(170.dp)
                    )
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(170.dp)
                            .background(
                                Brush.verticalGradient(
                                    listOf(
                                        ObsidianBg.copy(alpha = 0.25f),
                                        ObsidianBg.copy(alpha = 0.92f)
                                    )
                                )
                            )
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp)
                            .align(Alignment.BottomStart),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        StatusPill(
                            label = if (vpnState.isConnected) "TUNNEL ACTIVE • ${vpnState.virtualIp}" else "MESH VPN READY",
                            color = if (vpnState.isConnected) MeshEmerald else QuantumCyan
                        )
                        Text(
                            text = "Quantum Mesh VPN",
                            style = MaterialTheme.typography.headlineMedium,
                            color = Color.White
                        )
                        Text(
                            text = vpnState.activeExitMode,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Button(
                        onClick = {
                            if (vpnState.isConnected) {
                                onStopVpn()
                            } else {
                                val prepIntent = runCatching { VpnService.prepare(context) }.getOrNull()
                                if (prepIntent != null) {
                                    vpnPermissionLauncher.launch(prepIntent)
                                } else {
                                    onStartVpn()
                                }
                            }
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (vpnState.isConnected) CrimsonAlert else MeshEmerald,
                            contentColor = if (vpnState.isConnected) Color.White else ObsidianBg
                        ),
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp)
                            .testTag("toggle_vpn_button")
                    ) {
                        Icon(Icons.Filled.PowerSettingsNew, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (vpnState.isConnected) "Disconnect Mesh Tunnel" else "Connect Quantum Mesh VPN",
                            style = MaterialTheme.typography.labelLarge
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        MetricTile("TX Encrypted", FileChunker.formatBytes(vpnState.txBytes), QuantumCyan)
                        MetricTile("Packets", vpnState.packetsEncrypted.toString(), MeshEmerald)
                        MetricTile(
                            label = if (vpnState.packetsDroppedKillSwitch > 0) "Blocked" else "MTU / Port",
                            value = if (vpnState.packetsDroppedKillSwitch > 0) {
                                "${vpnState.packetsDroppedKillSwitch} drop"
                            } else {
                                "${vpnState.mtu} / ${p2pTelemetry.listenPort}"
                            },
                            color = TorViolet
                        )
                    }
                }
            }
        }

        // Live Mesh Topology Graph Canvas
        item {
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Icon(Icons.Filled.Hub, contentDescription = null, tint = QuantumCyan)
                            Text("Live P2P Mesh Topology", style = MaterialTheme.typography.titleMedium)
                        }
                        Text(
                            text = "${peers.size} nodes",
                            style = MaterialTheme.typography.labelMedium,
                            color = MeshEmerald
                        )
                    }
                    MeshTopologyCanvas(
                        peers = peers,
                        torActive = settings.torParanoidMode,
                        vpnConnected = vpnState.isConnected,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(190.dp)
                    )
                    Text(
                        text = p2pTelemetry.statusBanner,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // VPN Routing Switches
        item {
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Zero-Leak Kill Switch", style = MaterialTheme.typography.titleSmall)
                            Text(
                                text = "Drop non-mesh packets if tunnel resets",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = settings.vpnKillSwitch,
                            onCheckedChange = onToggleKillSwitch
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Split-Tunnel LAN Discovery", style = MaterialTheme.typography.titleSmall)
                            Text(
                                text = "Allow direct Wi-Fi P2P sockets outside TUN",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = settings.vpnSplitTunnelLan,
                            onCheckedChange = onToggleSplitTunnel
                        )
                    }
                }
            }
        }

        // Peer Nodes Header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Mesh Peers", style = MaterialTheme.typography.titleLarge)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onOpenQrScanner) {
                        Icon(Icons.Filled.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Scan QR")
                    }
                    OutlinedButton(
                        onClick = { showAddPeerDialog = true },
                        modifier = Modifier.testTag("add_mesh_peer_button")
                    ) {
                        Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Add")
                    }
                }
            }
        }

        if (peers.isEmpty()) {
            item {
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceHigh),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(18.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text("No connected mesh peers yet", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = "Peers on your Wi-Fi LAN appear automatically via mDNS, or scan a peer QR code (Normal / Paranoid Onion) to pair immediately.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        items(peers, key = { it.nodeId }) { peer ->
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceHigh),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    NodeAvatar(
                        title = peer.displayName,
                        accentHex = peer.avatarColorHex,
                        isOnline = peer.isOnline,
                        size = 44.dp
                    )
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(peer.displayName, style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = "${peer.ipAddress}:${peer.port} • Mesh ${peer.meshVirtualIp}",
                            style = MaterialTheme.typography.labelSmall,
                            color = QuantumCyan
                        )
                        Text(
                            text = if (peer.latencyMs > 0) "${peer.latencyMs}ms RTT • ${peer.hopCount} hop(s)" else "${peer.hopCount} hop(s) • Ready",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(onClick = { onTogglePeerVerified(peer) }) {
                        Icon(
                            imageVector = if (peer.isVerified) Icons.Filled.VerifiedUser else Icons.Filled.Shield,
                            contentDescription = if (peer.isVerified) "Peer verified" else "Verify peer key",
                            tint = if (peer.isVerified) MeshEmerald else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }

    if (showAddPeerDialog) {
        var alias by remember { mutableStateOf("") }
        var ip by remember { mutableStateOf("") }
        var port by remember { mutableStateOf("42420") }
        var nodeId by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showAddPeerDialog = false },
            title = { Text("Add Mesh Peer") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = alias,
                        onValueChange = { alias = it },
                        label = { Text("Alias") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = ip,
                        onValueChange = { ip = it },
                        label = { Text("LAN IP or .onion Host") },
                        placeholder = { Text("192.168.1.55") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = port,
                        onValueChange = { port = it.filter { c -> c.isDigit() } },
                        label = { Text("P2P Port") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = nodeId,
                        onValueChange = { nodeId = it },
                        label = { Text("Node ID (Optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    onAddPeer(alias, ip, port.toIntOrNull() ?: 42420, nodeId)
                    showAddPeerDialog = false
                }) { Text("Add") }
            },
            dismissButton = {
                TextButton(onClick = { showAddPeerDialog = false }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun MetricTile(label: String, value: String, color: Color) {
    Column {
        Text(text = label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(text = value, style = MaterialTheme.typography.titleSmall, color = color)
    }
}

@Composable
private fun MeshTopologyCanvas(
    peers: List<PeerEntity>,
    torActive: Boolean,
    vpnConnected: Boolean,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "mesh_pulse")
    val pulse by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(2200, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "pulse"
    )

    val linkColor = if (torActive) TorViolet else if (vpnConnected) MeshEmerald else QuantumCyan

    Canvas(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(ObsidianBg.copy(alpha = 0.7f))
    ) {
        val center = Offset(size.width / 2f, size.height / 2f)
        val radius = size.minDimension * 0.34f
        val nodeCount = peers.size

        drawCircle(
            color = linkColor.copy(alpha = 0.16f),
            radius = radius,
            center = center,
            style = androidx.compose.ui.graphics.drawscope.Stroke(
                width = 2f,
                pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 10f))
            )
        )

        if (nodeCount > 0) {
            val peerOffsets = (0 until nodeCount).map { idx ->
                val angle = (2.0 * PI * idx / nodeCount) - PI / 2.0
                Offset(
                    x = center.x + (radius * cos(angle)).toFloat(),
                    y = center.y + (radius * sin(angle)).toFloat()
                )
            }

            peerOffsets.forEachIndexed { idx, pt ->
                drawLine(
                    color = linkColor.copy(alpha = 0.45f),
                    start = center,
                    end = pt,
                    strokeWidth = 3f
                )
                if (peerOffsets.size > 1) {
                    val nextPt = peerOffsets[(idx + 1) % peerOffsets.size]
                    drawLine(
                        color = QuantumCyan.copy(alpha = 0.22f),
                        start = pt,
                        end = nextPt,
                        strokeWidth = 1.5f
                    )
                }
                val t = (pulse + idx * 0.25f) % 1f
                val packetPos = Offset(
                    x = center.x + (pt.x - center.x) * t,
                    y = center.y + (pt.y - center.y) * t
                )
                drawCircle(color = MeshEmerald, radius = 5f, center = packetPos)
                drawCircle(color = Color(0xFF1E2B45), radius = 14f, center = pt)
                drawCircle(color = linkColor, radius = 8f, center = pt)
            }
        }

        drawCircle(color = linkColor.copy(alpha = 0.24f), radius = 26f + pulse * 8f, center = center)
        drawCircle(color = linkColor, radius = 16f, center = center)
    }
}

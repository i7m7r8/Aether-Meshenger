package com.example.ui.screens

import android.app.Activity
import android.net.VpnService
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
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
import com.example.vpn.MeshAddressing
import com.example.vpn.MeshVpnState

/**
 * Mesh VPN screen. Everything shown is real state: the TUN status and
 * counters come from [MeshVpnState], peer rows from [peers], and each
 * peer's mesh address is derived with the same [MeshAddressing] function
 * the VPN service routes by. There is no topology animation and no
 * simulated traffic.
 *
 * [onToggleKillSwitch] / [onToggleSplitTunnel] remain in the signature for
 * compatibility with the existing call site, but no switches are rendered:
 * this is a mesh-only VPN (10.66.0.0/16), so there is no kill switch or
 * split-tunnel behaviour to toggle. The explainer card says so plainly.
 */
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

    val ownIp = vpnState.ownVirtualIp.ifBlank { vpnState.virtualIp }
    val onlinePeers = peers.count { it.isOnline }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = 88.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Status + start/stop
        item {
            Card(
                shape = RoundedCornerShape(22.dp),
                colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    StatusPill(
                        label = when {
                            vpnState.running && ownIp.isNotBlank() -> "MESH VPN ON • $ownIp"
                            vpnState.running -> "MESH VPN ON"
                            else -> "MESH VPN OFF"
                        },
                        color = if (vpnState.running) MeshEmerald else QuantumCyan
                    )
                    Text(
                        text = "Mesh VPN",
                        style = MaterialTheme.typography.headlineMedium
                    )
                    Text(
                        text = if (vpnState.running) {
                            "Other apps on this phone can reach mesh peers at their 10.66.x.y addresses. " +
                                "Your mesh address is ${ownIp.ifBlank { "being assigned" }}."
                        } else {
                            "Turn this on to reach mesh peers at their 10.66.x.y addresses from other apps " +
                                "on this phone."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (vpnState.restartRequired) {
                        Text(
                            text = "Your mesh address changed while the VPN was running. " +
                                "Stop and start it again to apply the new address.",
                            style = MaterialTheme.typography.bodySmall,
                            color = CrimsonAlert
                        )
                    }
                    vpnState.lastError?.let { error ->
                        Text(
                            text = error,
                            style = MaterialTheme.typography.bodySmall,
                            color = CrimsonAlert
                        )
                    }

                    Button(
                        onClick = {
                            if (vpnState.running) {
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
                            containerColor = if (vpnState.running) CrimsonAlert else MeshEmerald,
                            contentColor = if (vpnState.running) Color.White else ObsidianBg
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
                            text = if (vpnState.running) "Stop mesh VPN" else "Start mesh VPN",
                            style = MaterialTheme.typography.labelLarge
                        )
                    }

                    // Real session counters from the VPN service.
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        MetricTile("Sent", FileChunker.formatBytes(vpnState.txBytes), QuantumCyan)
                        MetricTile("Received", FileChunker.formatBytes(vpnState.rxBytes), MeshEmerald)
                        MetricTile("Dropped", vpnState.packetsDropped.toString(), CrimsonAlert)
                        MetricTile("Routed peers", vpnState.peerCount.toString(), QuantumCyan)
                    }
                    Text(
                        text = "MTU ${vpnState.mtu} • P2P listen port ${p2pTelemetry.listenPort}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // Honest explainer: scope and limits, no marketing claims.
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
                    Text("What this does", style = MaterialTheme.typography.titleMedium)
                    ExplainerLine(
                        "Mesh-only: only traffic to 10.66.0.0/16 (mesh peers) goes through this VPN, " +
                            "sealed per peer and carried over the peer-to-peer connection. " +
                            "Internet and Wi-Fi traffic is not routed, filtered, or hidden by it — " +
                            "there is no kill switch and no DNS interception."
                    )
                    ExplainerLine(
                        "Android allows one active VPN at a time. Starting this VPN replaces any other " +
                            "VPN app, and starting another VPN app stops this one."
                    )
                    ExplainerLine(
                        "A peer is reachable only while both devices are online and connected as peers; " +
                            "traffic to unknown or offline mesh addresses is dropped and counted above."
                    )
                    if (settings.torParanoidMode) {
                        ExplainerLine(
                            "Tor paranoid mode does not change this VPN: mesh VPN packets travel directly " +
                                "peer-to-peer, not through Tor."
                        )
                    }
                    Text(
                        text = p2pTelemetry.statusBanner,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // Peer list header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Mesh peers", style = MaterialTheme.typography.titleLarge)
                    Text(
                        text = "$onlinePeers of ${peers.size} online",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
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
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text("No mesh peers yet", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = "Peers on your Wi-Fi appear automatically, or scan a peer's QR code to pair. " +
                                "Once a peer is online, it gets a 10.66.x.y mesh address here.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        items(peers, key = { it.nodeId }) { peer ->
            val meshIp = remember(peer.nodeId) {
                runCatching { MeshAddressing.virtualIpForNode(peer.nodeId) }.getOrNull()
            }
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
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(
                                        if (peer.isOnline) MeshEmerald
                                        else MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                            )
                            Text(peer.displayName, style = MaterialTheme.typography.titleSmall)
                            Text(
                                text = if (peer.isOnline) "Online" else "Offline",
                                style = MaterialTheme.typography.labelSmall,
                                color = if (peer.isOnline) MeshEmerald
                                else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Text(
                            text = if (meshIp != null) "Mesh address $meshIp" else "Mesh address unavailable",
                            style = MaterialTheme.typography.labelSmall,
                            color = QuantumCyan
                        )
                        val endpoint = when {
                            peer.ipAddress.isNotBlank() && peer.port > 0 -> "${peer.ipAddress}:${peer.port}"
                            peer.ipAddress.isNotBlank() -> peer.ipAddress
                            else -> null
                        }
                        val detail = listOfNotNull(
                            endpoint,
                            if (peer.latencyMs > 0) "${peer.latencyMs} ms RTT" else null
                        ).joinToString(" • ")
                        if (detail.isNotEmpty()) {
                            Text(
                                text = detail,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    IconButton(onClick = { onTogglePeerVerified(peer) }) {
                        Icon(
                            imageVector = if (peer.isVerified) Icons.Filled.VerifiedUser else Icons.Filled.Shield,
                            contentDescription = if (peer.isVerified) "Peer verified" else "Verify peer key",
                            tint = if (peer.isVerified) MeshEmerald
                            else MaterialTheme.colorScheme.onSurfaceVariant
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
            title = { Text("Add mesh peer") },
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
                        label = { Text("LAN IP or .onion host") },
                        placeholder = { Text("192.168.1.55") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = port,
                        onValueChange = { port = it.filter { c -> c.isDigit() } },
                        label = { Text("P2P port") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = nodeId,
                        onValueChange = { nodeId = it },
                        label = { Text("Node ID (optional)") },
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
private fun ExplainerLine(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
}

@Composable
private fun MetricTile(label: String, value: String, color: Color) {
    Column {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(text = value, style = MaterialTheme.typography.titleSmall, color = color)
    }
}

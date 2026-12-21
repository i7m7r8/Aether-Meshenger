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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.PeerEntity
import com.example.data.repository.SecurityAndNetworkSettings
import com.example.p2p.FileChunker
import com.example.p2p.P2pEngineTelemetry
import com.example.ui.components.NodeAvatar
import com.example.ui.components.StatusPill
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
    val scheme = MaterialTheme.colorScheme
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
                colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainerLow),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    StatusPill(
                        label = when {
                            vpnState.running && ownIp.isNotBlank() ->
                                stringResource(R.string.vpn_on_with_ip, ownIp)
                            vpnState.running -> stringResource(R.string.vpn_on)
                            else -> stringResource(R.string.vpn_off)
                        },
                        color = if (vpnState.running) scheme.secondary else scheme.primary
                    )
                    Text(
                        text = stringResource(R.string.vpn_title),
                        style = MaterialTheme.typography.headlineMedium
                    )
                    Text(
                        text = if (vpnState.running) {
                            stringResource(
                                R.string.vpn_body_on,
                                ownIp.ifBlank { stringResource(R.string.vpn_address_assigning) }
                            )
                        } else {
                            stringResource(R.string.vpn_body_off)
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (vpnState.restartRequired) {
                        Text(
                            text = stringResource(R.string.vpn_restart_required),
                            style = MaterialTheme.typography.bodySmall,
                            color = scheme.error
                        )
                    }
                    vpnState.lastError?.let { error ->
                        Text(
                            text = error,
                            style = MaterialTheme.typography.bodySmall,
                            color = scheme.error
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
                            containerColor = if (vpnState.running) scheme.error else scheme.secondary,
                            contentColor = if (vpnState.running) scheme.onError else scheme.onSecondary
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
                            text = stringResource(if (vpnState.running) R.string.vpn_stop else R.string.vpn_start),
                            style = MaterialTheme.typography.labelLarge
                        )
                    }

                    // Real session counters from the VPN service.
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        MetricTile(stringResource(R.string.vpn_sent), FileChunker.formatBytes(vpnState.txBytes), scheme.primary)
                        MetricTile(stringResource(R.string.vpn_received), FileChunker.formatBytes(vpnState.rxBytes), scheme.secondary)
                        MetricTile(stringResource(R.string.vpn_dropped), vpnState.packetsDropped.toString(), scheme.error)
                        MetricTile(stringResource(R.string.vpn_routed_peers), vpnState.peerCount.toString(), scheme.primary)
                    }
                    Text(
                        text = stringResource(R.string.vpn_mtu_port, vpnState.mtu, p2pTelemetry.listenPort),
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
                colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainerLow),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(stringResource(R.string.vpn_what_title), style = MaterialTheme.typography.titleMedium)
                    ExplainerLine(stringResource(R.string.vpn_explainer_mesh))
                    ExplainerLine(stringResource(R.string.vpn_explainer_one_vpn))
                    ExplainerLine(stringResource(R.string.vpn_explainer_reachable))
                    if (settings.torParanoidMode) {
                        ExplainerLine(stringResource(R.string.vpn_explainer_tor))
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
                    Text(stringResource(R.string.vpn_peers_title), style = MaterialTheme.typography.titleLarge)
                    Text(
                        text = stringResource(R.string.vpn_peers_online, onlinePeers, peers.size),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onOpenQrScanner) {
                        Icon(Icons.Filled.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(stringResource(R.string.vpn_scan_qr))
                    }
                    OutlinedButton(
                        onClick = { showAddPeerDialog = true },
                        modifier = Modifier.testTag("add_mesh_peer_button")
                    ) {
                        Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(stringResource(R.string.action_add))
                    }
                }
            }
        }

        if (peers.isEmpty()) {
            item {
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainer),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(stringResource(R.string.vpn_no_peers_title), style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = stringResource(R.string.vpn_no_peers_body),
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
                colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainer),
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
                                        if (peer.isOnline) scheme.secondary
                                        else scheme.onSurfaceVariant
                                    )
                            )
                            Text(peer.displayName, style = MaterialTheme.typography.titleSmall)
                            Text(
                                text = stringResource(if (peer.isOnline) R.string.presence_online else R.string.common_offline),
                                style = MaterialTheme.typography.labelSmall,
                                color = if (peer.isOnline) scheme.secondary
                                else scheme.onSurfaceVariant
                            )
                        }
                        Text(
                            text = if (meshIp != null) {
                                stringResource(R.string.vpn_mesh_address, meshIp)
                            } else {
                                stringResource(R.string.vpn_mesh_address_unavailable)
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = scheme.primary
                        )
                        val endpoint = when {
                            peer.ipAddress.isNotBlank() && peer.port > 0 -> "${peer.ipAddress}:${peer.port}"
                            peer.ipAddress.isNotBlank() -> peer.ipAddress
                            else -> null
                        }
                        val detail = listOfNotNull(
                            endpoint,
                            if (peer.latencyMs > 0) stringResource(R.string.vpn_rtt, peer.latencyMs) else null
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
                            contentDescription = stringResource(if (peer.isVerified) R.string.vpn_peer_verified else R.string.vpn_verify_peer),
                            tint = if (peer.isVerified) scheme.secondary
                            else scheme.onSurfaceVariant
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
            title = { Text(stringResource(R.string.vpn_add_peer_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = alias,
                        onValueChange = { alias = it },
                        label = { Text(stringResource(R.string.vpn_alias_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = ip,
                        onValueChange = { ip = it },
                        label = { Text(stringResource(R.string.vpn_host_label)) },
                        placeholder = { Text("192.168.1.55") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = port,
                        onValueChange = { port = it.filter { c -> c.isDigit() } },
                        label = { Text(stringResource(R.string.new_peer_port_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = nodeId,
                        onValueChange = { nodeId = it },
                        label = { Text(stringResource(R.string.new_peer_node_id_optional_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    onAddPeer(alias, ip, port.toIntOrNull() ?: 42420, nodeId)
                    showAddPeerDialog = false
                }) { Text(stringResource(R.string.action_add)) }
            },
            dismissButton = {
                TextButton(onClick = { showAddPeerDialog = false }) { Text(stringResource(R.string.action_cancel)) }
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

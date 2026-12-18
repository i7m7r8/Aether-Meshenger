package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Campaign
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Groups
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.example.data.local.ChatType
import com.example.data.local.ContactRequestEntity
import com.example.p2p.P2pEngineTelemetry
import com.example.ui.theme.JamiTeal
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.ObsidianSurfaceHigh
import com.example.ui.theme.QuantumCyan
import com.example.ui.theme.SignalCobaltBright
import com.example.ui.theme.SignalSurfaceHigh
import com.example.ui.theme.TorViolet
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun NodeAvatar(
    title: String,
    accentHex: Long,
    chatType: ChatType? = null,
    size: Dp = 48.dp,
    isOnline: Boolean = true
) {
    val accent = Color(accentHex)
    val initials = title
        .split(" ")
        .filter { it.isNotBlank() }
        .take(2)
        .joinToString("") { it.first().uppercaseChar().toString() }
        .ifEmpty { "AM" }

    Box(modifier = Modifier.size(size)) {
        Box(
            modifier = Modifier
                .size(size)
                .clip(CircleShape)
                .background(
                    Brush.linearGradient(
                        listOf(accent.copy(alpha = 0.28f), accent.copy(alpha = 0.10f))
                    )
                )
                .border(1.5.dp, accent.copy(alpha = 0.72f), CircleShape),
            contentAlignment = Alignment.Center
        ) {
            when (chatType) {
                ChatType.CHANNEL -> Icon(
                    Icons.Filled.Campaign,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(size * 0.46f)
                )
                ChatType.GROUP -> Icon(
                    Icons.Filled.Groups,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(size * 0.46f)
                )
                ChatType.VAULT -> Icon(
                    Icons.Filled.Storage,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(size * 0.44f)
                )
                ChatType.SECRET -> Icon(
                    Icons.Filled.Lock,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(size * 0.42f)
                )
                else -> Text(
                    text = initials,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = accent
                )
            }
        }
        // Jami-inspired decentralized presence dot
        if (isOnline && chatType != ChatType.CHANNEL && chatType != ChatType.VAULT) {
            val dotSize = (size * 0.25f).coerceIn(10.dp, 14.dp)
            Box(
                modifier = Modifier
                    .size(dotSize)
                    .align(Alignment.BottomEnd)
                    .clip(CircleShape)
                    .background(JamiTeal)
                    .border(2.dp, MaterialTheme.colorScheme.surface, CircleShape)
            )
        }
    }
}

@Composable
fun StatusPill(
    label: String,
    color: Color,
    modifier: Modifier = Modifier,
    leadingIcon: @Composable (() -> Unit)? = null
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(50),
        color = color.copy(alpha = 0.14f),
        border = BorderStroke(1.dp, color.copy(alpha = 0.36f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            if (leadingIcon != null) {
                leadingIcon()
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = color,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
fun ServerlessDhtTelemetryBar(
    p2pTelemetry: P2pEngineTelemetry,
    torParanoid: Boolean,
    vpnConnected: Boolean,
    peerCount: Int,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        val dhtLabel = when {
            torParanoid -> "TOR ONION ONLY"
            p2pTelemetry.publicDhtNodesCount > 0 -> "BEP-5 DHT • ${p2pTelemetry.publicDhtNodesCount} nodes"
            else -> "SERVERLESS P2P • :${p2pTelemetry.listenPort}"
        }
        val dhtColor = when {
            torParanoid -> TorViolet
            p2pTelemetry.publicDhtBootstrapped -> JamiTeal
            else -> QuantumCyan
        }
        StatusPill(
            label = dhtLabel,
            color = dhtColor,
            leadingIcon = {
                Icon(
                    imageVector = if (torParanoid) Icons.Filled.Security else Icons.Filled.Hub,
                    contentDescription = null,
                    tint = dhtColor,
                    modifier = Modifier.size(13.dp)
                )
            }
        )

        if (!torParanoid && (p2pTelemetry.activePooledLinks > 0 || p2pTelemetry.lastRttMs > 0)) {
            val rttText = if (p2pTelemetry.lastRttMs > 0) "${p2pTelemetry.lastRttMs}ms" else "0ms pool"
            StatusPill(
                label = "${p2pTelemetry.activePooledLinks} links • $rttText",
                color = SignalCobaltBright
            )
        }

        StatusPill(
            label = if (vpnConnected) "VPN ON" else "VPN OFF",
            color = if (vpnConnected) MeshEmerald else MaterialTheme.colorScheme.onSurfaceVariant,
            leadingIcon = {
                Icon(
                    imageVector = Icons.Filled.Shield,
                    contentDescription = null,
                    tint = if (vpnConnected) MeshEmerald else MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(13.dp)
                )
            }
        )

        StatusPill(
            label = "$peerCount peers",
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
fun ContactRequestBannerCard(
    request: ContactRequestEntity,
    onAccept: () -> Unit,
    onDecline: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = SignalSurfaceHigh,
        border = BorderStroke(1.dp, SignalCobaltBright.copy(alpha = 0.45f))
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                NodeAvatar(
                    title = request.displayName,
                    accentHex = 0xFF3B7BF6,
                    size = 44.dp,
                    isOnline = true
                )
                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(
                            Icons.Filled.PersonAdd,
                            contentDescription = null,
                            tint = JamiTeal,
                            modifier = Modifier.size(14.dp)
                        )
                        Text(
                            text = "Contact Request",
                            style = MaterialTheme.typography.labelSmall,
                            color = JamiTeal
                        )
                    }
                    Text(
                        text = request.displayName,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "Node ${request.peerNodeId.take(12)} • ${request.bio.ifBlank { "Wants to chat securely" }}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = onDecline,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("decline_request_${request.requestId}")
                ) {
                    Icon(Icons.Filled.Close, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Decline")
                }
                Button(
                    onClick = onAccept,
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = SignalCobaltBright,
                        contentColor = Color.White
                    ),
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("accept_request_${request.requestId}")
                ) {
                    Icon(Icons.Filled.Check, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Accept")
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun TorrentPieceGrid(
    pieceBitmap: String,
    modifier: Modifier = Modifier
) {
    val displayPieces = pieceBitmap.take(64)
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(3.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            displayPieces.forEach { bit ->
                val color = if (bit == '1') MeshEmerald else ObsidianOutline
                Box(
                    modifier = Modifier
                        .size(9.dp)
                        .clip(RoundedCornerShape(2.dp))
                        .background(color)
                )
            }
        }
        if (pieceBitmap.length > 64) {
            Text(
                text = "+${pieceBitmap.length - 64} more verified chunks",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
fun KeyFingerprintCard(
    title: String,
    value: String,
    accent: Color = QuantumCyan
) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = ObsidianSurfaceHigh,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.25f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelSmall,
                color = accent
            )
            Text(
                text = value,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}

fun formatRelativeTime(timestampMs: Long): String {
    val diff = System.currentTimeMillis() - timestampMs
    return when {
        diff < 60_000 -> "now"
        diff < 3_600_000 -> "${diff / 60_000}m"
        else -> SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(timestampMs))
    }
}

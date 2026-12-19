package com.example.ui.components

import android.text.format.DateUtils
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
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
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Campaign
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DoneAll
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Groups
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.ChatType
import com.example.data.local.ContactRequestEntity
import com.example.p2p.P2pEngineTelemetry
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import kotlin.math.abs

/** Signal-style avatar colors, picked deterministically per contact. */
private val AvatarPalette = listOf(
    Color(0xFF2C6BED), Color(0xFF00A884), Color(0xFF7C4DFF), Color(0xFFD6336C),
    Color(0xFFE8590C), Color(0xFF0B7285), Color(0xFF5F3DC4), Color(0xFF2B8A3E),
    Color(0xFFA61E4D), Color(0xFF1971C2), Color(0xFF862E9C), Color(0xFF087F5B)
)

/**
 * Circular avatar with initials on a solid color, like Signal/Jami.
 *
 * [accentHex] is used when it holds a real color; pass 0 to derive the color
 * from [title] so the same contact always gets the same color.
 * [isOnline] defaults to false: only pass true when presence is actually
 * known, never as decoration.
 */
@Composable
fun NodeAvatar(
    title: String,
    accentHex: Long,
    chatType: ChatType? = null,
    size: Dp = 48.dp,
    isOnline: Boolean = false
) {
    val background = if (accentHex != 0L) {
        Color(accentHex)
    } else {
        AvatarPalette[abs(title.hashCode()) % AvatarPalette.size]
    }
    val initials = title
        .split(" ")
        .filter { it.isNotBlank() }
        .take(2)
        .joinToString("") { it.first().uppercaseChar().toString() }
        .ifEmpty { "?" }

    Box(modifier = Modifier.size(size)) {
        Box(
            modifier = Modifier
                .size(size)
                .clip(CircleShape)
                .background(background),
            contentAlignment = Alignment.Center
        ) {
            val iconSize = size * 0.46f
            when (chatType) {
                ChatType.CHANNEL -> Icon(Icons.Filled.Campaign, null, tint = Color.White, modifier = Modifier.size(iconSize))
                ChatType.GROUP -> Icon(Icons.Filled.Groups, null, tint = Color.White, modifier = Modifier.size(iconSize))
                ChatType.VAULT -> Icon(Icons.Filled.Storage, null, tint = Color.White, modifier = Modifier.size(iconSize))
                ChatType.SECRET -> Icon(Icons.Filled.Lock, null, tint = Color.White, modifier = Modifier.size(size * 0.42f))
                else -> Text(
                    text = initials,
                    style = if (size >= 56.dp) {
                        MaterialTheme.typography.titleLarge
                    } else {
                        MaterialTheme.typography.titleSmall
                    },
                    fontWeight = FontWeight.SemiBold,
                    color = Color.White
                )
            }
        }
        if (isOnline && chatType != ChatType.CHANNEL && chatType != ChatType.VAULT) {
            val dotSize = (size * 0.26f).coerceIn(10.dp, 15.dp)
            Box(
                modifier = Modifier
                    .size(dotSize)
                    .align(Alignment.BottomEnd)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.secondary)
                    .border(2.dp, MaterialTheme.colorScheme.background, CircleShape)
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

/**
 * Compact connection status row. Every label comes from the telemetry passed
 * in; nothing is invented. Not used on the chat list anymore (Signal keeps
 * that screen clean) but kept for screens that want the detail.
 */
@Composable
fun ServerlessDhtTelemetryBar(
    p2pTelemetry: P2pEngineTelemetry,
    torParanoid: Boolean,
    vpnConnected: Boolean,
    peerCount: Int,
    modifier: Modifier = Modifier
) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        val (label, color) = when {
            torParanoid -> stringResource(R.string.status_tor_only) to scheme.tertiary
            p2pTelemetry.publicDhtNodesCount > 0 ->
                stringResource(R.string.status_dht_nodes, p2pTelemetry.publicDhtNodesCount) to scheme.secondary
            else ->
                stringResource(R.string.status_listening_port, p2pTelemetry.listenPort) to scheme.onSurfaceVariant
        }
        StatusPill(
            label = label,
            color = color,
            leadingIcon = {
                Icon(
                    imageVector = if (torParanoid) Icons.Filled.Security else Icons.Filled.Hub,
                    contentDescription = null,
                    tint = color,
                    modifier = Modifier.size(13.dp)
                )
            }
        )

        if (!torParanoid && p2pTelemetry.activePooledLinks > 0 && p2pTelemetry.lastRttMs > 0) {
            StatusPill(
                label = stringResource(
                    R.string.status_links_rtt,
                    p2pTelemetry.activePooledLinks,
                    p2pTelemetry.lastRttMs
                ),
                color = scheme.primary
            )
        }

        val vpnColor = if (vpnConnected) scheme.secondary else scheme.onSurfaceVariant
        StatusPill(
            label = stringResource(if (vpnConnected) R.string.status_vpn_on else R.string.status_vpn_off),
            color = vpnColor,
            leadingIcon = {
                Icon(
                    imageVector = Icons.Filled.Shield,
                    contentDescription = null,
                    tint = vpnColor,
                    modifier = Modifier.size(13.dp)
                )
            }
        )

        StatusPill(
            label = stringResource(R.string.status_peers_count, peerCount),
            color = scheme.onSurfaceVariant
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
    val scheme = MaterialTheme.colorScheme
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = scheme.surfaceContainerLow,
        border = BorderStroke(1.dp, scheme.outlineVariant)
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                NodeAvatar(
                    title = request.displayName,
                    accentHex = 0L,
                    size = 48.dp
                )
                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(
                            Icons.Filled.PersonAdd,
                            contentDescription = null,
                            tint = scheme.secondary,
                            modifier = Modifier.size(14.dp)
                        )
                        Text(
                            text = stringResource(R.string.request_title),
                            style = MaterialTheme.typography.labelSmall,
                            color = scheme.secondary
                        )
                    }
                    Text(
                        text = request.displayName,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = request.bio.ifBlank {
                            stringResource(R.string.request_wants_to_chat)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = stringResource(R.string.request_node_id, request.peerNodeId.take(16)),
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = scheme.onSurfaceVariant,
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
                    Text(stringResource(R.string.action_decline))
                }
                Button(
                    onClick = onAccept,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("accept_request_${request.requestId}")
                ) {
                    Icon(Icons.Filled.Check, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.action_accept))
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
    val scheme = MaterialTheme.colorScheme
    val displayPieces = pieceBitmap.take(64)
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(3.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            displayPieces.forEach { bit ->
                Box(
                    modifier = Modifier
                        .size(9.dp)
                        .clip(RoundedCornerShape(2.dp))
                        .background(if (bit == '1') scheme.secondary else scheme.surfaceContainerHighest)
                )
            }
        }
        if (pieceBitmap.length > 64) {
            Text(
                text = stringResource(R.string.swarm_more_pieces, pieceBitmap.length - 64),
                style = MaterialTheme.typography.labelSmall,
                color = scheme.onSurfaceVariant
            )
        }
    }
}

@Composable
fun KeyFingerprintCard(
    title: String,
    value: String,
    accent: Color = Color.Unspecified
) {
    val scheme = MaterialTheme.colorScheme
    val accentColor = if (accent == Color.Unspecified) scheme.primary else accent
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = scheme.surfaceContainer,
        border = BorderStroke(1.dp, scheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelSmall,
                color = accentColor
            )
            SelectionContainer {
                Text(
                    text = value,
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = scheme.onSurface
                )
            }
        }
    }
}

/**
 * Delivery ticks for an outgoing message, driven by
 * [com.example.data.local.MessageEntity.deliveryStatus]:
 * SENDING clock, SENT single check, DELIVERED double check,
 * READ double check tinted, FAILED error icon.
 */
@Composable
fun DeliveryStatusIcon(
    deliveryStatus: String,
    modifier: Modifier = Modifier,
    tint: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    readTint: Color = MaterialTheme.colorScheme.secondary
) {
    val (icon, descriptionRes, color) = when (deliveryStatus) {
        "SENDING" -> Triple(Icons.Filled.Schedule, R.string.chat_status_sending, tint)
        "DELIVERED" -> Triple(Icons.Filled.DoneAll, R.string.chat_status_delivered, tint)
        "READ" -> Triple(Icons.Filled.DoneAll, R.string.chat_status_read, readTint)
        "FAILED" -> Triple(Icons.Filled.Error, R.string.chat_status_failed, MaterialTheme.colorScheme.error)
        else -> Triple(Icons.Filled.Check, R.string.chat_status_sent, tint)
    }
    Icon(
        imageVector = icon,
        contentDescription = stringResource(descriptionRes),
        tint = color,
        modifier = modifier.size(16.dp)
    )
}

/** Centered date chip shown between days in a conversation, Signal-style. */
@Composable
fun DateSeparatorChip(timestampMs: Long, modifier: Modifier = Modifier) {
    val scheme = MaterialTheme.colorScheme
    val label = when {
        isSameDay(timestampMs, System.currentTimeMillis()) -> stringResource(R.string.common_today)
        isSameDay(timestampMs, System.currentTimeMillis() - DateUtils.DAY_IN_MILLIS) ->
            stringResource(R.string.common_yesterday)
        else -> SimpleDateFormat("d MMMM yyyy", Locale.getDefault()).format(Date(timestampMs))
    }
    Box(modifier = modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        Surface(shape = RoundedCornerShape(50), color = scheme.surfaceContainerHigh) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = scheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp)
            )
        }
    }
}

fun isSameDay(aMs: Long, bMs: Long): Boolean {
    val a = Calendar.getInstance().apply { timeInMillis = aMs }
    val b = Calendar.getInstance().apply { timeInMillis = bMs }
    return a.get(Calendar.YEAR) == b.get(Calendar.YEAR) &&
        a.get(Calendar.DAY_OF_YEAR) == b.get(Calendar.DAY_OF_YEAR)
}

/**
 * Chat-list timestamp: time today, localized "Yesterday"/relative day within
 * the week (via Android, so Bengali works), short date after that.
 */
fun formatRelativeTime(timestampMs: Long): String {
    if (timestampMs <= 0L) return ""
    val now = System.currentTimeMillis()
    return when {
        isSameDay(timestampMs, now) ->
            SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(timestampMs))
        now - timestampMs < 7 * DateUtils.DAY_IN_MILLIS ->
            DateUtils.getRelativeTimeSpanString(
                timestampMs,
                now,
                DateUtils.DAY_IN_MILLIS,
                DateUtils.FORMAT_ABBREV_RELATIVE
            ).toString()
        else -> SimpleDateFormat("dd/MM/yyyy", Locale.getDefault()).format(Date(timestampMs))
    }
}

/** Clock time for a message bubble, e.g. 14:32. */
fun formatMessageTime(timestampMs: Long): String =
    SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(timestampMs))

/**
 * Animated three-dot typing indicator (Signal/Jami style): dots pulse in
 * sequence. Purely decorative next to a localized "typing…" label, so it
 * carries no content description of its own.
 */
@Composable
fun TypingDots(
    modifier: Modifier = Modifier,
    color: Color = MaterialTheme.colorScheme.primary,
    dotSize: Dp = 6.dp
) {
    val transition = rememberInfiniteTransition(label = "typing_dots")
    Row(
        modifier = modifier,
        horizontalArrangement = Arrangement.spacedBy(3.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        repeat(3) { index ->
            val phase by transition.animateFloat(
                initialValue = 0f,
                targetValue = 1f,
                animationSpec = infiniteRepeatable(
                    animation = tween(durationMillis = 900, delayMillis = index * 150),
                    repeatMode = RepeatMode.Reverse
                ),
                label = "typing_dot_$index"
            )
            Box(
                modifier = Modifier
                    .size(dotSize)
                    .scale(0.7f + 0.45f * phase)
                    .alpha(0.35f + 0.65f * phase)
                    .clip(CircleShape)
                    .background(color)
            )
        }
    }
}

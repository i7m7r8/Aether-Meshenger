package com.example.ui.screens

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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.LocalIdentityEntity
import com.example.data.repository.SecurityAndNetworkSettings
import com.example.p2p.GlobalEndpointInfo
import com.example.p2p.P2pEngineTelemetry
import com.example.tor.TorDaemonState
import com.example.ui.components.KeyFingerprintCard
import com.example.ui.components.NodeAvatar
import com.example.ui.components.StatusPill
import com.example.ui.theme.JetBrainsMonoFontFamily

/**
 * Account + network settings, grouped like Signal settings with a Jami-style
 * local identity card on top. Status text comes from the telemetry / Tor
 * state passed in, shown as-is.
 */
@Composable
fun NodeTorScreen(
    identity: LocalIdentityEntity?,
    p2pTelemetry: P2pEngineTelemetry,
    globalEndpoint: GlobalEndpointInfo,
    torState: TorDaemonState,
    settings: SecurityAndNetworkSettings,
    onUpdateProfile: (String, String, String?) -> Unit,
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
    onToggleSharePresence: (Boolean) -> Unit,
    onToggleAutoUpdate: (Boolean) -> Unit,
    onCheckForUpdates: () -> Unit,
    installedVersionName: String,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier,
    onToggleTyping: (Boolean) -> Unit = {},
    onSetThemeMode: (String) -> Unit = {},
    onSetFontScale: (Int) -> Unit = {},
    onSetWallpaper: (String) -> Unit = {},
    onToggleAutoDownload: (Boolean) -> Unit = {},
    onToggleLanDiscovery: (Boolean) -> Unit = {},
    onClearCache: () -> Unit = {},
    onStorageStats: ((String) -> Unit) -> Unit = {},
    onResetDataUsage: () -> Unit = {},
    onToggleReadReceipts: (Boolean) -> Unit = {}
) {
    var storageLine by rememberSaveable { mutableStateOf("") }
    val scheme = MaterialTheme.colorScheme
    @Suppress("DEPRECATION")
    val clipboard = LocalClipboardManager.current
    var showEditDialog by rememberSaveable { mutableStateOf(false) }
    val addressCopiedMessage = stringResource(R.string.account_address_copied)
    val onionUnavailable = stringResource(R.string.account_onion_unavailable)

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = 88.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Column {
                Text(
                    stringResource(R.string.account_title),
                    style = MaterialTheme.typography.headlineMedium
                )
                Text(
                    text = stringResource(R.string.account_subtitle),
                    style = MaterialTheme.typography.bodyMedium,
                    color = scheme.onSurfaceVariant
                )
            }
        }

        // Profile / local identity (Jami-style account card)
        item {
            SettingsSection(title = stringResource(R.string.account_section_profile), icon = Icons.Filled.Person) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    NodeAvatar(
                        title = identity?.displayName
                            ?: stringResource(R.string.account_default_name),
                        accentHex = 0L,
                        size = 56.dp,
                        isOnline = p2pTelemetry.isListening
                    )
                    Spacer(Modifier.width(14.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = identity?.displayName
                                ?: stringResource(R.string.account_default_name),
                            style = MaterialTheme.typography.titleLarge,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (!identity?.username.isNullOrBlank()) {
                            Text(
                                text = "@" + (identity?.username ?: ""),
                                style = MaterialTheme.typography.bodySmall,
                                color = scheme.secondary
                            )
                        }
                        if (!identity?.bio.isNullOrBlank()) {
                            Text(
                                text = identity?.bio ?: "",
                                style = MaterialTheme.typography.bodySmall,
                                color = scheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    IconButton(onClick = { showEditDialog = true }) {
                        Icon(
                            Icons.Filled.Edit,
                            contentDescription = stringResource(R.string.account_edit_profile)
                        )
                    }
                }

                KeyFingerprintCard(
                    title = stringResource(R.string.account_node_address),
                    value = if (globalEndpoint.publicIp != null && globalEndpoint.publicPort > 0) {
                        "aether://${identity?.nodeId ?: "…"}@${globalEndpoint.publicIp}:${globalEndpoint.publicPort}"
                    } else {
                        "aether://${identity?.nodeId ?: "…"}@${p2pTelemetry.localLanIp}:${p2pTelemetry.listenPort}"
                    },
                    accent = scheme.primary
                )

                // Only a real, running hidden service has an onion address;
                // otherwise say so instead of showing a stored placeholder.
                KeyFingerprintCard(
                    title = stringResource(R.string.account_onion_address),
                    value = torState.realOnionAddress ?: onionUnavailable,
                    accent = scheme.tertiary
                )

                identity?.fingerprint?.takeIf { it.isNotBlank() }?.let { fingerprint ->
                    KeyFingerprintCard(
                        title = stringResource(R.string.account_fingerprint),
                        value = fingerprint,
                        accent = scheme.secondary
                    )
                }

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
                        Text(stringResource(R.string.account_my_qr))
                    }
                    OutlinedButton(
                        onClick = onOpenQrScanner,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                    ) {
                        Icon(Icons.Filled.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.account_scan_qr))
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            val host = globalEndpoint.publicIp ?: p2pTelemetry.localLanIp
                            val port = if (globalEndpoint.publicIp != null && globalEndpoint.publicPort > 0) {
                                globalEndpoint.publicPort
                            } else {
                                p2pTelemetry.listenPort
                            }
                            clipboard.setText(
                                AnnotatedString("aether://${identity?.nodeId}@$host:$port")
                            )
                            onShowMessage(addressCopiedMessage)
                        },
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                    ) {
                        Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.account_copy_address))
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
                        Text(stringResource(R.string.account_rotate_keys))
                    }
                }
            }
        }

        // Peer discovery / network status, from telemetry as passed in.
        item {
            SettingsSection(title = stringResource(R.string.account_section_network), icon = Icons.Filled.Hub) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    SectionIcon(Icons.Filled.Hub, scheme.secondaryContainer, scheme.onSecondaryContainer)
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            stringResource(R.string.network_dht_title),
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = stringResource(R.string.network_dht_subtitle),
                            style = MaterialTheme.typography.bodySmall,
                            color = scheme.onSurfaceVariant
                        )
                    }
                    StatusPill(
                        label = stringResource(
                            when {
                                globalEndpoint.publicDhtBootstrapped -> R.string.network_status_live
                                globalEndpoint.natTraversalReady -> R.string.network_status_ready
                                else -> R.string.network_status_checking
                            }
                        ),
                        color = if (globalEndpoint.publicDhtBootstrapped) {
                            scheme.secondary
                        } else {
                            scheme.primary
                        }
                    )
                }

                Text(
                    text = globalEndpoint.publicDhtStatus,
                    style = MaterialTheme.typography.bodyMedium,
                    color = scheme.onSurface
                )
                Text(
                    text = globalEndpoint.routeStatus,
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    StatusPill(
                        label = stringResource(
                            R.string.network_nodes_count,
                            globalEndpoint.publicDhtNodesCount
                        ),
                        color = scheme.secondary
                    )
                    StatusPill(
                        label = stringResource(
                            R.string.network_links_count,
                            p2pTelemetry.activePooledLinks
                        ),
                        color = scheme.primary
                    )
                    StatusPill(
                        label = if (p2pTelemetry.lastRttMs > 0) {
                            stringResource(R.string.network_rtt, p2pTelemetry.lastRttMs)
                        } else {
                            stringResource(R.string.network_udp_port, globalEndpoint.udpListenPort)
                        },
                        color = scheme.onSurfaceVariant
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
                    Text(stringResource(R.string.network_refresh))
                }
            }
        }

        // Tor
        item {
            val context = LocalContext.current
            val batteryExempt = remember(p2pTelemetry.lastFrameRxMs) {
                runCatching {
                    val pm = context.getSystemService(android.content.Context.POWER_SERVICE)
                        as? android.os.PowerManager
                    pm?.isIgnoringBatteryOptimizations(context.packageName) == true
                }.getOrDefault(false)
            }
            SettingsSection(title = stringResource(R.string.diag_node_title), icon = Icons.Filled.Hub) {
                val on = stringResource(R.string.diag_on)
                val off = stringResource(R.string.diag_off)
                val never = stringResource(R.string.diag_never)
                fun fmtMs(ms: Long): String =
                    if (ms <= 0L) never else java.text.SimpleDateFormat(
                        "HH:mm:ss", java.util.Locale.US
                    ).format(java.util.Date(ms))
                Text(
                    stringResource(
                        R.string.diag_accept_loop,
                        if (p2pTelemetry.acceptLoopAlive && p2pTelemetry.isListening) on else off
                    ),
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    stringResource(
                        R.string.diag_heartbeat,
                        if (p2pTelemetry.heartbeatAlive) on else off
                    ),
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    stringResource(
                        R.string.diag_multicast,
                        if (p2pTelemetry.multicastLockHeld) on else off
                    ),
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    stringResource(
                        R.string.diag_udp_port,
                        p2pTelemetry.udpListenPort, p2pTelemetry.listenPort
                    ) + if (p2pTelemetry.udpBindFallback) " (fallback)" else "",
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    stringResource(R.string.diag_last_frame, fmtMs(p2pTelemetry.lastFrameRxMs)),
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    stringResource(R.string.diag_last_ack, fmtMs(p2pTelemetry.lastAckMs)),
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    stringResource(
                        R.string.diag_last_nack,
                        p2pTelemetry.lastNackReason.ifBlank { never }
                    ),
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    p2pTelemetry.receiverDiagnosticsLine(),
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant
                )
                if (p2pTelemetry.lastSendDiagnostic.isNotBlank()) {
                    Text(
                        p2pTelemetry.lastSendDiagnostic,
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.onSurfaceVariant,
                        maxLines = 3,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                HorizontalDivider()
                Text(
                    stringResource(R.string.battery_title),
                    style = MaterialTheme.typography.titleSmall
                )
                Text(
                    stringResource(
                        if (batteryExempt) R.string.battery_exempt
                        else R.string.battery_not_exempt
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (batteryExempt) scheme.onSurfaceVariant else scheme.error
                )
                if (!batteryExempt) {
                    OutlinedButton(onClick = {
                        runCatching {
                            context.startActivity(
                                android.content.Intent(
                                    android.provider.Settings
                                        .ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                                    android.net.Uri.parse("package:" + context.packageName)
                                )
                            )
                        }.onFailure {
                            runCatching {
                                context.startActivity(
                                    android.content.Intent(
                                        android.provider.Settings
                                            .ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS
                                    )
                                )
                            }
                        }
                    }) {
                        Text(stringResource(R.string.battery_allow))
                    }
                }
            }
        }

        item {
            SettingsSection(title = stringResource(R.string.account_section_tor), icon = Icons.Filled.VisibilityOff) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    SectionIcon(Icons.Filled.VisibilityOff, scheme.tertiaryContainer, scheme.onTertiaryContainer)
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            stringResource(R.string.tor_paranoid_title),
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = stringResource(R.string.tor_paranoid_subtitle),
                            style = MaterialTheme.typography.bodySmall,
                            color = scheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = settings.torParanoidMode,
                        onCheckedChange = onToggleTorParanoid,
                        modifier = Modifier.testTag("tor_paranoid_switch")
                    )
                }

                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = scheme.surfaceContainer,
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
                            Text(
                                stringResource(R.string.tor_daemon_label),
                                style = MaterialTheme.typography.labelMedium,
                                color = scheme.tertiary
                            )
                            StatusPill(
                                label = when {
                                    torState.isBootstrapped -> stringResource(
                                        R.string.tor_status_connected,
                                        torState.socksPort
                                    )
                                    torState.isRunning || torState.isStarting -> stringResource(
                                        R.string.tor_status_connecting,
                                        torState.bootstrapPercent
                                    )
                                    else -> stringResource(R.string.tor_status_off)
                                },
                                color = if (torState.isBootstrapped) scheme.secondary else scheme.tertiary
                            )
                        }
                        LinearProgressIndicator(
                            progress = { (torState.bootstrapPercent / 100f).coerceIn(0f, 1f) },
                            modifier = Modifier.fillMaxWidth(),
                            color = if (torState.isBootstrapped) scheme.secondary else scheme.tertiary,
                            trackColor = scheme.surfaceContainerHighest
                        )
                        Text(
                            text = torState.statusMessage,
                            style = MaterialTheme.typography.bodySmall,
                            color = scheme.onSurfaceVariant
                        )
                        if (torState.recentLogs.isNotEmpty()) {
                            Surface(
                                color = scheme.surfaceContainerHigh,
                                shape = RoundedCornerShape(8.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = torState.recentLogs.takeLast(3).joinToString("\n"),
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontFamily = JetBrainsMonoFontFamily
                                    ),
                                    color = scheme.onSurfaceVariant,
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
                                Text(stringResource(R.string.tor_new_identity))
                            }
                        }
                    }
                }

                Text(
                    stringResource(R.string.tor_circuit_length),
                    style = MaterialTheme.typography.titleSmall
                )
                Text(
                    stringResource(R.string.tor_hops_desc),
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(3, 4, 5).forEach { hops ->
                        FilterChip(
                            selected = settings.torCircuitHops == hops,
                            onClick = { onSetCircuitHops(hops) },
                            label = { Text(stringResource(R.string.tor_hops, hops)) }
                        )
                    }
                }

                HorizontalDivider(color = scheme.outlineVariant)
                ToggleRow(
                    title = stringResource(R.string.tor_preload_title),
                    subtitle = stringResource(R.string.tor_preload_subtitle),
                    checked = settings.preloadTorDaemon,
                    onCheckedChange = onTogglePreloadTor
                )
                ToggleRow(
                    title = stringResource(R.string.tor_socks_title),
                    subtitle = if (torState.socksPort > 0) {
                        stringResource(
                            R.string.tor_socks_active_subtitle,
                            torState.socksHost,
                            torState.socksPort
                        )
                    } else {
                        stringResource(R.string.tor_socks_inactive_subtitle)
                    },
                    checked = settings.torSocksBridge,
                    onCheckedChange = onToggleTorSocks
                )
            }
        }

        // Privacy
        item {
            SettingsSection(title = stringResource(R.string.account_section_privacy), icon = Icons.Filled.Shield) {
                ToggleRow(
                    title = stringResource(R.string.privacy_screenshot_title),
                    subtitle = stringResource(R.string.privacy_screenshot_subtitle),
                    checked = settings.screenshotProtection,
                    onCheckedChange = onToggleScreenshotProtection
                )
                HorizontalDivider(color = scheme.outlineVariant)
                ToggleRow(
                    title = stringResource(R.string.privacy_exif_title),
                    subtitle = stringResource(R.string.privacy_exif_subtitle),
                    checked = settings.stripExifMetadata,
                    onCheckedChange = onToggleStripExif
                )
            }
        }

        // Calls & files
        item {
            SettingsSection(title = stringResource(R.string.account_section_calls_files), icon = Icons.Filled.Videocam) {
                ToggleRow(
                    title = stringResource(R.string.calls_high_res_title),
                    subtitle = stringResource(R.string.calls_high_res_subtitle),
                    checked = settings.videoCall4kTarget,
                    onCheckedChange = onToggle4kVideo
                )
                HorizontalDivider(color = scheme.outlineVariant)
                ToggleRow(
                    title = stringResource(R.string.files_auto_share_title),
                    subtitle = stringResource(R.string.files_auto_share_subtitle),
                    checked = settings.autoSeedSwarm,
                    onCheckedChange = onToggleAutoSeed
                )
                HorizontalDivider(color = scheme.outlineVariant)
                ToggleRow(
                    title = stringResource(R.string.presence_share_title),
                    subtitle = stringResource(R.string.presence_share_subtitle),
                    checked = settings.sharePresence,
                    onCheckedChange = onToggleSharePresence
                )
            }
        }

        item {
            SettingsSection(title = stringResource(R.string.settings_section_chats_appearance), icon = Icons.Filled.Palette) {
                ToggleRow(
                    title = stringResource(R.string.settings_read_receipts),
                    subtitle = stringResource(R.string.settings_read_receipts_desc),
                    checked = settings.shareReadReceipts,
                    onCheckedChange = onToggleReadReceipts
                )
                HorizontalDivider(color = scheme.outlineVariant)
                ToggleRow(
                    title = stringResource(R.string.settings_typing),
                    subtitle = stringResource(R.string.settings_typing_desc),
                    checked = settings.typingIndicators,
                    onCheckedChange = onToggleTyping
                )
                HorizontalDivider(color = scheme.outlineVariant)
                ToggleRow(
                    title = stringResource(R.string.settings_lan_discovery),
                    subtitle = stringResource(R.string.settings_lan_discovery),
                    checked = settings.lanDiscoveryEnabled,
                    onCheckedChange = onToggleLanDiscovery
                )
                HorizontalDivider(color = scheme.outlineVariant)
                ToggleRow(
                    title = stringResource(R.string.settings_auto_download),
                    subtitle = stringResource(R.string.settings_auto_download),
                    checked = settings.autoDownloadMedia,
                    onCheckedChange = onToggleAutoDownload
                )
                Text(
                    stringResource(R.string.settings_theme),
                    style = MaterialTheme.typography.titleSmall
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(
                        "system" to R.string.theme_system,
                        "light" to R.string.theme_light,
                        "dark" to R.string.theme_dark
                    ).forEach { (mode, labelRes) ->
                        FilterChip(
                            selected = settings.themeMode == mode,
                            onClick = { onSetThemeMode(mode) },
                            label = { Text(stringResource(labelRes)) }
                        )
                    }
                }
                Text(
                    stringResource(R.string.settings_font_size) +
                        " ${settings.fontScalePercent}%",
                    style = MaterialTheme.typography.titleSmall
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(85, 100, 115, 130).forEach { pct ->
                        FilterChip(
                            selected = settings.fontScalePercent == pct,
                            onClick = { onSetFontScale(pct) },
                            label = { Text("$pct%") }
                        )
                    }
                }
                Text(
                    stringResource(R.string.settings_wallpaper),
                    style = MaterialTheme.typography.titleSmall
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(
                        "none" to R.string.wallpaper_none,
                        "dots" to R.string.wallpaper_dots,
                        "gradient" to R.string.wallpaper_gradient
                    ).forEach { (wp, labelRes) ->
                        FilterChip(
                            selected = settings.chatWallpaper == wp,
                            onClick = { onSetWallpaper(wp) },
                            label = { Text(stringResource(labelRes)) }
                        )
                    }
                }
                HorizontalDivider(color = scheme.outlineVariant)
                Text(
                    stringResource(R.string.settings_storage),
                    style = MaterialTheme.typography.titleSmall
                )
                if (storageLine.isNotBlank()) {
                    Text(storageLine, style = MaterialTheme.typography.bodySmall)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = {
                        onStorageStats { storageLine = it }
                    }) { Text(stringResource(R.string.settings_storage)) }
                    OutlinedButton(onClick = onClearCache) {
                        Text(stringResource(R.string.settings_clear_cache))
                    }
                }
                Text(
                    stringResource(R.string.settings_data_usage) +
                        ": ↑${settings.dataUsageTxBytes / 1024}KiB " +
                        "↓${settings.dataUsageRxBytes / 1024}KiB",
                    style = MaterialTheme.typography.bodySmall
                )
                OutlinedButton(onClick = onResetDataUsage) {
                    Text(stringResource(R.string.settings_reset_usage))
                }
            }
        }

        // App updates (GitHub Releases, delta download)
        item {
        SettingsSection(title = stringResource(R.string.update_section_title), icon = Icons.Filled.Refresh) {
            ToggleRow(
                title = stringResource(R.string.update_auto_title),
                subtitle = stringResource(R.string.update_auto_subtitle),
                checked = settings.autoUpdateCheck,
                onCheckedChange = onToggleAutoUpdate
            )
            HorizontalDivider(color = scheme.outlineVariant)
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = stringResource(R.string.update_current_version, installedVersionName),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f)
                )
                OutlinedButton(onClick = onCheckForUpdates) {
                    Text(stringResource(R.string.update_check_now))
                }
            }
        }
        }
    }

    if (showEditDialog) {
        var name by rememberSaveable(identity?.displayName) {
            mutableStateOf(identity?.displayName ?: "")
        }
        var bio by rememberSaveable(identity?.bio) { mutableStateOf(identity?.bio ?: "") }
        var username by rememberSaveable(identity?.username) {
            mutableStateOf(identity?.username ?: "")
        }
        AlertDialog(
            onDismissRequest = { showEditDialog = false },
            title = { Text(stringResource(R.string.profile_edit_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(stringResource(R.string.profile_display_name)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it },
                        label = { Text(stringResource(R.string.profile_username)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = bio,
                        onValueChange = { bio = it },
                        label = { Text(stringResource(R.string.profile_bio)) },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    onUpdateProfile(name, bio, username)
                    showEditDialog = false
                }) { Text(stringResource(R.string.action_save)) }
            },
            dismissButton = {
                TextButton(onClick = { showEditDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }
}

@Composable
private fun SettingsSection(
    title: String,
    icon: ImageVector,
    content: @Composable () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.padding(start = 4.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(28.dp)
                    .clip(CircleShape)
                    .background(scheme.primaryContainer),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    icon,
                    contentDescription = null,
                    tint = scheme.onPrimaryContainer,
                    modifier = Modifier.size(16.dp)
                )
            }
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = scheme.primary
            )
        }
        Card(
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainerLow),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                content()
            }
        }
    }
}

@Composable
private fun SectionIcon(icon: ImageVector, containerColor: androidx.compose.ui.graphics.Color, contentColor: androidx.compose.ui.graphics.Color) {
    Box(
        modifier = Modifier
            .size(40.dp)
            .clip(CircleShape)
            .background(containerColor),
        contentAlignment = Alignment.Center
    ) {
        Icon(icon, contentDescription = null, tint = contentColor)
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
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

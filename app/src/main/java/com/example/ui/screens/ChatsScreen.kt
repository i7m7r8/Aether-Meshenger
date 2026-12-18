package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Campaign
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.DoneAll
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.ChatEntity
import com.example.data.local.ChatFolder
import com.example.data.local.ChatType
import com.example.data.local.ContactRequestDirection
import com.example.data.local.ContactRequestEntity
import com.example.data.local.ContactRequestStatus
import com.example.data.local.LocalIdentityEntity
import com.example.p2p.P2pEngineTelemetry
import com.example.tor.TorDaemonState
import com.example.ui.components.ContactRequestBannerCard
import com.example.ui.components.NodeAvatar
import com.example.ui.components.ServerlessDhtTelemetryBar
import com.example.ui.components.StatusPill
import com.example.ui.components.formatRelativeTime
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.JamiTeal
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.QuantumCyan
import com.example.ui.theme.SignalCobaltBright
import com.example.ui.theme.SignalCobaltContainer
import com.example.ui.theme.SignalOutline
import com.example.ui.theme.SignalSurface
import com.example.ui.theme.SignalSurfaceHigh
import com.example.ui.theme.SignalSurfaceVariant
import com.example.ui.theme.TorViolet

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatsScreen(
    chats: List<ChatEntity>,
    contactRequests: List<ContactRequestEntity>,
    pendingIncomingRequests: List<ContactRequestEntity>,
    showRequestsSheet: Boolean,
    selectedFolder: ChatFolder,
    searchQuery: String,
    identity: LocalIdentityEntity?,
    p2pTelemetry: P2pEngineTelemetry,
    torState: TorDaemonState,
    torParanoid: Boolean,
    vpnConnected: Boolean,
    peerCount: Int,
    selectedChatId: String?,
    onSelectFolder: (ChatFolder) -> Unit,
    onSearchQueryChange: (String) -> Unit,
    onOpenChat: (String) -> Unit,
    onCreateConversation: (String, ChatType, Int) -> Unit,
    onAddDirectPeer: (String, String, Int, String) -> Unit,
    onSendContactRequest: (String, String, Int, String) -> Unit,
    onAcceptContactRequest: (String) -> Unit,
    onDeclineContactRequest: (String) -> Unit,
    onDeleteContactRequest: (String) -> Unit,
    onOpenRequestsSheet: (Boolean) -> Unit,
    onOpenQrScanner: () -> Unit,
    onOpenMyQrCard: () -> Unit,
    modifier: Modifier = Modifier
) {
    var showNewDialog by remember { mutableStateOf(false) }
    var dialogInitialMode by remember { mutableIntStateOf(0) }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        floatingActionButton = {
            FloatingActionButton(
                onClick = {
                    dialogInitialMode = 0
                    showNewDialog = true
                },
                shape = RoundedCornerShape(16.dp),
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier.testTag("new_chat_fab")
            ) {
                Icon(Icons.Filled.Edit, contentDescription = "New encrypted chat or contact request")
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 14.dp)
        ) {
            Spacer(modifier = Modifier.height(6.dp))

            // Signal-inspired Header with Jami P2P circular local avatar & decentralized connection ring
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
                            .size(48.dp)
                            .clip(CircleShape)
                            .clickable(onClick = onOpenMyQrCard)
                            .testTag("header_node_avatar_button"),
                        contentAlignment = Alignment.Center
                    ) {
                        NodeAvatar(
                            title = identity?.displayName ?: "Aether",
                            accentHex = if (torParanoid) 0xFFA855F7 else 0xFF3B7BF6,
                            size = 38.dp,
                            isOnline = torParanoid && torState.isBootstrapped || p2pTelemetry.isListening
                        )
                    }
                    Column {
                        Text(
                            text = "Chats",
                            style = MaterialTheme.typography.headlineSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onBackground
                        )
                        val sub = when {
                            torParanoid && torState.isBootstrapped -> "Tor Onion v3 • SOCKS5 :${torState.socksPort}"
                            torParanoid -> "Tor Bootstrapping ${torState.bootstrapPercent}%"
                            p2pTelemetry.publicDhtNodesCount > 0 -> {
                                val rtt = if (p2pTelemetry.lastRttMs > 0) " • ${p2pTelemetry.lastRttMs}ms" else ""
                                "BEP-5 DHT (${p2pTelemetry.publicDhtNodesCount} nodes)$rtt"
                            }
                            else -> "P2P Port :${p2pTelemetry.listenPort} • Zero-Server"
                        }
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(if (torParanoid) TorViolet else JamiTeal)
                            )
                            Text(
                                text = sub,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }

                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(
                        onClick = { onOpenRequestsSheet(true) },
                        modifier = Modifier.testTag("contact_requests_button")
                    ) {
                        BadgedBox(
                            badge = {
                                if (pendingIncomingRequests.isNotEmpty()) {
                                    Badge(containerColor = CrimsonAlert) {
                                        Text(
                                            text = pendingIncomingRequests.size.toString(),
                                            color = Color.White
                                        )
                                    }
                                }
                            }
                        ) {
                            Icon(
                                Icons.Filled.Notifications,
                                contentDescription = "Contact Requests",
                                tint = if (pendingIncomingRequests.isNotEmpty()) JamiTeal else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    IconButton(
                        onClick = onOpenQrScanner,
                        modifier = Modifier.testTag("scan_qr_button")
                    ) {
                        Icon(
                            Icons.Filled.QrCodeScanner,
                            contentDescription = "Scan Peer QR Code",
                            tint = JamiTeal
                        )
                    }
                    IconButton(
                        onClick = onOpenMyQrCard,
                        modifier = Modifier.testTag("my_qr_button")
                    ) {
                        Icon(
                            Icons.Filled.QrCode2,
                            contentDescription = "My QR Contact Card",
                            tint = if (torParanoid) TorViolet else SignalCobaltBright
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            ServerlessDhtTelemetryBar(
                p2pTelemetry = p2pTelemetry,
                torParanoid = torParanoid,
                vpnConnected = vpnConnected,
                peerCount = peerCount
            )

            Spacer(modifier = Modifier.height(10.dp))

            // Signal-style Pill Search Bar
            OutlinedTextField(
                value = searchQuery,
                onValueChange = onSearchQueryChange,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("chat_search_input"),
                placeholder = { Text("Search") },
                leadingIcon = {
                    Icon(
                        Icons.Filled.Search,
                        contentDescription = "Search",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { onSearchQueryChange("") }) {
                            Icon(Icons.Filled.Close, contentDescription = "Clear search")
                        }
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(28.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedContainerColor = SignalSurfaceHigh,
                    unfocusedContainerColor = SignalSurfaceVariant,
                    focusedBorderColor = SignalCobaltBright.copy(alpha = 0.6f),
                    unfocusedBorderColor = Color.Transparent
                )
            )

            Spacer(modifier = Modifier.height(10.dp))

            // Folder Chips + Contact Requests shortcut chip
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (contactRequests.isNotEmpty() || pendingIncomingRequests.isNotEmpty()) {
                    FilterChip(
                        selected = pendingIncomingRequests.isNotEmpty(),
                        onClick = { onOpenRequestsSheet(true) },
                        label = {
                            Text(
                                if (pendingIncomingRequests.isNotEmpty()) {
                                    "Requests (${pendingIncomingRequests.size})"
                                } else {
                                    "Requests"
                                }
                            )
                        },
                        leadingIcon = {
                            Icon(Icons.Filled.PersonAdd, null, Modifier.size(15.dp))
                        },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = JamiTeal.copy(alpha = 0.18f),
                            selectedLabelColor = JamiTeal,
                            selectedLeadingIconColor = JamiTeal
                        ),
                        modifier = Modifier.testTag("requests_chip")
                    )
                }

                ChatFolder.entries.forEach { folder ->
                    val label = when (folder) {
                        ChatFolder.ALL -> "All"
                        ChatFolder.DIRECT -> "Direct"
                        ChatFolder.GROUPS -> "Groups"
                        ChatFolder.CHANNELS -> "Channels"
                        ChatFolder.VAULT -> "Vault"
                    }
                    FilterChip(
                        selected = selectedFolder == folder,
                        onClick = { onSelectFolder(folder) },
                        label = { Text(label) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                            selectedLabelColor = Color.White
                        ),
                        modifier = Modifier.testTag("folder_tab_${folder.name.lowercase()}")
                    )
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            if (chats.isEmpty() && pendingIncomingRequests.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(32.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Lock,
                            contentDescription = null,
                            tint = SignalCobaltBright,
                            modifier = Modifier.size(48.dp)
                        )
                        Text(
                            text = "No conversations yet",
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = "Scan a peer QR code, tap + to send a BEP-5 DHT contact request, or create an encrypted channel.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Button(
                            onClick = {
                                dialogInitialMode = 1
                                showNewDialog = true
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = SignalCobaltBright,
                                contentColor = Color.White
                            ),
                            modifier = Modifier.height(48.dp)
                        ) {
                            Icon(Icons.Filled.PersonAdd, null, Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Send Contact Request")
                        }
                    }
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    contentPadding = PaddingValues(bottom = 92.dp)
                ) {
                    if (pendingIncomingRequests.isNotEmpty()) {
                        items(
                            pendingIncomingRequests,
                            key = { "pending_req_${it.requestId}" }
                        ) { req ->
                            ContactRequestBannerCard(
                                request = req,
                                onAccept = { onAcceptContactRequest(req.requestId) },
                                onDecline = { onDeclineContactRequest(req.requestId) },
                                modifier = Modifier.padding(bottom = 6.dp)
                            )
                        }
                    }

                    items(chats, key = { it.chatId }) { chat ->
                        SignalChatRowItem(
                            chat = chat,
                            isSelected = chat.chatId == selectedChatId,
                            onClick = { onOpenChat(chat.chatId) }
                        )
                    }
                }
            }
        }
    }

    if (showNewDialog) {
        NewConversationDialog(
            initialMode = dialogInitialMode,
            onDismiss = { showNewDialog = false },
            onCreateConversation = { title, type, ttl ->
                showNewDialog = false
                onCreateConversation(title, type, ttl)
            },
            onSendContactRequest = { alias, host, port, nodeId ->
                showNewDialog = false
                onSendContactRequest(alias, host, port, nodeId)
            },
            onAddPeer = { name, ip, port, nodeId ->
                showNewDialog = false
                onAddDirectPeer(name, ip, port, nodeId)
            },
            onScanQrInstead = {
                showNewDialog = false
                onOpenQrScanner()
            }
        )
    }

    if (showRequestsSheet) {
        ContactRequestsModalSheet(
            requests = contactRequests,
            onDismiss = { onOpenRequestsSheet(false) },
            onAccept = { reqId ->
                onAcceptContactRequest(reqId)
                onOpenRequestsSheet(false)
            },
            onDecline = onDeclineContactRequest,
            onDelete = onDeleteContactRequest,
            onNewRequestClick = {
                onOpenRequestsSheet(false)
                dialogInitialMode = 1
                showNewDialog = true
            }
        )
    }
}

@Composable
private fun SignalChatRowItem(
    chat: ChatEntity,
    isSelected: Boolean,
    onClick: () -> Unit
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .clickable(onClick = onClick)
            .testTag("chat_item_${chat.chatId}"),
        color = if (isSelected) {
            SignalCobaltContainer.copy(alpha = 0.55f)
        } else {
            Color.Transparent
        },
        shape = RoundedCornerShape(16.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            NodeAvatar(
                title = chat.title,
                accentHex = chat.avatarColorHex,
                chatType = chat.type,
                size = 52.dp
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Text(
                        text = chat.title,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = if (chat.unreadCount > 0) FontWeight.Bold else FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    if (chat.selfDestructSeconds > 0) {
                        Icon(
                            Icons.Filled.Timer,
                            contentDescription = "Disappearing messages active",
                            tint = TorViolet,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                    if (chat.isPinned) {
                        Icon(
                            Icons.Filled.PushPin,
                            contentDescription = "Pinned",
                            tint = JamiTeal,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                }
                Spacer(modifier = Modifier.height(3.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.DoneAll,
                        contentDescription = null,
                        tint = JamiTeal,
                        modifier = Modifier.size(14.dp)
                    )
                    Text(
                        text = chat.lastMessagePreview,
                        style = MaterialTheme.typography.bodyMedium,
                        color = if (chat.unreadCount > 0) {
                            MaterialTheme.colorScheme.onSurface
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Spacer(modifier = Modifier.width(8.dp))
            Column(
                horizontalAlignment = Alignment.End,
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                Text(
                    text = formatRelativeTime(chat.lastMessageTime),
                    style = MaterialTheme.typography.labelSmall,
                    color = if (chat.unreadCount > 0) SignalCobaltBright else MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (chat.unreadCount > 0) {
                    Badge(containerColor = SignalCobaltBright) {
                        Text(
                            text = chat.unreadCount.toString(),
                            color = Color.White,
                            fontWeight = FontWeight.Bold
                        )
                    }
                } else {
                    Text(
                        text = "#${chat.blockHeight}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f)
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ContactRequestsModalSheet(
    requests: List<ContactRequestEntity>,
    onDismiss: () -> Unit,
    onAccept: (String) -> Unit,
    onDecline: (String) -> Unit,
    onDelete: (String) -> Unit,
    onNewRequestClick: () -> Unit
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = SignalSurface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text("Contact Requests", style = MaterialTheme.typography.titleLarge)
                    Text(
                        text = "Zero-server P2P & BEP-5 DHT invitations",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Button(
                    onClick = onNewRequestClick,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.height(48.dp)
                ) {
                    Icon(Icons.Filled.PersonAdd, null, Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Invite Peer")
                }
            }

            if (requests.isEmpty()) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = SignalSurfaceVariant,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text("No contact requests", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = "Send an invite using a peer's Node ID (resolved over Public BitTorrent DHT), IP, or .onion address.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    contentPadding = PaddingValues(bottom = 24.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    items(requests, key = { it.requestId }) { req ->
                        if (req.direction == ContactRequestDirection.INCOMING && req.status == ContactRequestStatus.PENDING) {
                            ContactRequestBannerCard(
                                request = req,
                                onAccept = { onAccept(req.requestId) },
                                onDecline = { onDecline(req.requestId) }
                            )
                        } else {
                            Surface(
                                shape = RoundedCornerShape(16.dp),
                                color = SignalSurfaceVariant,
                                border = BorderStroke(1.dp, SignalOutline.copy(alpha = 0.5f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    NodeAvatar(
                                        title = req.displayName,
                                        accentHex = 0xFF00D09C,
                                        size = 42.dp,
                                        isOnline = req.status == ContactRequestStatus.ACCEPTED
                                    )
                                    Spacer(Modifier.width(12.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(req.displayName, style = MaterialTheme.typography.titleSmall)
                                        Text(
                                            text = "${req.direction.name} • ${req.peerNodeId.take(12)}...",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    val statusColor = when (req.status) {
                                        ContactRequestStatus.ACCEPTED -> JamiTeal
                                        ContactRequestStatus.DECLINED -> CrimsonAlert
                                        ContactRequestStatus.PENDING -> QuantumCyan
                                    }
                                    StatusPill(label = req.status.name, color = statusColor)
                                    IconButton(onClick = { onDelete(req.requestId) }) {
                                        Icon(
                                            Icons.Filled.DeleteOutline,
                                            contentDescription = "Remove request",
                                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
        }
    }
}

@Composable
private fun NewConversationDialog(
    initialMode: Int = 0,
    onDismiss: () -> Unit,
    onCreateConversation: (String, ChatType, Int) -> Unit,
    onSendContactRequest: (String, String, Int, String) -> Unit,
    onAddPeer: (String, String, Int, String) -> Unit,
    onScanQrInstead: () -> Unit
) {
    // 0 = Channel/Group, 1 = Send Contact Request, 2 = Direct Connect
    var mode by remember { mutableIntStateOf(initialMode) }
    var title by remember { mutableStateOf("") }
    var selectedType by remember { mutableStateOf(ChatType.CHANNEL) }
    var ttlSeconds by remember { mutableIntStateOf(30) }

    var peerHost by remember { mutableStateOf("") }
    var peerPort by remember { mutableStateOf("42420") }
    var peerNodeId by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = when (mode) {
                    0 -> "New Encrypted Space"
                    1 -> "Send Contact Request"
                    else -> "Direct Peer Pair"
                },
                style = MaterialTheme.typography.titleLarge
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = onScanQrInstead,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Icon(Icons.Filled.QrCodeScanner, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Scan Peer QR Code (Normal / Paranoid)")
                }

                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilterChip(
                        selected = mode == 1,
                        onClick = { mode = 1 },
                        label = { Text("Request (DHT)") },
                        leadingIcon = { Icon(Icons.Filled.PersonAdd, null, Modifier.size(16.dp)) }
                    )
                    FilterChip(
                        selected = mode == 0,
                        onClick = { mode = 0 },
                        label = { Text("Channel / Group") },
                        leadingIcon = { Icon(Icons.Filled.Campaign, null, Modifier.size(16.dp)) }
                    )
                    FilterChip(
                        selected = mode == 2,
                        onClick = { mode = 2 },
                        label = { Text("Direct Pair") },
                        leadingIcon = { Icon(Icons.Filled.Check, null, Modifier.size(16.dp)) }
                    )
                }

                if (mode == 0) {
                    OutlinedTextField(
                        value = title,
                        onValueChange = { title = it },
                        label = { Text("Name") },
                        placeholder = { Text("e.g. Mesh Dev Broadcast") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf(
                            ChatType.CHANNEL to "Channel",
                            ChatType.GROUP to "Group",
                            ChatType.SECRET to "Secret Chat"
                        ).forEach { (type, label) ->
                            FilterChip(
                                selected = selectedType == type,
                                onClick = { selectedType = type },
                                label = { Text(label) }
                            )
                        }
                    }
                    if (selectedType == ChatType.SECRET) {
                        Text(
                            text = "Disappearing timer: ${ttlSeconds}s",
                            style = MaterialTheme.typography.labelMedium,
                            color = TorViolet
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(15, 30, 300).forEach { sec ->
                                FilterChip(
                                    selected = ttlSeconds == sec,
                                    onClick = { ttlSeconds = sec },
                                    label = { Text("${sec}s") }
                                )
                            }
                        }
                    }
                } else {
                    OutlinedTextField(
                        value = title,
                        onValueChange = { title = it },
                        label = { Text("Peer Alias") },
                        placeholder = { Text("Alice Node") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = peerNodeId,
                        onValueChange = { peerNodeId = it },
                        label = {
                            Text(if (mode == 1) "Peer Node ID (Resolves via BEP-5 DHT)" else "Peer Node ID (Optional)")
                        },
                        placeholder = { Text("40-char Node ID hex") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = peerHost,
                            onValueChange = { peerHost = it },
                            label = { Text(if (mode == 1) "IP / .onion (Optional)" else "IP or .onion Host") },
                            placeholder = { Text("192.168.1.42 or .onion") },
                            singleLine = true,
                            modifier = Modifier.weight(1.4f)
                        )
                        OutlinedTextField(
                            value = peerPort,
                            onValueChange = { peerPort = it.filter { ch -> ch.isDigit() } },
                            label = { Text("Port") },
                            singleLine = true,
                            modifier = Modifier.weight(0.8f)
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val portNum = peerPort.toIntOrNull() ?: 42420
                    when (mode) {
                        0 -> onCreateConversation(
                            title,
                            selectedType,
                            if (selectedType == ChatType.SECRET) ttlSeconds else 0
                        )
                        1 -> onSendContactRequest(title, peerHost, portNum, peerNodeId)
                        else -> onAddPeer(title, peerHost, portNum, peerNodeId)
                    }
                },
                modifier = Modifier.testTag("confirm_new_chat_button")
            ) {
                Text(
                    when (mode) {
                        0 -> "Create"
                        1 -> "Send Request"
                        else -> "Connect"
                    }
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

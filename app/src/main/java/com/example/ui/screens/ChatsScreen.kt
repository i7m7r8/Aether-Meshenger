package com.example.ui.screens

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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Campaign
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.ChatEntity
import com.example.data.local.ChatFolder
import com.example.data.local.ChatType
import com.example.data.local.LocalIdentityEntity
import com.example.p2p.P2pEngineTelemetry
import com.example.tor.TorDaemonState
import com.example.ui.components.NodeAvatar
import com.example.ui.components.SecurityTelemetryStrip
import com.example.ui.components.StatusPill
import com.example.ui.components.formatRelativeTime
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.ObsidianSurfaceVariant
import com.example.ui.theme.QuantumCyan
import com.example.ui.theme.TorViolet

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatsScreen(
    chats: List<ChatEntity>,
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
    onOpenQrScanner: () -> Unit,
    onOpenMyQrCard: () -> Unit,
    modifier: Modifier = Modifier
) {
    var showNewDialog by remember { mutableStateOf(false) }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        floatingActionButton = {
            FloatingActionButton(
                onClick = { showNewDialog = true },
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier.testTag("new_chat_fab")
            ) {
                Icon(Icons.Filled.Add, contentDescription = "New chat or channel")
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

            // Header with QR Contact Card & Live QR Scanner buttons
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "AetherMesh",
                        style = MaterialTheme.typography.headlineMedium,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                    Text(
                        text = identity?.let { "Node ${it.nodeId.take(12)} • Port ${p2pTelemetry.listenPort}" }
                            ?: "Initializing Quantum Identity...",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(
                        onClick = onOpenMyQrCard,
                        modifier = Modifier.testTag("my_qr_button")
                    ) {
                        Icon(
                            Icons.Filled.QrCode2,
                            contentDescription = "My QR Contact Card",
                            tint = if (torParanoid) TorViolet else QuantumCyan
                        )
                    }
                    IconButton(
                        onClick = onOpenQrScanner,
                        modifier = Modifier.testTag("scan_qr_button")
                    ) {
                        Icon(
                            Icons.Filled.QrCodeScanner,
                            contentDescription = "Scan Peer QR Code",
                            tint = MeshEmerald
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            SecurityTelemetryStrip(
                torParanoid = torParanoid,
                vpnConnected = vpnConnected,
                peerCount = peerCount
            )

            if (torState.isStarting || torState.isRunning) {
                Spacer(modifier = Modifier.height(6.dp))
                StatusPill(
                    label = if (torState.isBootstrapped) {
                        "TOR PRELOADED • 100% (SOCKS5 :${torState.socksPort})"
                    } else {
                        "TOR PRELOADING • ${torState.bootstrapPercent}%"
                    },
                    color = if (torState.isBootstrapped) TorViolet else QuantumCyan
                )
            }

            Spacer(modifier = Modifier.height(10.dp))

            // Search Bar
            OutlinedTextField(
                value = searchQuery,
                onValueChange = onSearchQueryChange,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("chat_search_input"),
                placeholder = { Text("Search encrypted chats, channels, blocks...") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = "Search") },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { onSearchQueryChange("") }) {
                            Icon(Icons.Filled.Close, contentDescription = "Clear search")
                        }
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(16.dp)
            )

            Spacer(modifier = Modifier.height(10.dp))

            // Telegram-style Folder Tabs
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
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
                            selectedLabelColor = MaterialTheme.colorScheme.primary
                        ),
                        modifier = Modifier.testTag("folder_tab_${folder.name.lowercase()}")
                    )
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            if (chats.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(32.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Lock,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(48.dp)
                        )
                        Text(
                            text = "No conversations in this folder",
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = "Scan a peer QR code or tap + to start an encrypted channel.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    contentPadding = PaddingValues(bottom = 88.dp)
                ) {
                    items(chats, key = { it.chatId }) { chat ->
                        ChatRowItem(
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
            onDismiss = { showNewDialog = false },
            onCreateConversation = { title, type, ttl ->
                showNewDialog = false
                onCreateConversation(title, type, ttl)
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
}

@Composable
private fun ChatRowItem(
    chat: ChatEntity,
    isSelected: Boolean,
    onClick: () -> Unit
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .clickable(onClick = onClick)
            .testTag("chat_item_${chat.chatId}"),
        color = if (isSelected) {
            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
        } else {
            ObsidianSurfaceVariant.copy(alpha = 0.65f)
        },
        border = androidx.compose.foundation.BorderStroke(
            width = 1.dp,
            color = if (isSelected) MaterialTheme.colorScheme.primary else ObsidianOutline.copy(alpha = 0.5f)
        ),
        shape = RoundedCornerShape(18.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            NodeAvatar(
                title = chat.title,
                accentHex = chat.avatarColorHex,
                chatType = chat.type,
                size = 50.dp
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = chat.title,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    if (chat.selfDestructSeconds > 0) {
                        Icon(
                            Icons.Filled.Timer,
                            contentDescription = "Self-destruct active",
                            tint = TorViolet,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                    if (chat.isPinned) {
                        Icon(
                            Icons.Filled.PushPin,
                            contentDescription = "Pinned",
                            tint = MeshEmerald,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                }
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = chat.lastMessagePreview,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(4.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = "Blk #${chat.blockHeight}",
                        style = MaterialTheme.typography.labelSmall,
                        color = QuantumCyan
                    )
                    Text(
                        text = "• ${chat.type.name}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Column(
                horizontalAlignment = Alignment.End,
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = formatRelativeTime(chat.lastMessageTime),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (chat.unreadCount > 0) {
                    Badge(containerColor = MaterialTheme.colorScheme.primary) {
                        Text(
                            text = chat.unreadCount.toString(),
                            color = MaterialTheme.colorScheme.onPrimary
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun NewConversationDialog(
    onDismiss: () -> Unit,
    onCreateConversation: (String, ChatType, Int) -> Unit,
    onAddPeer: (String, String, Int, String) -> Unit,
    onScanQrInstead: () -> Unit
) {
    var mode by remember { mutableIntStateOf(0) }
    var title by remember { mutableStateOf("") }
    var selectedType by remember { mutableStateOf(ChatType.CHANNEL) }
    var ttlSeconds by remember { mutableIntStateOf(30) }

    var peerIp by remember { mutableStateOf("") }
    var peerPort by remember { mutableStateOf("42420") }
    var peerNodeId by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = if (mode == 0) "Create Serverless Space" else "Connect P2P Peer",
                style = MaterialTheme.typography.titleLarge
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = onScanQrInstead,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Filled.QrCodeScanner, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Scan Peer QR Code (Normal / Paranoid)")
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = mode == 0,
                        onClick = { mode = 0 },
                        label = { Text("Channel / Group") },
                        leadingIcon = { Icon(Icons.Filled.Campaign, null, Modifier.size(16.dp)) }
                    )
                    FilterChip(
                        selected = mode == 1,
                        onClick = { mode = 1 },
                        label = { Text("Peer IP / Onion") },
                        leadingIcon = { Icon(Icons.Filled.PersonAdd, null, Modifier.size(16.dp)) }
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
                            text = "Auto-destruct timer: ${ttlSeconds}s",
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
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = peerIp,
                            onValueChange = { peerIp = it },
                            label = { Text("IP or .onion Host") },
                            placeholder = { Text("192.168.1.42 or xyz.onion") },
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
                    OutlinedTextField(
                        value = peerNodeId,
                        onValueChange = { peerNodeId = it },
                        label = { Text("Peer Node ID (Optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    if (mode == 0) {
                        onCreateConversation(
                            title,
                            selectedType,
                            if (selectedType == ChatType.SECRET) ttlSeconds else 0
                        )
                    } else {
                        onAddPeer(
                            title,
                            peerIp,
                            peerPort.toIntOrNull() ?: 42420,
                            peerNodeId
                        )
                    }
                },
                modifier = Modifier.testTag("confirm_new_chat_button")
            ) {
                Text(if (mode == 0) "Create" else "Connect")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

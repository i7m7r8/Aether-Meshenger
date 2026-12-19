package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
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
import androidx.compose.material.icons.filled.Archive
import androidx.compose.material.icons.filled.Campaign
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.Poll
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.NotificationsOff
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
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.FloatingActionButton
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
import androidx.compose.material3.Checkbox
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.ChatEntity
import com.example.data.local.ChatFolder
import com.example.data.local.ChatType
import com.example.data.local.ContactRequestDirection
import com.example.data.local.ContactRequestEntity
import com.example.data.local.ContactRequestStatus
import com.example.data.local.LocalIdentityEntity
import com.example.data.local.MessageEntity
import com.example.data.local.PeerEntity
import com.example.p2p.PresencePolicy
import com.example.ui.components.rememberNowMs
import com.example.p2p.P2pEngineTelemetry
import com.example.tor.TorDaemonState
import com.example.ui.components.ContactRequestBannerCard
import com.example.ui.components.NodeAvatar
import com.example.ui.components.TypingDots
import com.example.ui.components.StatusPill
import com.example.ui.components.formatRelativeTime
import com.example.ui.theme.JetBrainsMonoFontFamily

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
    peers: List<PeerEntity> = emptyList(),
    selectedChatId: String?,
    onSelectFolder: (ChatFolder) -> Unit,
    onSearchQueryChange: (String) -> Unit,
    onOpenChat: (String) -> Unit,
    onCreateConversation: (String, ChatType, Int, List<String>) -> Unit,
    onAddDirectPeer: (String, String, Int, String) -> Unit,
    onSendContactRequest: (String, String, Int, String) -> Unit,
    onAcceptContactRequest: (String) -> Unit,
    onDeclineContactRequest: (String) -> Unit,
    onDeleteContactRequest: (String) -> Unit,
    onOpenRequestsSheet: (Boolean) -> Unit,
    onOpenQrScanner: () -> Unit,
    onOpenMyQrCard: () -> Unit,
    modifier: Modifier = Modifier,
    typingChatIds: Set<String> = emptySet(),
    typingNamesByChat: Map<String, List<String>> = emptyMap(),
    showArchived: Boolean = false,
    onSetShowArchived: (Boolean) -> Unit = {},
    messageSearchResults: List<MessageEntity> = emptyList(),
    peerSearchResults: List<PeerEntity> = emptyList(),
    onChatPin: (ChatEntity, Boolean) -> Unit = { _, _ -> },
    onChatMute: (ChatEntity, Boolean) -> Unit = { _, _ -> },
    onChatArchive: (ChatEntity, Boolean) -> Unit = { _, _ -> },
    onChatDelete: (ChatEntity) -> Unit = {},
    onChatLeave: (ChatEntity) -> Unit = {},
    onChatBlock: (ChatEntity, Boolean) -> Unit = { _, _ -> },
    onChatNotifications: (ChatEntity, Boolean) -> Unit = { _, _ -> },
    onChatFolder: (ChatEntity, String) -> Unit = { _, _ -> }
) {
    var longPressChat by rememberSaveable { mutableStateOf<String?>(null) }
    val scheme = MaterialTheme.colorScheme
    val nowMs = rememberNowMs()
    var showNewDialog by rememberSaveable { mutableStateOf(false) }
    var dialogInitialMode by rememberSaveable { mutableIntStateOf(0) }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = scheme.background,
        floatingActionButton = {
            FloatingActionButton(
                onClick = {
                    dialogInitialMode = 0
                    showNewDialog = true
                },
                shape = RoundedCornerShape(16.dp),
                containerColor = scheme.primary,
                contentColor = scheme.onPrimary,
                modifier = Modifier.testTag("new_chat_fab")
            ) {
                Icon(Icons.Filled.Edit, contentDescription = stringResource(R.string.chats_new_chat))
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

            // Signal-style header: own avatar, title, one honest status line.
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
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
                        title = identity?.displayName ?: stringResource(R.string.account_default_name),
                        accentHex = 0L,
                        size = 40.dp,
                        isOnline = p2pTelemetry.isListening || (torParanoid && torState.isBootstrapped)
                    )
                }
                Spacer(modifier = Modifier.width(4.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.chats_title),
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                        color = scheme.onBackground
                    )
                    val connected = p2pTelemetry.isListening || torState.isBootstrapped
                    val statusText = when {
                        torParanoid && torState.isBootstrapped ->
                            stringResource(R.string.chats_status_tor_connected)
                        torParanoid ->
                            stringResource(R.string.chats_status_tor_connecting, torState.bootstrapPercent)
                        p2pTelemetry.isListening && peerCount > 0 ->
                            stringResource(R.string.chats_status_connected_peers, peerCount)
                        p2pTelemetry.isListening ->
                            stringResource(R.string.chats_status_connected)
                        else -> stringResource(R.string.chats_status_offline)
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(
                                    when {
                                        torParanoid && torState.isBootstrapped -> scheme.tertiary
                                        connected -> scheme.secondary
                                        else -> scheme.outline
                                    }
                                )
                        )
                        Text(
                            text = statusText,
                            style = MaterialTheme.typography.bodySmall,
                            color = scheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                IconButton(
                    onClick = { onOpenRequestsSheet(true) },
                    modifier = Modifier.testTag("contact_requests_button")
                ) {
                    BadgedBox(
                        badge = {
                            if (pendingIncomingRequests.isNotEmpty()) {
                                Badge(containerColor = scheme.error, contentColor = scheme.onError) {
                                    Text(pendingIncomingRequests.size.toString())
                                }
                            }
                        }
                    ) {
                        Icon(
                            Icons.Filled.Notifications,
                            contentDescription = stringResource(R.string.chats_contact_requests),
                            tint = scheme.onSurfaceVariant
                        )
                    }
                }
                IconButton(
                    onClick = onOpenQrScanner,
                    modifier = Modifier.testTag("scan_qr_button")
                ) {
                    Icon(
                        Icons.Filled.QrCodeScanner,
                        contentDescription = stringResource(R.string.chats_scan_qr),
                        tint = scheme.onSurfaceVariant
                    )
                }
                IconButton(
                    onClick = onOpenMyQrCard,
                    modifier = Modifier.testTag("my_qr_button")
                ) {
                    Icon(
                        Icons.Filled.QrCode2,
                        contentDescription = stringResource(R.string.chats_my_qr),
                        tint = scheme.onSurfaceVariant
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            // Signal-style search pill.
            OutlinedTextField(
                value = searchQuery,
                onValueChange = onSearchQueryChange,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("chat_search_input"),
                placeholder = { Text(stringResource(R.string.chats_search_placeholder)) },
                leadingIcon = {
                    Icon(
                        Icons.Filled.Search,
                        contentDescription = stringResource(R.string.action_search),
                        tint = scheme.onSurfaceVariant
                    )
                },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { onSearchQueryChange("") }) {
                            Icon(
                                Icons.Filled.Close,
                                contentDescription = stringResource(R.string.action_clear_search)
                            )
                        }
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(28.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedContainerColor = scheme.surfaceContainerHigh,
                    unfocusedContainerColor = scheme.surfaceContainerHigh,
                    focusedBorderColor = Color.Transparent,
                    unfocusedBorderColor = Color.Transparent
                )
            )

            Spacer(modifier = Modifier.height(10.dp))

            // Folder chips.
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
                                    stringResource(R.string.chats_requests_with_count, pendingIncomingRequests.size)
                                } else {
                                    stringResource(R.string.chats_requests)
                                }
                            )
                        },
                        leadingIcon = {
                            Icon(Icons.Filled.PersonAdd, null, Modifier.size(15.dp))
                        },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = scheme.secondaryContainer,
                            selectedLabelColor = scheme.onSecondaryContainer,
                            selectedLeadingIconColor = scheme.onSecondaryContainer
                        ),
                        modifier = Modifier.testTag("requests_chip")
                    )
                }

                ChatFolder.entries.forEach { folder ->
                    val labelRes = when (folder) {
                        ChatFolder.ALL -> R.string.chats_folder_all
                        ChatFolder.DIRECT -> R.string.chats_folder_direct
                        ChatFolder.GROUPS -> R.string.chats_folder_groups
                        ChatFolder.CHANNELS -> R.string.chats_folder_channels
                        ChatFolder.VAULT -> R.string.chats_folder_vault
                    }
                    FilterChip(
                        selected = selectedFolder == folder,
                        onClick = { onSelectFolder(folder) },
                        label = { Text(stringResource(labelRes)) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = scheme.primaryContainer,
                            selectedLabelColor = scheme.onPrimaryContainer
                        ),
                        modifier = Modifier.testTag("folder_tab_${folder.name.lowercase()}")
                    )
                }

                FilterChip(
                    selected = showArchived,
                    onClick = { onSetShowArchived(!showArchived) },
                    label = { Text(stringResource(R.string.chats_archived)) },
                    leadingIcon = {
                        Icon(Icons.Filled.Archive, null, Modifier.size(15.dp))
                    },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = scheme.primaryContainer,
                        selectedLabelColor = scheme.onPrimaryContainer,
                        selectedLeadingIconColor = scheme.onPrimaryContainer
                    ),
                    modifier = Modifier.testTag("archived_chip")
                )
            }

            Spacer(modifier = Modifier.height(6.dp))

            if (chats.isEmpty() && pendingIncomingRequests.isEmpty() &&
                messageSearchResults.isEmpty() && peerSearchResults.isEmpty()
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 24.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        NodeAvatar(
                            title = identity?.displayName ?: stringResource(R.string.account_default_name),
                            accentHex = 0L,
                            size = 72.dp
                        )
                        Text(
                            text = stringResource(R.string.chats_empty_title),
                            style = MaterialTheme.typography.titleMedium,
                            textAlign = TextAlign.Center
                        )
                        Text(
                            text = stringResource(R.string.chats_empty_body),
                            style = MaterialTheme.typography.bodyMedium,
                            color = scheme.onSurfaceVariant,
                            textAlign = TextAlign.Center
                        )
                        identity?.nodeId?.takeIf { it.isNotBlank() }?.let { nodeId ->
                            Text(
                                text = stringResource(R.string.chats_empty_your_id, nodeId.take(16)),
                                style = MaterialTheme.typography.bodySmall.copy(
                                    fontFamily = JetBrainsMonoFontFamily
                                ),
                                color = scheme.onSurfaceVariant,
                                textAlign = TextAlign.Center
                            )
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        Button(
                            onClick = {
                                dialogInitialMode = 1
                                showNewDialog = true
                            },
                            modifier = Modifier.height(48.dp)
                        ) {
                            Icon(Icons.Filled.PersonAdd, null, Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(stringResource(R.string.chats_send_contact_request))
                        }
                        OutlinedButton(
                            onClick = onOpenQrScanner,
                            modifier = Modifier.height(48.dp)
                        ) {
                            Icon(Icons.Filled.QrCodeScanner, null, Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(stringResource(R.string.chats_scan_qr))
                        }
                    }
                }
            } else {
                LazyColumn(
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
                                modifier = Modifier.padding(vertical = 4.dp)
                            )
                        }
                    }

                    if (searchQuery.isNotBlank() && peerSearchResults.isNotEmpty()) {
                        item(key = "search_peers_header") {
                            Text(
                                stringResource(R.string.search_peers_section),
                                style = MaterialTheme.typography.titleSmall,
                                modifier = Modifier.padding(vertical = 6.dp)
                            )
                        }
                        items(peerSearchResults, key = { "peer_${it.nodeId}" }) { peer ->
                            Surface(
                                modifier = Modifier.fillMaxWidth()
                                    .clickable {
                                        chats.firstOrNull { it.peerNodeId == peer.nodeId }
                                            ?.let { onOpenChat(it.chatId) }
                                    }
                                    .padding(vertical = 8.dp),
                                color = Color.Transparent
                            ) {
                                Text(
                                    if (peer.username.isNotBlank()) {
                                        "${peer.displayName} @${peer.username}"
                                    } else {
                                        peer.displayName
                                    },
                                    style = MaterialTheme.typography.bodyMedium
                                )
                            }
                        }
                    }
                    items(chats, key = { it.chatId }) { chat ->
                        ChatRowItem(
                            chat = chat,
                            peerOnline = chat.peerNodeId?.let { nodeId ->
                                peers.firstOrNull { it.nodeId == nodeId }?.let { peer ->
                                    PresencePolicy.isOnline(peer.lastSeenAt, nowMs)
                                }
                            } ?: false,
                            isSelected = chat.chatId == selectedChatId,
                            isTyping = chat.chatId in typingChatIds,
                            typingNames = typingNamesByChat[chat.chatId].orEmpty(),
                            onClick = { onOpenChat(chat.chatId) },
                            onLongClick = { longPressChat = chat.chatId }
                        )
                    }
                    if (searchQuery.isNotBlank() && messageSearchResults.isNotEmpty()) {
                        item(key = "search_messages_header") {
                            Text(
                                stringResource(R.string.search_messages_section),
                                style = MaterialTheme.typography.titleSmall,
                                modifier = Modifier.padding(vertical = 6.dp)
                            )
                        }
                        items(messageSearchResults, key = { "msg_${it.messageId}" }) { msg ->
                            Surface(
                                modifier = Modifier.fillMaxWidth()
                                    .clickable { onOpenChat(msg.chatId) }
                                    .padding(vertical = 8.dp),
                                color = Color.Transparent
                            ) {
                                Column {
                                    Text(
                                        chats.firstOrNull { it.chatId == msg.chatId }
                                            ?.title ?: msg.senderName,
                                        style = MaterialTheme.typography.titleSmall
                                    )
                                    Text(
                                        msg.content,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = scheme.onSurfaceVariant,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showNewDialog) {
        NewConversationDialog(
            initialMode = dialogInitialMode,
            peers = peers,
            onDismiss = { showNewDialog = false },
            onCreateConversation = { title, type, ttl, members ->
                showNewDialog = false
                onCreateConversation(title, type, ttl, members)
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

    longPressChat?.let { chatId ->
        val chat = chats.firstOrNull { it.chatId == chatId }
        if (chat != null) {
            ChatActionsSheet(
                chat = chat,
                peerBlocked = peers.firstOrNull { it.nodeId == chat.peerNodeId }
                    ?.blocked == true,
                onDismiss = { longPressChat = null },
                onPin = { onChatPin(chat, !chat.isPinned); longPressChat = null },
                onMute = {
                    onChatMute(chat, chat.mutedUntilMs <= System.currentTimeMillis())
                    longPressChat = null
                },
                onArchive = { onChatArchive(chat, !chat.archived); longPressChat = null },
                onDelete = { onChatDelete(chat); longPressChat = null },
                onLeave = { onChatLeave(chat); longPressChat = null },
                onBlock = { blocked -> onChatBlock(chat, blocked); longPressChat = null },
                onNotifications = {
                    onChatNotifications(chat, !chat.notificationsEnabled)
                    longPressChat = null
                },
                onFolder = { folder -> onChatFolder(chat, folder); longPressChat = null }
            )
        } else {
            longPressChat = null
        }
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

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ChatRowItem(
    chat: ChatEntity,
    peerOnline: Boolean,
    isSelected: Boolean,
    isTyping: Boolean = false,
    typingNames: List<String> = emptyList(),
    onClick: () -> Unit,
    onLongClick: () -> Unit = {}
) {
    val scheme = MaterialTheme.colorScheme
    val unreadDescription = if (chat.unreadCount > 0) {
        stringResource(R.string.chats_unread_count, chat.unreadCount)
    } else {
        null
    }
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .combinedClickable(onClick = onClick, onLongClick = onLongClick)
            .testTag("chat_item_${chat.chatId}")
            .then(
                if (unreadDescription != null) {
                    Modifier.semantics { contentDescription = "${chat.title}, $unreadDescription" }
                } else {
                    Modifier
                }
            ),
        color = if (isSelected) scheme.surfaceContainerHigh else Color.Transparent,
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
                size = 56.dp,
                isOnline = peerOnline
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
                    if (chat.isMuted) {
                        Icon(
                            Icons.Filled.NotificationsOff,
                            contentDescription = stringResource(R.string.common_muted),
                            tint = scheme.onSurfaceVariant,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                    if (chat.selfDestructSeconds > 0) {
                        Icon(
                            Icons.Filled.Timer,
                            contentDescription = stringResource(R.string.common_disappearing_messages),
                            tint = scheme.tertiary,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                    if (chat.isPinned) {
                        Icon(
                            Icons.Filled.PushPin,
                            contentDescription = stringResource(R.string.common_pinned),
                            tint = scheme.onSurfaceVariant,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                }
                Spacer(modifier = Modifier.height(2.dp))
                // ChatEntity carries no last-message sender/delivery state, so
                // no delivery tick or group sender prefix is shown rather
                // than a fake one. Media previews written by the repository
                // ("Photo"/"Video"/"Voice message"/"Poll: …") get a glyph
                // and a localized label here.
                if (isTyping) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        TypingDots(color = scheme.primary)
                        Text(
                            text = if (typingNames.size == 1) {
                                stringResource(
                                    R.string.typing_indicator_named, typingNames.first()
                                )
                            } else {
                                stringResource(R.string.typing_indicator)
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = scheme.primary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                } else {
                    val preview = chat.lastMessagePreview
                    val mediaGlyph = when {
                        chat.draft.isNotBlank() -> null
                        preview == "Photo" -> Icons.Filled.Image
                        preview == "Video" -> Icons.Filled.Videocam
                        preview == "Voice message" -> Icons.Filled.Mic
                        preview.startsWith("Poll: ") -> Icons.Filled.Poll
                        else -> null
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        if (mediaGlyph != null) {
                            Icon(
                                mediaGlyph,
                                contentDescription = null,
                                tint = scheme.onSurfaceVariant,
                                modifier = Modifier.size(16.dp)
                            )
                        }
                        Text(
                            text = when {
                                chat.draft.isNotBlank() ->
                                    stringResource(R.string.chat_draft_prefix, chat.draft)
                                preview == "Photo" -> stringResource(R.string.chat_photo)
                                preview == "Video" -> stringResource(R.string.chat_video)
                                preview == "Voice message" ->
                                    stringResource(R.string.chat_voice_note)
                                preview.startsWith("Poll: ") -> stringResource(
                                    R.string.preview_poll, preview.removePrefix("Poll: ")
                                )
                                else -> preview
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = if (chat.unreadCount > 0) {
                                FontWeight.SemiBold
                            } else {
                                FontWeight.Normal
                            },
                            color = if (chat.unreadCount > 0) {
                                scheme.onSurface
                            } else {
                                scheme.onSurfaceVariant
                            },
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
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
                    color = if (chat.unreadCount > 0) scheme.primary else scheme.onSurfaceVariant
                )
                if (chat.unreadCount > 0) {
                    Badge(
                        containerColor = if (chat.isMuted) scheme.surfaceContainerHighest else scheme.primary,
                        contentColor = if (chat.isMuted) scheme.onSurfaceVariant else scheme.onPrimary
                    ) {
                        Text(
                            text = chat.unreadCount.toString(),
                            fontWeight = FontWeight.Bold
                        )
                    }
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
    val scheme = MaterialTheme.colorScheme
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = scheme.surfaceContainerLow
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
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        stringResource(R.string.requests_sheet_title),
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = stringResource(R.string.requests_sheet_subtitle),
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.onSurfaceVariant
                    )
                }
                Spacer(Modifier.width(12.dp))
                Button(
                    onClick = onNewRequestClick,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.height(48.dp)
                ) {
                    Icon(Icons.Filled.PersonAdd, null, Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.requests_invite_peer))
                }
            }

            if (requests.isEmpty()) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = scheme.surfaceContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            stringResource(R.string.requests_empty_title),
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            text = stringResource(R.string.requests_empty_body),
                            style = MaterialTheme.typography.bodySmall,
                            color = scheme.onSurfaceVariant,
                            textAlign = TextAlign.Center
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
                        if (req.direction == ContactRequestDirection.INCOMING &&
                            req.status == ContactRequestStatus.PENDING
                        ) {
                            ContactRequestBannerCard(
                                request = req,
                                onAccept = { onAccept(req.requestId) },
                                onDecline = { onDecline(req.requestId) }
                            )
                        } else {
                            Surface(
                                shape = RoundedCornerShape(16.dp),
                                color = scheme.surfaceContainer,
                                border = BorderStroke(1.dp, scheme.outlineVariant),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    NodeAvatar(
                                        title = req.displayName,
                                        accentHex = 0L,
                                        size = 44.dp
                                    )
                                    Spacer(Modifier.width(12.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(req.displayName, style = MaterialTheme.typography.titleSmall)
                                        val directionRes = when (req.direction) {
                                            ContactRequestDirection.INCOMING -> R.string.request_direction_incoming
                                            ContactRequestDirection.OUTGOING -> R.string.request_direction_outgoing
                                        }
                                        Text(
                                            text = "${stringResource(directionRes)} · ${req.peerNodeId.take(12)}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = scheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    val (statusRes, statusColor) = when (req.status) {
                                        ContactRequestStatus.ACCEPTED ->
                                            R.string.request_status_accepted to scheme.secondary
                                        ContactRequestStatus.DECLINED ->
                                            R.string.request_status_declined to scheme.error
                                        ContactRequestStatus.PENDING ->
                                            R.string.request_status_pending to scheme.primary
                                    }
                                    StatusPill(label = stringResource(statusRes), color = statusColor)
                                    IconButton(onClick = { onDelete(req.requestId) }) {
                                        Icon(
                                            Icons.Filled.DeleteOutline,
                                            contentDescription = stringResource(R.string.request_remove),
                                            tint = scheme.onSurfaceVariant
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
    peers: List<PeerEntity> = emptyList(),
    onDismiss: () -> Unit,
    onCreateConversation: (String, ChatType, Int, List<String>) -> Unit,
    onSendContactRequest: (String, String, Int, String) -> Unit,
    onAddPeer: (String, String, Int, String) -> Unit,
    onScanQrInstead: () -> Unit
) {
    // 0 = Group/Channel, 1 = Send contact request, 2 = Connect directly
    var mode by rememberSaveable(initialMode) { mutableIntStateOf(initialMode) }
    var title by rememberSaveable { mutableStateOf("") }
    var selectedTypeName by rememberSaveable { mutableStateOf(ChatType.CHANNEL.name) }
    val selectedType = ChatType.valueOf(selectedTypeName)
    var ttlSeconds by rememberSaveable { mutableIntStateOf(30) }

    var selectedMembers by rememberSaveable { mutableStateOf<List<String>>(emptyList()) }
    var peerHost by rememberSaveable { mutableStateOf("") }
    var peerPort by rememberSaveable { mutableStateOf("42420") }
    var peerNodeId by rememberSaveable { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = stringResource(
                    when (mode) {
                        0 -> R.string.new_space_title
                        1 -> R.string.new_request_title
                        else -> R.string.new_direct_title
                    }
                ),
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
                    Text(stringResource(R.string.new_scan_qr_instead))
                }

                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilterChip(
                        selected = mode == 1,
                        onClick = { mode = 1 },
                        label = { Text(stringResource(R.string.new_mode_request)) },
                        leadingIcon = { Icon(Icons.Filled.PersonAdd, null, Modifier.size(16.dp)) }
                    )
                    FilterChip(
                        selected = mode == 0,
                        onClick = { mode = 0 },
                        label = { Text(stringResource(R.string.new_mode_group_channel)) },
                        leadingIcon = { Icon(Icons.Filled.Campaign, null, Modifier.size(16.dp)) }
                    )
                    FilterChip(
                        selected = mode == 2,
                        onClick = { mode = 2 },
                        label = { Text(stringResource(R.string.new_mode_direct)) },
                        leadingIcon = { Icon(Icons.Filled.Check, null, Modifier.size(16.dp)) }
                    )
                }

                if (mode == 0) {
                    OutlinedTextField(
                        value = title,
                        onValueChange = { title = it },
                        label = { Text(stringResource(R.string.new_name_label)) },
                        placeholder = { Text(stringResource(R.string.new_name_placeholder)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf(
                            ChatType.CHANNEL to R.string.new_type_channel,
                            ChatType.GROUP to R.string.new_type_group,
                            ChatType.SECRET to R.string.new_type_secret
                        ).forEach { (type, labelRes) ->
                            FilterChip(
                                selected = selectedType == type,
                                onClick = { selectedTypeName = type.name },
                                label = { Text(stringResource(labelRes)) }
                            )
                        }
                    }
                    Text(
                        stringResource(
                            if (selectedType == ChatType.SECRET) {
                                R.string.new_select_peer
                            } else {
                                R.string.new_select_members
                            }
                        ),
                        style = MaterialTheme.typography.labelMedium
                    )
                    peers.filter { !it.blocked }.take(30).forEach { peer ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth().clickable {
                                selectedMembers = if (selectedType == ChatType.SECRET) {
                                    listOf(peer.nodeId)
                                } else if (peer.nodeId in selectedMembers) {
                                    selectedMembers - peer.nodeId
                                } else {
                                    selectedMembers + peer.nodeId
                                }
                            }
                        ) {
                            Checkbox(
                                checked = peer.nodeId in selectedMembers,
                                onCheckedChange = { checked ->
                                    selectedMembers = when {
                                        selectedType == ChatType.SECRET ->
                                            if (checked) listOf(peer.nodeId) else emptyList()
                                        checked -> selectedMembers + peer.nodeId
                                        else -> selectedMembers - peer.nodeId
                                    }
                                }
                            )
                            Text(peer.displayName, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                    if (selectedType == ChatType.SECRET) {
                        val timerLabel = if (ttlSeconds < 60) {
                            stringResource(R.string.new_seconds_short, ttlSeconds)
                        } else {
                            stringResource(R.string.new_minutes_short, ttlSeconds / 60)
                        }
                        Text(
                            text = stringResource(R.string.new_disappearing_timer, timerLabel),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.tertiary
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(15, 30, 300).forEach { sec ->
                                FilterChip(
                                    selected = ttlSeconds == sec,
                                    onClick = { ttlSeconds = sec },
                                    label = {
                                        Text(
                                            if (sec < 60) {
                                                stringResource(R.string.new_seconds_short, sec)
                                            } else {
                                                stringResource(R.string.new_minutes_short, sec / 60)
                                            }
                                        )
                                    }
                                )
                            }
                        }
                    }
                } else {
                    OutlinedTextField(
                        value = title,
                        onValueChange = { title = it },
                        label = { Text(stringResource(R.string.new_peer_name_label)) },
                        placeholder = { Text(stringResource(R.string.new_peer_name_placeholder)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = peerNodeId,
                        onValueChange = { peerNodeId = it },
                        label = {
                            Text(
                                stringResource(
                                    if (mode == 1) {
                                        R.string.new_peer_node_id_label
                                    } else {
                                        R.string.new_peer_node_id_optional_label
                                    }
                                )
                            )
                        },
                        placeholder = { Text(stringResource(R.string.new_peer_node_id_placeholder)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = peerHost,
                            onValueChange = { peerHost = it },
                            label = {
                                Text(
                                    stringResource(
                                        if (mode == 1) {
                                            R.string.new_peer_host_optional_label
                                        } else {
                                            R.string.new_peer_host_label
                                        }
                                    )
                                )
                            },
                            placeholder = { Text(stringResource(R.string.new_peer_host_placeholder)) },
                            singleLine = true,
                            modifier = Modifier.weight(1.4f)
                        )
                        OutlinedTextField(
                            value = peerPort,
                            onValueChange = { peerPort = it.filter { ch -> ch.isDigit() } },
                            label = { Text(stringResource(R.string.new_peer_port_label)) },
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
                            if (selectedType == ChatType.SECRET) ttlSeconds else 0,
                            selectedMembers
                        )
                        1 -> onSendContactRequest(title, peerHost, portNum, peerNodeId)
                        else -> onAddPeer(title, peerHost, portNum, peerNodeId)
                    }
                },
                modifier = Modifier.testTag("confirm_new_chat_button")
            ) {
                Text(
                    stringResource(
                        when (mode) {
                            0 -> R.string.action_create
                            1 -> R.string.new_action_send_request
                            else -> R.string.action_connect
                        }
                    )
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) }
        }
    )
}


@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ChatActionsSheet(
    chat: ChatEntity,
    peerBlocked: Boolean,
    onDismiss: () -> Unit,
    onPin: () -> Unit,
    onMute: () -> Unit,
    onArchive: () -> Unit,
    onDelete: () -> Unit,
    onLeave: () -> Unit,
    onBlock: (Boolean) -> Unit,
    onNotifications: () -> Unit,
    onFolder: (String) -> Unit
) {
    var folderName by rememberSaveable { mutableStateOf(chat.customFolder) }
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(chat.title, style = MaterialTheme.typography.titleMedium)
            TextButton(onClick = onPin) {
                Text(stringResource(
                    if (chat.isPinned) R.string.chat_action_unpin
                    else R.string.chat_action_pin
                ))
            }
            TextButton(onClick = onMute) {
                Text(stringResource(
                    if (chat.mutedUntilMs > System.currentTimeMillis()) {
                        R.string.chat_action_unmute
                    } else {
                        R.string.chat_action_mute
                    }
                ))
            }
            TextButton(onClick = onArchive) {
                Text(stringResource(
                    if (chat.archived) R.string.chat_action_unarchive
                    else R.string.chat_action_archive
                ))
            }
            TextButton(onClick = onNotifications) {
                Text(
                    stringResource(R.string.chat_action_notifications) +
                        if (chat.notificationsEnabled) " ✓" else ""
                )
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = folderName,
                    onValueChange = { folderName = it },
                    label = { Text(stringResource(R.string.chat_action_folder)) },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = { onFolder(folderName.trim()) }) {
                    Text(stringResource(R.string.action_create))
                }
            }
            if (chat.type == ChatType.GROUP || chat.type == ChatType.CHANNEL) {
                TextButton(onClick = onLeave) {
                    Text(stringResource(R.string.chat_action_leave))
                }
            }
            if (chat.peerNodeId != null) {
                TextButton(onClick = { onBlock(!peerBlocked) }) {
                    Text(stringResource(
                        if (peerBlocked) R.string.chat_action_unblock
                        else R.string.chat_action_block
                    ))
                }
            }
            TextButton(onClick = onDelete) {
                Text(
                    stringResource(R.string.chat_action_delete),
                    color = MaterialTheme.colorScheme.error
                )
            }
            Spacer(Modifier.height(12.dp))
        }
    }
}

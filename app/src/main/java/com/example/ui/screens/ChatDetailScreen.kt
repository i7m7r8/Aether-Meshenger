package com.example.ui.screens

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Reply
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.EmojiEmotions
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.Poll
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.PlayCircle
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.filled.ScreenShare
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import coil.compose.AsyncImage
import com.example.R
import com.example.crypto.QuantumCryptoEngine
import com.example.data.local.ChatEntity
import com.example.data.local.ChatType
import com.example.data.local.LocalIdentityEntity
import com.example.data.local.MessageEntity
import com.example.data.local.MessageType
import com.example.data.repository.OutboxDiagnostics
import com.example.media.VoiceNoteRecorder
import com.example.p2p.FeaturePolicy
import com.example.p2p.FileChunker
import com.example.ui.components.DateSeparatorChip
import com.example.p2p.PresencePolicy
import com.example.ui.components.presenceLabel
import com.example.ui.components.rememberNowMs
import com.example.ui.components.DeliveryStatusIcon
import com.example.ui.components.KeyFingerprintCard
import com.example.ui.components.NodeAvatar
import com.example.ui.components.StatusPill
import com.example.ui.components.TypingDots
import com.example.ui.components.formatMessageTime
import com.example.ui.components.isSameDay
import java.io.File

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun ChatDetailScreen(
    chat: ChatEntity,
    messages: List<MessageEntity>,
    identity: LocalIdentityEntity?,
    chainVerification: QuantumCryptoEngine.ChainVerificationResult?,
    showBackButton: Boolean,
    onBack: () -> Unit,
    onSendText: (String, MessageEntity?) -> Unit,
    onSendVoiceNote: (String, Int) -> Unit,
    onShareMediaOrFile: (Uri, Boolean) -> Unit,
    onPlayVideoInVlc: (pathOrUri: String, title: String) -> Unit,
    onToggleReaction: (MessageEntity, String) -> Unit,
    onTogglePin: (MessageEntity) -> Unit,
    onSetSelfDestruct: (Int) -> Unit,
    onVerifyBlockchain: () -> Unit,
    onStartVideoCall: () -> Unit,
    onStartAudioCall: () -> Unit,
    onStartScreenShare: () -> Unit,
    peerLastSeenAt: Long = 0L,
    /** Queued reason code (OFFLINE/NO_ROUTE/SESSION/NO_KEYS) or null. */
    queuedReason: String? = null,
    /** DB-derived outbox diagnostics (survives process death). */
    outboxDiagnostics: OutboxDiagnostics? = null,
    /** "QUEUED" | "AWAITING_ACCEPT" | null for contact pill. */
    contactState: String? = null,
    lastEndpoint: String = "",
    lastDiagnostic: String = "",
    onRetryNow: () -> Unit = {},
    onEditMessage: (MessageEntity, String) -> Unit = { _, _ -> },
    onDeleteForEveryone: (MessageEntity) -> Unit = {},
    onDeleteForMe: (MessageEntity) -> Unit = {},
    dhtDiagnostic: String = "",
    modifier: Modifier = Modifier,
    typingNames: List<String> = emptyList(),
    allChats: List<ChatEntity> = emptyList(),
    wallpaper: String = "none",
    fontScalePercent: Int = 100,
    ledgerWarning: String? = null,
    groupMembers: List<com.example.data.local.GroupMemberEntity> = emptyList(),
    peerNames: Map<String, String> = emptyMap(),
    onTyping: (Boolean) -> Unit = {},
    onDraftChange: (String) -> Unit = {},
    onSendScheduled: (String, Long) -> Unit = { _, _ -> },
    onSendSticker: (String) -> Unit = {},
    onCreatePoll: (String, List<String>) -> Unit = { _, _ -> },
    onVotePoll: (MessageEntity, Int) -> Unit = { _, _ -> },
    onForward: (MessageEntity, String) -> Unit = { _, _ -> },
    onExportChat: () -> Unit = {},
    onLedgerCrossCheck: () -> Unit = {},
    onRetryMedia: (MessageEntity) -> Unit = {},
    onGroupAdmin: (String, String?) -> Unit = { _, _ -> },
    messageReads: List<com.example.data.local.MessageReadEntity> = emptyList(),
    shareReadReceipts: Boolean = true,
    onMediaViewed: (MessageEntity) -> Unit = {}
) {
    var infoTarget by remember { mutableStateOf<MessageEntity?>(null) }
    var showStickerPicker by remember { mutableStateOf(false) }
    var showPollDialog by remember { mutableStateOf(false) }
    var showScheduleMenu by remember { mutableStateOf(false) }
    var showMembersSheet by remember { mutableStateOf(false) }
    var forwardTarget by remember { mutableStateOf<MessageEntity?>(null) }
    val clipboard = LocalClipboardManager.current
    if (showBackButton) {
        BackHandler(onBack = onBack)
    }

    val scheme = MaterialTheme.colorScheme
    val nowMs = rememberNowMs()
    val context = LocalContext.current
    val listState = rememberLazyListState()

    // Draft and reply target survive rotation / process recreation, per chat.
    var draftText by rememberSaveable(chat.chatId) { mutableStateOf(chat.draft) }
    var replyTargetId by rememberSaveable(chat.chatId) { mutableStateOf<String?>(null) }
    val replyTarget = remember(messages, replyTargetId) {
        messages.firstOrNull { it.messageId == replyTargetId }
    }

    var showOverflowMenu by remember { mutableStateOf(false) }
    var showSafetySheet by remember { mutableStateOf(false) }
    var showAttachMenu by remember { mutableStateOf(false) }
    var showEmojiPanel by remember { mutableStateOf(false) }
    var selectedMessageForActions by remember { mutableStateOf<MessageEntity?>(null) }
    var editingMessageId by rememberSaveable(chat.chatId) { mutableStateOf<String?>(null) }
    var deleteConfirmTarget by remember { mutableStateOf<MessageEntity?>(null) }
    var previewImageUri by remember { mutableStateOf<String?>(null) }

    val voiceRecorder = remember(context) { VoiceNoteRecorder(context) }
    var isRecordingVoice by remember { mutableStateOf(false) }
    var playingVoicePath by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            voiceRecorder.cancelRecording()
            voiceRecorder.stopPlayback()
        }
    }

    val audioPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            isRecordingVoice = voiceRecorder.startRecording()
        }
    }

    val photoPickerLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.PickVisualMedia()
    ) { uri ->
        uri?.let { onShareMediaOrFile(it, true) }
    }

    val filePickerLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        uri?.let { onShareMediaOrFile(it, false) }
    }

    // Date separators add one list item per day on top of the messages.
    val separatorCount = remember(messages) {
        messages.indices.count { i ->
            i == 0 || !isSameDay(messages[i].timestamp, messages[i - 1].timestamp)
        }
    }
    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.size + separatorCount - 1)
        }
    }

    val pinnedMessage = remember(messages) { messages.lastOrNull { it.isPinned } }
    // Seen time belongs on the newest own message the peer has read.
    val lastOwnReadMessageId = remember(messages) {
        messages.lastOrNull { it.isFromMe && it.deliveryStatus == "READ" }?.messageId
    }
    fun seenAtForMessage(msg: MessageEntity): Long {
        if (!shareReadReceipts || msg.messageId != lastOwnReadMessageId) return 0L
        val fromReads = messageReads
            .filter { it.messageId == msg.messageId }
            .maxOfOrNull { it.readAt } ?: 0L
        return maxOf(msg.readAt, fromReads)
    }
    val sasEmojis = remember(identity?.nodeId, chat.peerNodeId) {
        QuantumCryptoEngine.deriveSasEmojis(
            identity?.nodeId ?: "local",
            chat.peerNodeId ?: chat.chatId
        ).joinToString(" ")
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = scheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = scheme.surface,
                    titleContentColor = scheme.onSurface
                ),
                navigationIcon = {
                    if (showBackButton) {
                        IconButton(onClick = onBack, modifier = Modifier.testTag("chat_back_button")) {
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = stringResource(R.string.common_back)
                            )
                        }
                    }
                },
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .clip(RoundedCornerShape(12.dp))
                            .clickable {
                                onVerifyBlockchain()
                                showSafetySheet = true
                            }
                            .padding(vertical = 4.dp, horizontal = 4.dp)
                    ) {
                        NodeAvatar(
                            title = chat.title,
                            accentHex = chat.avatarColorHex,
                            chatType = chat.type,
                            size = 40.dp,
                            isOnline = chat.type == ChatType.DIRECT &&
                                PresencePolicy.isOnline(peerLastSeenAt, nowMs)
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Column {
                            Text(
                                text = chat.title,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            val presence = if (chat.type == ChatType.DIRECT) {
                                presenceLabel(peerLastSeenAt, nowMs)
                            } else {
                                null
                            }
                            if (typingNames.isNotEmpty()) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    TypingDots(color = scheme.primary, dotSize = 5.dp)
                                    Text(
                                        text = if (typingNames.size == 1) {
                                            stringResource(
                                                R.string.typing_indicator_named,
                                                typingNames.first()
                                            )
                                        } else {
                                            stringResource(R.string.typing_indicator)
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = scheme.primary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            } else {
                                // Never a raw node-id hex here: presence, member
                                // count, or a plain offline label.
                                val subtitle = when {
                                    chat.type == ChatType.VAULT ->
                                        stringResource(R.string.chat_saved_messages)
                                    (chat.type == ChatType.GROUP ||
                                        chat.type == ChatType.CHANNEL) &&
                                        chat.memberCount > 0 ->
                                        stringResource(
                                            R.string.chat_members_count, chat.memberCount
                                        )
                                    presence != null -> presence
                                    chat.type == ChatType.DIRECT ->
                                        stringResource(R.string.chats_status_offline)
                                    else -> null
                                }
                                if (subtitle != null) {
                                    Text(
                                        text = subtitle,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = scheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                },
                actions = {
                    IconButton(
                        onClick = onStartAudioCall,
                        modifier = Modifier.testTag("audio_call_button")
                    ) {
                        Icon(
                            Icons.Filled.Call,
                            contentDescription = stringResource(R.string.chat_audio_call)
                        )
                    }
                    IconButton(
                        onClick = onStartVideoCall,
                        modifier = Modifier.testTag("video_call_button")
                    ) {
                        Icon(
                            Icons.Filled.Videocam,
                            contentDescription = stringResource(R.string.chat_video_call)
                        )
                    }
                    Box {
                        IconButton(
                            onClick = { showOverflowMenu = true },
                            modifier = Modifier.testTag("chat_overflow_button")
                        ) {
                            Icon(
                                Icons.Filled.MoreVert,
                                contentDescription = stringResource(R.string.common_more_options)
                            )
                        }
                        DropdownMenu(
                            expanded = showOverflowMenu,
                            onDismissRequest = { showOverflowMenu = false }
                        ) {
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.chat_verify_safety_number)) },
                                leadingIcon = { Icon(Icons.Filled.VerifiedUser, contentDescription = null) },
                                onClick = {
                                    showOverflowMenu = false
                                    onVerifyBlockchain()
                                    showSafetySheet = true
                                },
                                modifier = Modifier.testTag("blockchain_ledger_button")
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.chat_screen_share)) },
                                leadingIcon = { Icon(Icons.Filled.ScreenShare, contentDescription = null) },
                                onClick = {
                                    showOverflowMenu = false
                                    onStartScreenShare()
                                },
                                modifier = Modifier.testTag("screen_share_button")
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.export_chat)) },
                                onClick = {
                                    showOverflowMenu = false
                                    onExportChat()
                                }
                            )
                            if (chat.type == ChatType.GROUP ||
                                chat.type == ChatType.CHANNEL
                            ) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.group_members)) },
                                    onClick = {
                                        showOverflowMenu = false
                                        showMembersSheet = true
                                    }
                                )
                            }
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.ledger_cross_check)) },
                                onClick = {
                                    showOverflowMenu = false
                                    onLedgerCrossCheck()
                                }
                            )
                            HorizontalDivider()
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        stringResource(R.string.common_disappearing_messages),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = scheme.onSurfaceVariant
                                    )
                                },
                                leadingIcon = {
                                    Icon(
                                        Icons.Filled.Timer,
                                        contentDescription = null,
                                        tint = if (chat.selfDestructSeconds > 0) {
                                            scheme.tertiary
                                        } else {
                                            scheme.onSurfaceVariant
                                        }
                                    )
                                },
                                onClick = {},
                                enabled = false,
                                modifier = Modifier.testTag("self_destruct_button")
                            )
                            listOf(
                                0 to R.string.chat_disappearing_off,
                                15 to R.string.chat_disappearing_15_seconds,
                                60 to R.string.chat_disappearing_1_minute,
                                3600 to R.string.chat_disappearing_1_hour
                            ).forEach { (seconds, labelRes) ->
                                DropdownMenuItem(
                                    text = { Text(stringResource(labelRes)) },
                                    leadingIcon = {
                                        if (chat.selfDestructSeconds == seconds) {
                                            Icon(Icons.Filled.Check, contentDescription = null)
                                        } else {
                                            Spacer(Modifier.size(24.dp))
                                        }
                                    },
                                    onClick = {
                                        showOverflowMenu = false
                                        onSetSelfDestruct(seconds)
                                    }
                                )
                            }
                        }
                    }
                }
            )
        },
        bottomBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(scheme.surface)
                    .navigationBarsPadding()
                    .imePadding()
                    .padding(horizontal = 8.dp, vertical = 8.dp)
            ) {
                // DB-derived banner: shows whenever the outbox has rows
                // for this peer (incl. FAILED/parked and after process
                // death), not only while a message is SENDING in memory.
                val diag = outboxDiagnostics
                val showBanner = (diag != null && diag.queuedCount > 0) ||
                    contactState != null ||
                    (queuedReason != null && messages.any {
                        it.isFromMe && it.deliveryStatus in listOf("SENDING", "FAILED")
                    })
                if (showBanner) {
                    var expanded by remember(chat.chatId) { mutableStateOf(false) }
                    val clipboard = LocalClipboardManager.current
                    Surface(
                        color = scheme.surfaceContainerHigh,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 6.dp)
                            .clickable { expanded = !expanded }
                            .testTag("queued_banner")
                    ) {
                        Column(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = when {
                                        contactState == "AWAITING_ACCEPT" ->
                                            stringResource(R.string.diag_awaiting_accept)
                                        contactState == "QUEUED" ->
                                            stringResource(R.string.diag_contact_queued)
                                        else -> stringResource(
                                            when (queuedReason ?: diag?.lastError) {
                                                "OFFLINE" -> R.string.chat_queued_offline
                                                "SESSION" -> R.string.chat_queued_session
                                                "NO_KEYS" -> R.string.chat_queued_no_keys
                                                else -> R.string.chat_queued_no_route
                                            }
                                        )
                                    },
                                    style = MaterialTheme.typography.labelMedium,
                                    color = scheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                if (diag != null && diag.queuedCount > 0) {
                                    StatusPill(
                                        label = stringResource(
                                            R.string.diag_queued_count, diag.queuedCount
                                        ),
                                        color = scheme.primary
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                }
                                Text(
                                    text = stringResource(if (expanded) R.string.diag_collapse else R.string.diag_expand),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = scheme.primary
                                )
                            }
                            if (expanded) {
                                Spacer(modifier = Modifier.height(6.dp))
                                if (diag != null) {
                                    Text(
                                        stringResource(R.string.diag_attempts, diag.maxAttempts),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = scheme.onSurfaceVariant
                                    )
                                    val retrySec = ((diag.nextRetryAt - nowMs) / 1000L)
                                        .coerceAtLeast(0L)
                                    Text(
                                        stringResource(R.string.diag_next_retry, retrySec.toInt()),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = scheme.onSurfaceVariant
                                    )
                                    if (diag.lastError.isNotBlank()) {
                                        Text(
                                            stringResource(R.string.diag_last_error, diag.lastError),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = scheme.onSurfaceVariant
                                        )
                                    }
                                }
                                if (lastEndpoint.isNotBlank()) {
                                    Text(
                                        stringResource(R.string.diag_last_endpoint, lastEndpoint),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = scheme.onSurfaceVariant
                                    )
                                }
                                if (lastDiagnostic.isNotBlank()) {
                                    Text(
                                        lastDiagnostic,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = scheme.onSurfaceVariant,
                                        maxLines = 3,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Row {
                                    TextButton(onClick = onRetryNow) {
                                        Text(stringResource(R.string.diag_retry_now))
                                    }
                                    TextButton(onClick = {
                                        clipboard.setText(
                                            AnnotatedString(
                                                diag?.copyText(lastEndpoint, lastDiagnostic, dhtDiagnostic)
                                                    ?: lastDiagnostic
                                            )
                                        )
                                    }) {
                                        Text(stringResource(R.string.diag_copy))
                                    }
                                }
                            }
                        }
                    }
                }
                if (editingMessageId != null) {
                    Surface(
                        color = scheme.surfaceContainerHigh,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(start = 12.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = stringResource(R.string.msg_editing),
                                style = MaterialTheme.typography.labelSmall,
                                color = scheme.primary,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(onClick = { editingMessageId = null; draftText = "" }) {
                                Icon(
                                    Icons.Filled.Close,
                                    contentDescription = stringResource(R.string.msg_cancel_edit),
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                        }
                    }
                }
                if (replyTarget != null) {
                    Surface(
                        color = scheme.surfaceContainerHigh,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 6.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(start = 12.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                Icons.AutoMirrored.Filled.Reply,
                                contentDescription = null,
                                tint = scheme.primary,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = stringResource(
                                        R.string.chat_replying_to,
                                        replyTarget.senderName
                                    ),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = scheme.primary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = replyTarget.content,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = scheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            IconButton(onClick = { replyTargetId = null }) {
                                Icon(
                                    Icons.Filled.Close,
                                    contentDescription = stringResource(R.string.chat_cancel_reply),
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                        }
                    }
                }

                if (showEmojiPanel) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                            .padding(bottom = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        listOf(
                            "😀", "😂", "🥰", "😍", "🤔", "😅", "🙏", "👍",
                            "❤️", "🔥", "🎉", "😢", "😮", "👏", "💯", "🛡️"
                        ).forEach { emoji ->
                            IconButton(onClick = {
                                draftText += emoji
                                onDraftChange(draftText)
                                onTyping(true)
                            }) {
                                Text(emoji, style = MaterialTheme.typography.titleLarge)
                            }
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    IconButton(
                        onClick = { showEmojiPanel = !showEmojiPanel },
                        modifier = Modifier.testTag("emoji_button")
                    ) {
                        Icon(
                            Icons.Filled.EmojiEmotions,
                            contentDescription = stringResource(R.string.chat_emoji),
                            tint = if (showEmojiPanel) scheme.primary else scheme.onSurfaceVariant
                        )
                    }
                    Box {
                        IconButton(
                            onClick = { showAttachMenu = true },
                            modifier = Modifier.testTag("attach_button")
                        ) {
                            Icon(
                                Icons.Filled.Add,
                                contentDescription = stringResource(R.string.chat_attach),
                                tint = scheme.onSurfaceVariant
                            )
                        }
                    }
                    OutlinedTextField(
                        value = draftText,
                        onValueChange = {
                            draftText = it
                            onDraftChange(it)
                            onTyping(it.isNotBlank())
                        },
                        placeholder = {
                            Text(
                                stringResource(
                                    if (isRecordingVoice) {
                                        R.string.chat_recording_placeholder
                                    } else {
                                        R.string.chat_message_placeholder
                                    }
                                )
                            )
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("message_input"),
                        maxLines = 4,
                        shape = RoundedCornerShape(26.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = scheme.surfaceContainerHigh,
                            unfocusedContainerColor = scheme.surfaceContainerHigh,
                            focusedBorderColor = Color.Transparent,
                            unfocusedBorderColor = Color.Transparent
                        )
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    if (draftText.isNotBlank()) {
                        Surface(
                            shape = CircleShape,
                            color = scheme.primary,
                            modifier = Modifier.size(48.dp)
                        ) {
                            IconButton(
                                onClick = {
                                    val editId = editingMessageId
                                    val editTarget = messages.firstOrNull { it.messageId == editId }
                                    if (editTarget != null) {
                                        onEditMessage(editTarget, draftText)
                                        editingMessageId = null
                                    } else {
                                        onSendText(draftText, replyTarget)
                                    }
                                    draftText = ""
                                    onDraftChange("")
                                    onTyping(false)
                                    replyTargetId = null
                                },
                                modifier = Modifier
                                    .fillMaxSize()
                                    .testTag("send_message_button")
                            ) {
                                Icon(
                                    Icons.AutoMirrored.Filled.Send,
                                    contentDescription = stringResource(R.string.chat_send_message),
                                    tint = scheme.onPrimary
                                )
                            }
                        }
                    } else {
                        Surface(
                            shape = CircleShape,
                            color = if (isRecordingVoice) scheme.error else scheme.surfaceContainerHigh,
                            modifier = Modifier.size(48.dp)
                        ) {
                            IconButton(
                                onClick = {
                                    if (isRecordingVoice) {
                                        isRecordingVoice = false
                                        voiceRecorder.stopRecording()?.let { (path, sec) ->
                                            onSendVoiceNote(path, sec)
                                        }
                                    } else {
                                        val granted = ContextCompat.checkSelfPermission(
                                            context,
                                            Manifest.permission.RECORD_AUDIO
                                        ) == PackageManager.PERMISSION_GRANTED
                                        if (granted) {
                                            isRecordingVoice = voiceRecorder.startRecording()
                                        } else {
                                            audioPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                                        }
                                    }
                                },
                                modifier = Modifier
                                    .fillMaxSize()
                                    .testTag("voice_note_button")
                            ) {
                                Icon(
                                    imageVector = if (isRecordingVoice) Icons.Filled.Stop else Icons.Filled.Mic,
                                    contentDescription = stringResource(
                                        if (isRecordingVoice) {
                                            R.string.chat_stop_voice
                                        } else {
                                            R.string.chat_record_voice
                                        }
                                    ),
                                    tint = if (isRecordingVoice) scheme.onError else scheme.secondary
                                )
                            }
                        }
                    }
                }
            }
        }
    ) { innerPadding ->
        val wallpaperModifier = when (wallpaper) {
            "gradient" -> Modifier.background(
                Brush.verticalGradient(
                    colors = listOf(
                        scheme.primaryContainer.copy(alpha = 0.55f),
                        scheme.background,
                        scheme.secondaryContainer.copy(alpha = 0.35f)
                    )
                )
            )
            "dots" -> Modifier
                .background(scheme.background)
                .drawBehind {
                    val spacing = 28.dp.toPx()
                    val radius = 2.2.dp.toPx()
                    val dotColor = scheme.outlineVariant.copy(alpha = 0.55f)
                    var y = spacing / 2f
                    while (y < size.height) {
                        var x = spacing / 2f
                        while (x < size.width) {
                            drawCircle(dotColor, radius, Offset(x, y))
                            x += spacing
                        }
                        y += spacing
                    }
                }
            else -> Modifier.background(scheme.background)
        }
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .then(wallpaperModifier)
        ) {
        Column(modifier = Modifier.fillMaxSize()) {
            if (pinnedMessage != null) {
                Surface(
                    color = scheme.surfaceContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            Icons.Filled.PushPin,
                            contentDescription = null,
                            tint = scheme.secondary,
                            modifier = Modifier.size(16.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = stringResource(R.string.chat_pinned_message),
                                style = MaterialTheme.typography.labelSmall,
                                color = scheme.secondary
                            )
                            Text(
                                text = pinnedMessage.content,
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }

            if (messages.isEmpty()) {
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
                        NodeAvatar(
                            title = chat.title,
                            accentHex = chat.avatarColorHex,
                            chatType = chat.type,
                            size = 64.dp
                        )
                        Text(
                            text = stringResource(R.string.chat_empty_title),
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = stringResource(R.string.chat_empty_body),
                            style = MaterialTheme.typography.bodyMedium,
                            color = scheme.onSurfaceVariant,
                            textAlign = TextAlign.Center
                        )
                    }
                }
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 12.dp),
                    contentPadding = PaddingValues(vertical = 12.dp)
                ) {
                    itemsIndexed(messages, key = { _, msg -> msg.messageId }) { index, msg ->
                        val previous = messages.getOrNull(index - 1)
                        val next = messages.getOrNull(index + 1)
                        val showDateSeparator = previous == null ||
                            !isSameDay(msg.timestamp, previous.timestamp)
                        // Group consecutive messages from the same sender.
                        val firstInGroup = showDateSeparator || previous == null ||
                            previous.senderNodeId != msg.senderNodeId ||
                            previous.messageType == MessageType.SYSTEM ||
                            previous.messageType == MessageType.CALL_LOG ||
                            msg.timestamp - previous.timestamp > GROUP_GAP_MS
                        val lastInGroup = next == null ||
                            next.senderNodeId != msg.senderNodeId ||
                            next.messageType == MessageType.SYSTEM ||
                            next.messageType == MessageType.CALL_LOG ||
                            next.timestamp - msg.timestamp > GROUP_GAP_MS ||
                            !isSameDay(msg.timestamp, next.timestamp)

                        Column {
                            if (showDateSeparator) {
                                DateSeparatorChip(
                                    timestampMs = msg.timestamp,
                                    modifier = Modifier.padding(vertical = 10.dp)
                                )
                            }
                            BoxWithConstraints(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = if (firstInGroup) 8.dp else 2.dp)
                            ) {
                                MessageBubble(
                                    maxBubbleWidth = maxWidth * 0.78f,
                                    seenAtMs = seenAtForMessage(msg),
                                    message = msg,
                                    showSenderName = firstInGroup &&
                                        (chat.type == ChatType.GROUP || chat.type == ChatType.CHANNEL),
                                    isLastInGroup = lastInGroup,
                                    isPlayingVoice = playingVoicePath ==
                                        msg.attachmentUri?.removePrefix("file://"),
                                    onLongPress = { selectedMessageForActions = msg },
                                    onToggleReaction = { emoji -> onToggleReaction(msg, emoji) },
                                    onOpenImage = { uri ->
                                        onMediaViewed(msg)
                                        previewImageUri = uri
                                    },
                                    onPlayVideo = { path, title ->
                                        onMediaViewed(msg)
                                        onPlayVideoInVlc(path, title)
                                    },
                                    viewCount = messageReads.count {
                                        it.messageId == msg.messageId && it.viewedAt > 0L
                                    },
                                    onVotePoll = { idx -> onVotePoll(msg, idx) },
                                    onRetryMedia = { onRetryMedia(msg) },
                                    onToggleVoicePlay = { path ->
                                        onMediaViewed(msg)
                                        val cleanPath = path.removePrefix("file://")
                                        val started = voiceRecorder.togglePlayback(cleanPath) {
                                            playingVoicePath = null
                                        }
                                        playingVoicePath = if (started) cleanPath else null
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }
        }
    }

    if (showAttachMenu) {
        ModalBottomSheet(
            onDismissRequest = { showAttachMenu = false },
            containerColor = scheme.surfaceContainerLow
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Text(
                    text = stringResource(R.string.chat_attach),
                    style = MaterialTheme.typography.titleMedium
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceEvenly
                ) {
                    AttachTile(
                        icon = Icons.Filled.PhotoLibrary,
                        label = stringResource(R.string.chat_attach_photo_video),
                        color = scheme.primary,
                        testTag = "attach_photo_button",
                        onClick = {
                            showAttachMenu = false
                            photoPickerLauncher.launch(
                                PickVisualMediaRequest(
                                    ActivityResultContracts.PickVisualMedia.ImageAndVideo
                                )
                            )
                        }
                    )
                    AttachTile(
                        icon = Icons.Filled.AttachFile,
                        label = stringResource(R.string.chat_attach_file),
                        color = scheme.secondary,
                        testTag = "attach_file_button",
                        onClick = {
                            showAttachMenu = false
                            filePickerLauncher.launch(arrayOf("*/*"))
                        }
                    )
                    AttachTile(
                        icon = Icons.Filled.EmojiEmotions,
                        label = stringResource(R.string.sticker_picker),
                        color = scheme.tertiary,
                        onClick = {
                            showAttachMenu = false
                            showStickerPicker = true
                        }
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceEvenly
                ) {
                    AttachTile(
                        icon = Icons.Filled.Poll,
                        label = stringResource(R.string.poll_create),
                        color = scheme.secondary,
                        onClick = {
                            showAttachMenu = false
                            showPollDialog = true
                        }
                    )
                    AttachTile(
                        icon = Icons.Filled.Schedule,
                        label = stringResource(R.string.schedule_message),
                        color = scheme.primary,
                        onClick = {
                            showAttachMenu = false
                            showScheduleMenu = true
                        }
                    )
                    Spacer(modifier = Modifier.width(76.dp))
                }
                Spacer(modifier = Modifier.height(12.dp))
            }
        }
    }

    previewImageUri?.let { imgUri ->
        Dialog(
            onDismissRequest = { previewImageUri = null },
            properties = DialogProperties(usePlatformDefaultWidth = false)
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Black)
                    .clickable { previewImageUri = null },
                contentAlignment = Alignment.Center
            ) {
                AsyncImage(
                    model = if (imgUri.startsWith("/")) File(imgUri) else imgUri,
                    contentDescription = stringResource(R.string.chat_image_preview),
                    contentScale = ContentScale.Fit,
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(16.dp)
                )
                IconButton(
                    onClick = { previewImageUri = null },
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .padding(20.dp)
                ) {
                    Icon(
                        Icons.Filled.Close,
                        contentDescription = stringResource(R.string.chat_close_preview),
                        tint = Color.White
                    )
                }
            }
        }
    }

    // Long-press actions: react, reply, pin.
    selectedMessageForActions?.let { targetMsg ->
        ModalBottomSheet(
            onDismissRequest = { selectedMessageForActions = null },
            containerColor = scheme.surfaceContainerLow
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = targetMsg.content.ifBlank {
                        stringResource(R.string.chat_message_actions)
                    },
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceEvenly
                ) {
                    listOf("🔥", "⚡", "👍", "🛡️", "❤️").forEach { emoji ->
                        Surface(
                            shape = CircleShape,
                            color = scheme.surfaceContainerHigh,
                            modifier = Modifier
                                .size(48.dp)
                                .clip(CircleShape)
                                .clickable {
                                    onToggleReaction(targetMsg, emoji)
                                    selectedMessageForActions = null
                                }
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Text(emoji, style = MaterialTheme.typography.titleLarge)
                            }
                        }
                    }
                }
                Button(
                    onClick = {
                        replyTargetId = targetMsg.messageId
                        selectedMessageForActions = null
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.AutoMirrored.Filled.Reply, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text(stringResource(R.string.action_reply))
                }
                if (targetMsg.isFromMe && targetMsg.deletedAt <= 0L &&
                    targetMsg.messageType == MessageType.TEXT
                ) {
                    Button(
                        onClick = {
                            editingMessageId = targetMsg.messageId
                            draftText = targetMsg.content
                            selectedMessageForActions = null
                        },
                        modifier = Modifier.fillMaxWidth().testTag("msg_edit_button")
                    ) {
                        Text(stringResource(R.string.msg_edit))
                    }
                }
                if (targetMsg.deletedAt <= 0L) {
                    Button(
                        onClick = {
                            deleteConfirmTarget = targetMsg
                            selectedMessageForActions = null
                        },
                        modifier = Modifier.fillMaxWidth().testTag("msg_delete_button")
                    ) {
                        Text(stringResource(R.string.msg_delete))
                    }
                }
                Button(
                    onClick = {
                        infoTarget = targetMsg
                        selectedMessageForActions = null
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.msg_info))
                }
                Button(
                    onClick = {
                        clipboard.setText(AnnotatedString(targetMsg.content))
                        selectedMessageForActions = null
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.msg_copy))
                }
                Button(
                    onClick = {
                        forwardTarget = targetMsg
                        selectedMessageForActions = null
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.msg_forward))
                }
                Button(
                    onClick = {
                        onTogglePin(targetMsg)
                        selectedMessageForActions = null
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Filled.PushPin, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        stringResource(
                            if (targetMsg.isPinned) {
                                R.string.action_unpin_message
                            } else {
                                R.string.action_pin_message
                            }
                        )
                    )
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }

    if (showStickerPicker) {
        ModalBottomSheet(onDismissRequest = { showStickerPicker = false }) {
            Column(Modifier.padding(18.dp)) {
                Text(
                    stringResource(R.string.sticker_picker),
                    style = MaterialTheme.typography.titleMedium
                )
                FeaturePolicy.STICKER_PACK.chunked(4).forEach { row ->
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceEvenly
                    ) {
                        row.forEach { emoji ->
                            Text(
                                emoji,
                                style = MaterialTheme.typography.headlineMedium,
                                modifier = Modifier
                                    .clip(CircleShape)
                                    .clickable {
                                        onSendSticker(emoji)
                                        showStickerPicker = false
                                    }
                                    .padding(10.dp)
                            )
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
    if (showPollDialog) {
        var question by rememberSaveable { mutableStateOf("") }
        var optionsText by rememberSaveable { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showPollDialog = false },
            title = { Text(stringResource(R.string.poll_create)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = question,
                        onValueChange = { question = it },
                        label = { Text(stringResource(R.string.poll_question)) },
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = optionsText,
                        onValueChange = { optionsText = it },
                        label = {
                            Text(
                                stringResource(R.string.poll_option, 1) +
                                    " / " + stringResource(R.string.poll_option, 2)
                            )
                        },
                        placeholder = { Text(stringResource(R.string.poll_options_placeholder)) },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    val options = optionsText.lines()
                        .map { it.trim() }.filter { it.isNotBlank() }
                    if (question.isNotBlank() && options.size >= 2) {
                        onCreatePoll(question.trim(), options)
                    }
                    showPollDialog = false
                }) { Text(stringResource(R.string.action_create)) }
            },
            dismissButton = {
                TextButton(onClick = { showPollDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }
    if (showScheduleMenu) {
        ModalBottomSheet(onDismissRequest = { showScheduleMenu = false }) {
            Column(Modifier.padding(18.dp)) {
                Text(
                    stringResource(R.string.schedule_message),
                    style = MaterialTheme.typography.titleMedium
                )
                TextButton(onClick = {
                    if (draftText.isNotBlank()) {
                        onSendScheduled(
                            draftText,
                            System.currentTimeMillis() + 3_600_000L
                        )
                        draftText = ""
                        onDraftChange("")
                    }
                    showScheduleMenu = false
                }) { Text(stringResource(R.string.schedule_in_1h)) }
                TextButton(onClick = {
                    if (draftText.isNotBlank()) {
                        val cal = java.util.Calendar.getInstance().apply {
                            add(java.util.Calendar.DAY_OF_YEAR, 1)
                            set(java.util.Calendar.HOUR_OF_DAY, 9)
                            set(java.util.Calendar.MINUTE, 0)
                            set(java.util.Calendar.SECOND, 0)
                        }
                        onSendScheduled(draftText, cal.timeInMillis)
                        draftText = ""
                        onDraftChange("")
                    }
                    showScheduleMenu = false
                }) { Text(stringResource(R.string.schedule_tomorrow)) }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
    forwardTarget?.let { target ->
        ModalBottomSheet(onDismissRequest = { forwardTarget = null }) {
            Column(Modifier.padding(18.dp)) {
                Text(
                    stringResource(R.string.forward_to),
                    style = MaterialTheme.typography.titleMedium
                )
                allChats.filter { !it.archived }.forEach { dest ->
                    TextButton(
                        onClick = {
                            onForward(target, dest.chatId)
                            forwardTarget = null
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text(dest.title) }
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
    if (showMembersSheet) {
        ModalBottomSheet(onDismissRequest = { showMembersSheet = false }) {
            Column(
                Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    stringResource(R.string.group_members),
                    style = MaterialTheme.typography.titleMedium
                )
                if (chat.type == ChatType.CHANNEL) {
                    Text(
                        stringResource(
                            if (chat.channelVisibility == "public") {
                                R.string.channel_public
                            } else {
                                R.string.channel_private
                            }
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.onSurfaceVariant
                    )
                    TextButton(onClick = {
                        clipboard.setText(
                            AnnotatedString(
                                "aethermesh://channel?id=${chat.chatId}" +
                                    "&title=" + java.net.URLEncoder.encode(
                                        chat.title, "UTF-8"
                                    )
                            )
                        )
                    }) {
                        Text(stringResource(R.string.channel_invite_link))
                    }
                    Text(
                        stringResource(R.string.channel_admins_only),
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.onSurfaceVariant
                    )
                }
                groupMembers.forEach { member ->
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                peerNames[member.peerNodeId]
                                    ?: member.peerNodeId.take(12),
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Text(
                                member.role,
                                style = MaterialTheme.typography.labelSmall,
                                color = scheme.onSurfaceVariant
                            )
                        }
                        if (member.role == "member") {
                            TextButton(onClick = {
                                onGroupAdmin("promote", member.peerNodeId)
                            }) { Text(stringResource(R.string.group_make_admin)) }
                        }
                        if (member.role == "admin") {
                            TextButton(onClick = {
                                onGroupAdmin("demote", member.peerNodeId)
                            }) { Text(stringResource(R.string.group_remove_admin)) }
                        }
                        if (member.role != "owner") {
                            TextButton(onClick = {
                                onGroupAdmin("remove", member.peerNodeId)
                            }) { Text(stringResource(R.string.group_remove_member)) }
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
    if (!ledgerWarning.isNullOrBlank()) {
        AlertDialog(
            onDismissRequest = {},
            title = { Text(stringResource(R.string.ledger_cross_check)) },
            text = { Text(ledgerWarning) },
            confirmButton = {}
        )
    }

    infoTarget?.let { target ->
        val reads = messageReads.filter { it.messageId == target.messageId }
        fun fmt(at: Long): String = if (at <= 0L) "—" else
            java.text.DateFormat.getDateTimeInstance().format(java.util.Date(at))
        AlertDialog(
            onDismissRequest = { infoTarget = null },
            title = { Text(stringResource(R.string.msg_info)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(stringResource(R.string.msg_sent_at) + ": " + fmt(target.timestamp))
                    if (shareReadReceipts) {
                        Text(
                            stringResource(R.string.msg_delivered_at) +
                                ": " + fmt(target.deliveredAt)
                        )
                        Text(
                            stringResource(R.string.msg_read_at) +
                                ": " + fmt(target.readAt)
                        )
                        Text(
                            stringResource(R.string.msg_viewed_at) +
                                ": " + fmt(target.viewedAt)
                        )
                        if (reads.isNotEmpty()) {
                            Text(
                                stringResource(R.string.msg_read_by),
                                style = MaterialTheme.typography.titleSmall
                            )
                            reads.forEach { read ->
                                Text(
                                    (peerNames[read.peerNodeId]
                                        ?: read.peerNodeId.take(12)) +
                                        " · " + fmt(read.readAt) +
                                        if (read.viewedAt > 0L) {
                                            " · " + fmt(read.viewedAt)
                                        } else {
                                            ""
                                        },
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { infoTarget = null }) {
                    Text(stringResource(R.string.crash_close))
                }
            }
        )
    }

    deleteConfirmTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteConfirmTarget = null },
            title = { Text(stringResource(R.string.msg_delete_confirm_title)) },
            text = { Text(stringResource(R.string.msg_delete_confirm_body)) },
            confirmButton = {
                Column {
                    if (target.isFromMe) {
                        TextButton(onClick = {
                            onDeleteForEveryone(target); deleteConfirmTarget = null
                        }) { Text(stringResource(R.string.msg_delete_for_everyone)) }
                    }
                    TextButton(onClick = {
                        onDeleteForMe(target); deleteConfirmTarget = null
                    }) { Text(stringResource(R.string.msg_delete_for_me)) }
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteConfirmTarget = null }) {
                    Text(stringResource(R.string.common_back))
                }
            }
        )
    }

    // Safety number verification. Only values that come from the identity /
    // chat / verification result are shown — no algorithm claims.
    if (showSafetySheet) {
        ModalBottomSheet(
            onDismissRequest = { showSafetySheet = false },
            containerColor = scheme.surfaceContainerLow
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = scheme.secondary)
                    Text(
                        stringResource(R.string.safety_title),
                        style = MaterialTheme.typography.titleLarge
                    )
                }
                Text(
                    text = stringResource(R.string.safety_body),
                    style = MaterialTheme.typography.bodyMedium,
                    color = scheme.onSurfaceVariant
                )
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = scheme.surfaceContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            stringResource(R.string.safety_symbols_label),
                            style = MaterialTheme.typography.labelSmall,
                            color = scheme.secondary
                        )
                        Text(sasEmojis, style = MaterialTheme.typography.headlineMedium)
                    }
                }
                identity?.fingerprint?.takeIf { it.isNotBlank() }?.let { fingerprint ->
                    KeyFingerprintCard(
                        title = stringResource(R.string.safety_your_fingerprint),
                        value = fingerprint,
                        accent = scheme.secondary
                    )
                }
                chat.peerNodeId?.takeIf { it.isNotBlank() }?.let { peerId ->
                    KeyFingerprintCard(
                        title = stringResource(R.string.safety_peer_id),
                        value = peerId,
                        accent = scheme.primary
                    )
                }
                chainVerification?.let { result ->
                    val intact = result.isIntact
                    StatusPill(
                        label = if (intact) {
                            stringResource(
                                R.string.safety_history_intact,
                                result.verifiedBlocks,
                                result.totalBlocks
                            )
                        } else {
                            stringResource(
                                R.string.safety_history_mismatch,
                                result.brokenAtBlockIndex ?: 0
                            )
                        },
                        color = if (intact) scheme.secondary else scheme.error,
                        leadingIcon = {
                            Icon(
                                if (intact) Icons.Filled.CheckCircle else Icons.Filled.Warning,
                                contentDescription = null,
                                tint = if (intact) scheme.secondary else scheme.error,
                                modifier = Modifier.size(14.dp)
                            )
                        }
                    )
                }
                if (chat.chainHeadHash.isNotBlank()) {
                    KeyFingerprintCard(
                        title = stringResource(R.string.safety_latest_hash),
                        value = chat.chainHeadHash,
                        accent = scheme.onSurfaceVariant
                    )
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
}

private const val GROUP_GAP_MS = 5 * 60 * 1000L

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun MessageBubble(
    message: MessageEntity,
    maxBubbleWidth: Dp = 312.dp,
    seenAtMs: Long = 0L,
    showSenderName: Boolean,
    isLastInGroup: Boolean,
    isPlayingVoice: Boolean,
    onLongPress: () -> Unit,
    onToggleReaction: (String) -> Unit,
    onOpenImage: (String) -> Unit,
    onPlayVideo: (String, String) -> Unit,
    viewCount: Int = 0,
    onVotePoll: (Int) -> Unit = {},
    onRetryMedia: () -> Unit = {},
    onToggleVoicePlay: (String) -> Unit
) {
    val scheme = MaterialTheme.colorScheme

    if (message.messageType == MessageType.SYSTEM || message.messageType == MessageType.CALL_LOG) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 4.dp),
            contentAlignment = Alignment.Center
        ) {
            StatusPill(
                label = message.content,
                color = if (message.messageType == MessageType.CALL_LOG) {
                    scheme.secondary
                } else {
                    scheme.onSurfaceVariant
                }
            )
        }
        return
    }

    if (message.deletedAt > 0L) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = if (message.isFromMe) Alignment.End else Alignment.Start
        ) {
            Surface(
                color = scheme.surfaceVariant,
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.widthIn(max = maxBubbleWidth)
                    .combinedClickable(onClick = {}, onLongClick = onLongPress)
            ) {
                Text(
                    text = stringResource(R.string.msg_deleted_tombstone),
                    style = MaterialTheme.typography.bodyMedium,
                    color = scheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                )
            }
        }
        return
    }

    val fromMe = message.isFromMe
    val tailRadius = if (isLastInGroup) 4.dp else 18.dp
    val bubbleShape = RoundedCornerShape(
        topStart = 18.dp,
        topEnd = 18.dp,
        bottomStart = if (fromMe) 18.dp else tailRadius,
        bottomEnd = if (fromMe) tailRadius else 18.dp
    )
    val bubbleColor = if (fromMe) scheme.primary else scheme.surfaceVariant
    val contentColor = if (fromMe) scheme.onPrimary else scheme.onSurface
    val metaColor = if (fromMe) {
        scheme.onPrimary.copy(alpha = 0.75f)
    } else {
        scheme.onSurfaceVariant
    }
    val insetColor = if (fromMe) {
        scheme.onPrimary.copy(alpha = 0.16f)
    } else {
        scheme.surfaceContainerHigh
    }

    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = if (fromMe) Alignment.End else Alignment.Start
    ) {
        Surface(
            color = bubbleColor,
            shape = bubbleShape,
            border = if (fromMe) null else BorderStroke(1.dp, scheme.outlineVariant),
            modifier = Modifier
                .widthIn(max = maxBubbleWidth)
                .clip(bubbleShape)
                .combinedClickable(
                    onClick = {},
                    onLongClick = onLongPress
                )
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                if (!fromMe && showSenderName) {
                    Text(
                        text = message.senderName,
                        style = MaterialTheme.typography.labelMedium,
                        color = scheme.secondary
                    )
                }

                if (message.forwardedFrom.isNotBlank()) {
                    Text(
                        text = stringResource(
                            R.string.msg_forwarded_from, message.forwardedFrom
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = metaColor
                    )
                }
                if (message.deliveryStatus == "SCHEDULED" ||
                    message.scheduledAtMs > 0L
                ) {
                    Text(
                        text = stringResource(R.string.msg_scheduled),
                        style = MaterialTheme.typography.labelSmall,
                        color = metaColor
                    )
                }
                if (!message.replyToPreview.isNullOrBlank()) {
                    Surface(
                        color = insetColor,
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = message.replyToPreview,
                            style = MaterialTheme.typography.bodySmall,
                            color = metaColor,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp)
                        )
                    }
                }

                when (message.messageType) {
                    MessageType.IMAGE -> {
                        val uri = message.attachmentUri
                        if (!uri.isNullOrBlank()) {
                            AsyncImage(
                                model = if (uri.startsWith("/")) File(uri) else uri,
                                contentDescription = message.attachmentName
                                    ?: stringResource(R.string.chat_photo),
                                contentScale = ContentScale.Crop,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(190.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable { onOpenImage(uri) }
                            )
                        } else {
                            Surface(
                                color = insetColor,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(96.dp)
                            ) {
                                Row(
                                    modifier = Modifier.padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.Center
                                ) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(20.dp),
                                        color = contentColor
                                    )
                                    Spacer(Modifier.width(10.dp))
                                    Text(
                                        stringResource(R.string.chat_receiving_photo),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = contentColor
                                    )
                                }
                            }
                        }
                        if (message.content.isNotBlank()) {
                            Text(
                                text = message.content,
                                style = MaterialTheme.typography.bodyLarge,
                                color = contentColor
                            )
                        }
                    }
                    MessageType.VIDEO -> {
                        val uri = message.attachmentUri
                        val title = message.attachmentName
                            ?: message.content.ifBlank { stringResource(R.string.chat_video) }
                        Surface(
                            color = insetColor,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .clickable(enabled = !uri.isNullOrBlank()) {
                                    if (!uri.isNullOrBlank()) onPlayVideo(uri, title)
                                }
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                if (!uri.isNullOrBlank()) {
                                    Icon(
                                        Icons.Filled.PlayCircle,
                                        contentDescription = stringResource(R.string.chat_play_video),
                                        tint = contentColor,
                                        modifier = Modifier.size(40.dp)
                                    )
                                } else {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(28.dp),
                                        color = contentColor
                                    )
                                }
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = title,
                                        style = MaterialTheme.typography.titleSmall,
                                        color = contentColor,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = when {
                                            uri.isNullOrBlank() ->
                                                stringResource(R.string.chat_receiving_video)
                                            message.attachmentSizeBytes > 0L -> stringResource(
                                                R.string.chat_size_tap_to_play,
                                                FileChunker.formatBytes(message.attachmentSizeBytes)
                                            )
                                            else -> stringResource(R.string.chat_tap_to_play)
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = metaColor
                                    )
                                }
                            }
                        }
                    }
                    MessageType.FILE -> {
                        val uri = message.attachmentUri
                        val fileName = message.attachmentName
                            ?: stringResource(R.string.chat_attachment)
                        val lower = fileName.lowercase()
                        val isPlayableMedia = !uri.isNullOrBlank() && (
                            lower.endsWith(".mp4") || lower.endsWith(".mkv") || lower.endsWith(".webm") ||
                                lower.endsWith(".mov") || lower.endsWith(".avi") || lower.endsWith(".m4a") ||
                                lower.endsWith(".mp3") || lower.endsWith(".aac") || lower.endsWith(".flac")
                            )
                        Surface(
                            color = insetColor,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                if (isPlayableMedia && uri != null) {
                                    IconButton(onClick = { onPlayVideo(uri, fileName) }) {
                                        Icon(
                                            Icons.Filled.PlayCircle,
                                            contentDescription = stringResource(R.string.chat_play_media),
                                            tint = contentColor
                                        )
                                    }
                                } else {
                                    Icon(
                                        Icons.Filled.Description,
                                        contentDescription = null,
                                        tint = contentColor
                                    )
                                }
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = fileName,
                                        style = MaterialTheme.typography.titleSmall,
                                        color = contentColor,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = if (!uri.isNullOrBlank()) {
                                            FileChunker.formatBytes(message.attachmentSizeBytes)
                                        } else {
                                            stringResource(R.string.chat_receiving_file)
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = metaColor
                                    )
                                }
                            }
                        }
                    }
                    MessageType.VOICE -> {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            val voiceUri = message.attachmentUri
                            IconButton(
                                onClick = { voiceUri?.let(onToggleVoicePlay) },
                                enabled = !voiceUri.isNullOrBlank()
                            ) {
                                Icon(
                                    imageVector = if (isPlayingVoice) {
                                        Icons.Filled.Pause
                                    } else {
                                        Icons.Filled.PlayArrow
                                    },
                                    contentDescription = stringResource(
                                        if (isPlayingVoice) {
                                            R.string.chat_pause_voice
                                        } else {
                                            R.string.chat_play_voice
                                        }
                                    ),
                                    tint = if (!voiceUri.isNullOrBlank()) contentColor else metaColor
                                )
                            }
                            Icon(
                                imageVector = Icons.Filled.GraphicEq,
                                contentDescription = null,
                                tint = metaColor
                            )
                            Text(
                                text = when {
                                    voiceUri.isNullOrBlank() ->
                                        stringResource(R.string.chat_receiving_voice)
                                    message.voiceDurationSec > 0 -> stringResource(
                                        R.string.chat_voice_note_duration,
                                        message.voiceDurationSec
                                    )
                                    else -> stringResource(R.string.chat_voice_note)
                                },
                                style = MaterialTheme.typography.labelMedium,
                                color = contentColor
                            )
                        }
                    }
                    else -> {
                        val poll = remember(message.content) {
                            runCatching { org.json.JSONObject(message.content) }
                                .getOrNull()
                                ?.takeIf { it.optString("kind") == "poll" }
                        }
                        when {
                            FeaturePolicy.isStickerPayload(message.content) -> {
                                Text(
                                    text = message.content.removePrefix("sticker:"),
                                    style = MaterialTheme.typography.displayMedium
                                )
                            }
                            poll != null -> {
                                val options = poll.optJSONArray("options")
                                val votesObj = poll.optJSONObject("votes")
                                val votes = mutableMapOf<String, Int>()
                                votesObj?.keys()?.forEach { key ->
                                    votes[key] = votesObj.optInt(key, -1)
                                }
                                val tally = FeaturePolicy.pollTally(
                                    votes, options?.length() ?: 0
                                )
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        poll.optString("question"),
                                        style = MaterialTheme.typography.titleSmall,
                                        color = contentColor
                                    )
                                    for (i in 0 until (options?.length() ?: 0)) {
                                        Surface(
                                            color = insetColor,
                                            shape = RoundedCornerShape(10.dp),
                                            modifier = Modifier.fillMaxWidth()
                                                .clip(RoundedCornerShape(10.dp))
                                                .clickable { onVotePoll(i) }
                                        ) {
                                            Row(
                                                Modifier.padding(10.dp),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Text(
                                                    options?.optString(i) ?: "",
                                                    style = MaterialTheme.typography.bodyMedium,
                                                    color = contentColor,
                                                    modifier = Modifier.weight(1f)
                                                )
                                                Text(
                                                    stringResource(
                                                        R.string.poll_votes,
                                                        tally.getOrElse(i) { 0 }
                                                    ),
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = metaColor
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                            else -> {
                                Text(
                                    text = message.content,
                                    style = MaterialTheme.typography.bodyLarge,
                                    color = contentColor
                                )
                            }
                        }
                        if (message.attachmentUri.isNullOrBlank() &&
                            message.attachmentCid != null
                        ) {
                            TextButton(onClick = onRetryMedia) {
                                Text(stringResource(R.string.media_retry_download))
                            }
                        }
                    }
                }

                if (message.reactions.isNotBlank()) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FeaturePolicy.reactionCounts(message.reactions)
                            .forEach { (emoji, count) ->
                                Surface(
                                    shape = RoundedCornerShape(50),
                                    color = insetColor,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(50))
                                        .clickable { onToggleReaction(emoji) }
                                ) {
                                    Text(
                                        text = "$emoji $count",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = contentColor,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                    )
                                }
                            }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (message.expiresAt != null) {
                        Icon(
                            Icons.Filled.Timer,
                            contentDescription = stringResource(R.string.common_disappearing_messages),
                            tint = metaColor,
                            modifier = Modifier.size(12.dp)
                        )
                        Spacer(Modifier.width(4.dp))
                    }
                    if (viewCount > 0) {
                        Text(
                            text = stringResource(R.string.msg_views, viewCount),
                            style = MaterialTheme.typography.labelSmall,
                            color = metaColor
                        )
                        Spacer(Modifier.width(4.dp))
                    }
                    if (message.editedAt > 0L) {
                        Text(
                            text = stringResource(R.string.msg_edited_marker),
                            style = MaterialTheme.typography.labelSmall,
                            color = metaColor
                        )
                        Spacer(Modifier.width(4.dp))
                    }
                    if (seenAtMs > 0L) {
                        Text(
                            text = stringResource(
                                R.string.msg_seen_at, formatMessageTime(seenAtMs)
                            ),
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = metaColor
                        )
                        Spacer(Modifier.width(4.dp))
                    }
                    Text(
                        text = formatMessageTime(message.timestamp),
                        style = MaterialTheme.typography.labelSmall,
                        color = metaColor
                    )
                    if (fromMe) {
                        Spacer(Modifier.width(4.dp))
                        DeliveryStatusIcon(
                            deliveryStatus = message.deliveryStatus,
                            tint = metaColor,
                            readTint = scheme.secondary
                        )
                        if (message.deliveryStatus == "FAILED") {
                            Spacer(Modifier.width(4.dp))
                            Text(
                                text = stringResource(R.string.chat_status_failed),
                                style = MaterialTheme.typography.labelSmall,
                                color = contentColor
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AttachTile(
    icon: ImageVector,
    label: String,
    color: Color,
    testTag: String? = null,
    onClick: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
        modifier = Modifier.width(76.dp)
    ) {
        Surface(
            shape = CircleShape,
            color = color.copy(alpha = 0.16f),
            modifier = Modifier
                .size(56.dp)
                .clip(CircleShape)
                .clickable(onClick = onClick)
                .then(if (testTag != null) Modifier.testTag(testTag) else Modifier)
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(icon, contentDescription = label, tint = color, modifier = Modifier.size(26.dp))
            }
        }
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = scheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Reply
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.DoneAll
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.PlayCircle
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.filled.ScreenShare
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import coil.compose.AsyncImage
import com.example.crypto.QuantumCryptoEngine
import com.example.data.local.ChatEntity
import com.example.data.local.LocalIdentityEntity
import com.example.data.local.MessageEntity
import com.example.data.local.MessageType
import com.example.media.VoiceNoteRecorder
import com.example.p2p.FileChunker
import com.example.ui.components.NodeAvatar
import com.example.ui.components.StatusPill
import com.example.ui.components.formatRelativeTime
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.JamiTeal
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianBg
import com.example.ui.theme.ObsidianSurfaceHigh
import com.example.ui.theme.QuantumCyan
import com.example.ui.theme.SignalBubbleIncoming
import com.example.ui.theme.SignalBubbleOutgoing
import com.example.ui.theme.SignalCobaltBright
import com.example.ui.theme.SignalOutline
import com.example.ui.theme.SignalSurface
import com.example.ui.theme.SignalSurfaceHigh
import com.example.ui.theme.TorViolet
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
    modifier: Modifier = Modifier
) {
    if (showBackButton) {
        BackHandler(onBack = onBack)
    }

    val context = LocalContext.current
    val listState = rememberLazyListState()
    var draftText by remember { mutableStateOf("") }
    var replyTarget by remember { mutableStateOf<MessageEntity?>(null) }
    var showTimerMenu by remember { mutableStateOf(false) }
    var showLedgerSheet by remember { mutableStateOf(false) }
    var selectedMessageForActions by remember { mutableStateOf<MessageEntity?>(null) }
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

    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.lastIndex)
        }
    }

    val pinnedMessage = remember(messages) { messages.lastOrNull { it.isPinned } }
    val sasEmojis = remember(identity?.nodeId, chat.peerNodeId) {
        QuantumCryptoEngine.deriveSasEmojis(
            identity?.nodeId ?: "local",
            chat.peerNodeId ?: chat.chatId
        ).joinToString(" ")
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = SignalSurface
                ),
                navigationIcon = {
                    if (showBackButton) {
                        IconButton(onClick = onBack, modifier = Modifier.testTag("chat_back_button")) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back to chats")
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
                                showLedgerSheet = true
                            }
                            .padding(vertical = 4.dp, horizontal = 4.dp)
                    ) {
                        NodeAvatar(
                            title = chat.title,
                            accentHex = chat.avatarColorHex,
                            chatType = chat.type,
                            size = 38.dp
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
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Icon(
                                    Icons.Filled.Lock,
                                    contentDescription = null,
                                    tint = JamiTeal,
                                    modifier = Modifier.size(11.dp)
                                )
                                Text(
                                    text = "$sasEmojis • Blk #${chat.blockHeight}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = JamiTeal,
                                    maxLines = 1
                                )
                            }
                        }
                    }
                },
                actions = {
                    IconButton(
                        onClick = onStartVideoCall,
                        modifier = Modifier.testTag("video_call_button")
                    ) {
                        Icon(Icons.Filled.Videocam, contentDescription = "4K video call")
                    }
                    IconButton(
                        onClick = onStartAudioCall,
                        modifier = Modifier.testTag("audio_call_button")
                    ) {
                        Icon(Icons.Filled.Call, contentDescription = "Audio call")
                    }
                    IconButton(
                        onClick = onStartScreenShare,
                        modifier = Modifier.testTag("screen_share_button")
                    ) {
                        Icon(Icons.Filled.ScreenShare, contentDescription = "Screen share")
                    }
                    Box {
                        IconButton(
                            onClick = { showTimerMenu = true },
                            modifier = Modifier.testTag("self_destruct_button")
                        ) {
                            Icon(
                                Icons.Filled.Timer,
                                contentDescription = "Disappearing message timer",
                                tint = if (chat.selfDestructSeconds > 0) TorViolet else MaterialTheme.colorScheme.onSurface
                            )
                        }
                        DropdownMenu(
                            expanded = showTimerMenu,
                            onDismissRequest = { showTimerMenu = false }
                        ) {
                            listOf(
                                0 to "Disappearing: Off",
                                15 to "15 seconds",
                                60 to "1 minute",
                                3600 to "1 hour"
                            ).forEach { (sec, label) ->
                                DropdownMenuItem(
                                    text = { Text(label) },
                                    onClick = {
                                        showTimerMenu = false
                                        onSetSelfDestruct(sec)
                                    }
                                )
                            }
                        }
                    }
                    IconButton(
                        onClick = {
                            onVerifyBlockchain()
                            showLedgerSheet = true
                        },
                        modifier = Modifier.testTag("blockchain_ledger_button")
                    ) {
                        Icon(
                            Icons.Filled.Shield,
                            contentDescription = "Inspect blockchain ledger",
                            tint = SignalCobaltBright
                        )
                    }
                }
            )
        },
        bottomBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(SignalSurface)
                    .navigationBarsPadding()
                    .imePadding()
                    .padding(horizontal = 10.dp, vertical = 8.dp)
            ) {
                if (replyTarget != null) {
                    Surface(
                        color = SignalSurfaceHigh,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 6.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                Icons.AutoMirrored.Filled.Reply,
                                contentDescription = null,
                                tint = SignalCobaltBright,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = replyTarget?.content ?: "",
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(onClick = { replyTarget = null }) {
                                Icon(Icons.Filled.Close, contentDescription = "Cancel reply", modifier = Modifier.size(16.dp))
                            }
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    IconButton(
                        onClick = {
                            photoPickerLauncher.launch(
                                PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo)
                            )
                        },
                        modifier = Modifier.testTag("attach_photo_button")
                    ) {
                        Icon(
                            Icons.Filled.Image,
                            contentDescription = "Pick photo or video",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(
                        onClick = { filePickerLauncher.launch(arrayOf("*/*")) },
                        modifier = Modifier.testTag("attach_file_button")
                    ) {
                        Icon(
                            Icons.Filled.AttachFile,
                            contentDescription = "Share file to Swarm",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    OutlinedTextField(
                        value = draftText,
                        onValueChange = { draftText = it },
                        placeholder = {
                            Text(if (isRecordingVoice) "Recording voice note..." else "Signal • Jami P2P message")
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("message_input"),
                        maxLines = 4,
                        shape = RoundedCornerShape(26.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = SignalSurfaceHigh,
                            unfocusedContainerColor = SignalSurfaceHigh,
                            focusedBorderColor = SignalCobaltBright.copy(alpha = 0.55f),
                            unfocusedBorderColor = Color.Transparent
                        )
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    if (draftText.isNotBlank()) {
                        Surface(
                            shape = CircleShape,
                            color = SignalCobaltBright,
                            modifier = Modifier.size(48.dp)
                        ) {
                            IconButton(
                                onClick = {
                                    onSendText(draftText, replyTarget)
                                    draftText = ""
                                    replyTarget = null
                                },
                                modifier = Modifier
                                    .fillMaxSize()
                                    .testTag("send_message_button")
                            ) {
                                Icon(
                                    Icons.AutoMirrored.Filled.Send,
                                    contentDescription = "Send encrypted message",
                                    tint = Color.White
                                )
                            }
                        }
                    } else {
                        Surface(
                            shape = CircleShape,
                            color = if (isRecordingVoice) CrimsonAlert else SignalSurfaceHigh,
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
                                    contentDescription = if (isRecordingVoice) "Stop and send voice note" else "Record voice note",
                                    tint = if (isRecordingVoice) Color.White else JamiTeal
                                )
                            }
                        }
                    }
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            if (pinnedMessage != null) {
                Surface(
                    color = SignalSurfaceHigh,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            Icons.Filled.PushPin,
                            contentDescription = "Pinned",
                            tint = JamiTeal,
                            modifier = Modifier.size(16.dp)
                        )
                        Text(
                            text = "Pinned: ${pinnedMessage.content}",
                            style = MaterialTheme.typography.bodySmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 12.dp),
                contentPadding = PaddingValues(vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                items(messages, key = { it.messageId }) { msg ->
                    MessageBubble(
                        message = msg,
                        isPlayingVoice = playingVoicePath == msg.attachmentUri?.removePrefix("file://"),
                        onLongPress = { selectedMessageForActions = msg },
                        onToggleReaction = { emoji -> onToggleReaction(msg, emoji) },
                        onOpenImage = { uri -> previewImageUri = uri },
                        onPlayVideo = onPlayVideoInVlc,
                        onToggleVoicePlay = { path ->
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

    previewImageUri?.let { imgUri ->
        Dialog(
            onDismissRequest = { previewImageUri = null },
            properties = DialogProperties(usePlatformDefaultWidth = false)
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(ObsidianBg.copy(alpha = 0.96f))
                    .clickable { previewImageUri = null },
                contentAlignment = Alignment.Center
            ) {
                AsyncImage(
                    model = if (imgUri.startsWith("/")) File(imgUri) else imgUri,
                    contentDescription = "Full screen image preview",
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
                    Icon(Icons.Filled.Close, contentDescription = "Close image preview", tint = Color.White)
                }
            }
        }
    }

    // Message Actions Sheet (Reply, React, Pin)
    selectedMessageForActions?.let { targetMsg ->
        ModalBottomSheet(onDismissRequest = { selectedMessageForActions = null }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text("Message Block #${targetMsg.blockIndex}", style = MaterialTheme.typography.titleMedium)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceEvenly
                ) {
                    listOf("\uD83D\uDD25", "\u26A1", "\uD83D\uDC4D", "\uD83D\uDEE1\uFE0F", "\u2764\uFE0F").forEach { emoji ->
                        Surface(
                            shape = CircleShape,
                            color = ObsidianSurfaceHigh,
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
                        replyTarget = targetMsg
                        selectedMessageForActions = null
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.AutoMirrored.Filled.Reply, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Reply")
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
                    Text(if (targetMsg.isPinned) "Unpin Message" else "Pin Message")
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }

    // Safety Number + Quantum Blockchain Hash-Chain Ledger Verification Sheet
    if (showLedgerSheet) {
        ModalBottomSheet(onDismissRequest = { showLedgerSheet = false }) {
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
                    Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = JamiTeal)
                    Text("Safety Number & Ledger", style = MaterialTheme.typography.titleLarge)
                }
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = SignalSurfaceHigh,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("SAS Verification Emojis", style = MaterialTheme.typography.labelSmall, color = JamiTeal)
                        Text(sasEmojis, style = MaterialTheme.typography.headlineSmall)
                    }
                }
                chainVerification?.let { res ->
                    StatusPill(
                        label = if (res.isIntact) {
                            "CHAIN INTACT • ${res.verifiedBlocks}/${res.totalBlocks} BLOCKS VERIFIED"
                        } else {
                            "TAMPER DETECTED AT BLOCK #${res.brokenAtBlockIndex}"
                        },
                        color = if (res.isIntact) MeshEmerald else CrimsonAlert,
                        leadingIcon = {
                            Icon(
                                if (res.isIntact) Icons.Filled.CheckCircle else Icons.Filled.Warning,
                                contentDescription = null,
                                tint = if (res.isIntact) MeshEmerald else CrimsonAlert,
                                modifier = Modifier.size(14.dp)
                            )
                        }
                    )
                }
                Text(
                    text = "Head Hash: ${chat.chainHeadHash.take(36)}...",
                    style = MaterialTheme.typography.labelMedium,
                    color = QuantumCyan
                )
                Text(
                    text = "Algorithm: ML-KEM-768 + ECDH P-256 + AES-256-GCM + SHA-256 Chain",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                messages.takeLast(5).reversed().forEach { b ->
                    Surface(
                        color = ObsidianSurfaceHigh,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(10.dp)) {
                            Text(
                                text = "Block #${b.blockIndex} • ${b.senderName}",
                                style = MaterialTheme.typography.labelMedium,
                                color = JamiTeal
                            )
                            Text(
                                text = "Hash: ${b.blockHash.take(28)}...",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = "Prev: ${b.prevBlockHash.take(28)}...",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun MessageBubble(
    message: MessageEntity,
    isPlayingVoice: Boolean,
    onLongPress: () -> Unit,
    onToggleReaction: (String) -> Unit,
    onOpenImage: (String) -> Unit,
    onPlayVideo: (String, String) -> Unit,
    onToggleVoicePlay: (String) -> Unit
) {
    if (message.messageType == MessageType.SYSTEM || message.messageType == MessageType.CALL_LOG) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 4.dp),
            contentAlignment = Alignment.Center
        ) {
            StatusPill(
                label = "${message.content} • #${message.blockIndex}",
                color = if (message.messageType == MessageType.CALL_LOG) JamiTeal else MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        return
    }

    val align = if (message.isFromMe) Alignment.End else Alignment.Start
    val bubbleShape = RoundedCornerShape(
        topStart = 18.dp,
        topEnd = 18.dp,
        bottomStart = if (message.isFromMe) 18.dp else 4.dp,
        bottomEnd = if (message.isFromMe) 4.dp else 18.dp
    )
    val bubbleColor = if (message.isFromMe) SignalBubbleOutgoing else SignalBubbleIncoming
    val primaryTextColor = if (message.isFromMe) Color.White else MaterialTheme.colorScheme.onSurface
    val metaTextColor = if (message.isFromMe) Color.White.copy(alpha = 0.78f) else MaterialTheme.colorScheme.onSurfaceVariant

    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = align
    ) {
        Surface(
            color = bubbleColor,
            shape = bubbleShape,
            border = if (message.isFromMe) null else BorderStroke(1.dp, SignalOutline.copy(alpha = 0.45f)),
            modifier = Modifier
                .widthIn(max = 312.dp)
                .clip(bubbleShape)
                .combinedClickable(
                    onClick = {},
                    onLongClick = onLongPress
                )
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if (!message.isFromMe) {
                    Text(
                        text = message.senderName,
                        style = MaterialTheme.typography.labelMedium,
                        color = JamiTeal
                    )
                }

                if (!message.replyToPreview.isNullOrBlank()) {
                    Surface(
                        color = if (message.isFromMe) Color.Black.copy(alpha = 0.22f) else SignalSurfaceHigh,
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "↩ ${message.replyToPreview}",
                            style = MaterialTheme.typography.bodySmall,
                            color = metaTextColor,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }

                when (message.messageType) {
                    MessageType.IMAGE -> {
                        val uri = message.attachmentUri
                        if (!uri.isNullOrBlank()) {
                            AsyncImage(
                                model = if (uri.startsWith("/")) File(uri) else uri,
                                contentDescription = message.attachmentName ?: "Photo",
                                contentScale = ContentScale.Crop,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(190.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable { onOpenImage(uri) }
                            )
                        } else {
                            Surface(
                                color = Color.Black.copy(alpha = 0.25f),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(110.dp)
                            ) {
                                Row(
                                    modifier = Modifier.padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.Center
                                ) {
                                    CircularProgressIndicator(modifier = Modifier.size(20.dp), color = JamiTeal)
                                    Spacer(Modifier.width(10.dp))
                                    Text("Receiving encrypted photo...", style = MaterialTheme.typography.labelMedium, color = primaryTextColor)
                                }
                            }
                        }
                        if (message.content.isNotBlank()) {
                            Text(text = message.content, style = MaterialTheme.typography.bodyMedium, color = primaryTextColor)
                        }
                    }
                    MessageType.VIDEO -> {
                        val uri = message.attachmentUri
                        val title = message.attachmentName ?: message.content.ifBlank { "Video" }
                        Surface(
                            color = Color.Black.copy(alpha = 0.24f),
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
                                        contentDescription = "Play video in VLC",
                                        tint = Color.White,
                                        modifier = Modifier.size(40.dp)
                                    )
                                } else {
                                    CircularProgressIndicator(modifier = Modifier.size(28.dp), color = JamiTeal)
                                }
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = title,
                                        style = MaterialTheme.typography.titleSmall,
                                        color = primaryTextColor,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = if (!uri.isNullOrBlank()) {
                                            val sz = FileChunker.formatBytes(message.attachmentSizeBytes)
                                            if (message.attachmentSizeBytes > 0L) "$sz • Tap to play" else "Tap to play"
                                        } else {
                                            "Receiving video from peer..."
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = JamiTeal
                                    )
                                }
                            }
                        }
                    }
                    MessageType.FILE -> {
                        val uri = message.attachmentUri
                        val fileName = message.attachmentName ?: "Attachment"
                        val lower = fileName.lowercase()
                        val isPlayableMedia = !uri.isNullOrBlank() && (
                            lower.endsWith(".mp4") || lower.endsWith(".mkv") || lower.endsWith(".webm") ||
                                lower.endsWith(".mov") || lower.endsWith(".avi") || lower.endsWith(".m4a") ||
                                lower.endsWith(".mp3") || lower.endsWith(".aac") || lower.endsWith(".flac")
                            )
                        Surface(
                            color = Color.Black.copy(alpha = 0.24f),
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
                                        Icon(Icons.Filled.PlayCircle, contentDescription = "Play media", tint = Color.White)
                                    }
                                } else {
                                    Icon(Icons.Filled.Description, contentDescription = null, tint = JamiTeal)
                                }
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = fileName,
                                        style = MaterialTheme.typography.titleSmall,
                                        color = primaryTextColor,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = if (!uri.isNullOrBlank()) {
                                            FileChunker.formatBytes(message.attachmentSizeBytes)
                                        } else {
                                            "Receiving file chunks..."
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = JamiTeal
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
                                    imageVector = if (isPlayingVoice) Icons.Filled.Pause else Icons.Filled.PlayArrow,
                                    contentDescription = "Play voice note",
                                    tint = if (!voiceUri.isNullOrBlank()) Color.White else metaTextColor
                                )
                            }
                            Icon(
                                imageVector = Icons.Filled.GraphicEq,
                                contentDescription = null,
                                tint = JamiTeal
                            )
                            Text(
                                text = if (!voiceUri.isNullOrBlank()) {
                                    "Voice note • ${message.voiceDurationSec}s"
                                } else {
                                    "Receiving voice note..."
                                },
                                style = MaterialTheme.typography.labelMedium,
                                color = primaryTextColor
                            )
                        }
                    }
                    else -> {
                        Text(
                            text = message.content,
                            style = MaterialTheme.typography.bodyLarge,
                            color = primaryTextColor
                        )
                    }
                }

                // Reactions row
                if (message.reactions.isNotBlank()) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        message.reactions.split(",").forEach { pair ->
                            val parts = pair.split(":")
                            if (parts.size == 2) {
                                Surface(
                                    shape = RoundedCornerShape(50),
                                    color = SignalSurfaceHigh,
                                    modifier = Modifier
                                        .minimumInteractiveComponentSize()
                                        .clip(RoundedCornerShape(50))
                                        .clickable { onToggleReaction(parts[0]) }
                                ) {
                                    Text(
                                        text = "${parts[0]} ${parts[1]}",
                                        style = MaterialTheme.typography.labelSmall,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                    )
                                }
                            }
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "#${message.blockIndex} • ${formatRelativeTime(message.timestamp)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = metaTextColor
                    )
                    if (message.isFromMe) {
                        Spacer(Modifier.width(4.dp))
                        Icon(
                            Icons.Filled.DoneAll,
                            contentDescription = "Delivered",
                            tint = Color.White.copy(alpha = 0.85f),
                            modifier = Modifier.size(13.dp)
                        )
                    }
                    if (message.expiresAt != null) {
                        Spacer(Modifier.width(6.dp))
                        Icon(
                            Icons.Filled.Timer,
                            contentDescription = "Disappearing",
                            tint = TorViolet,
                            modifier = Modifier.size(12.dp)
                        )
                    }
                }
            }
        }
    }
}

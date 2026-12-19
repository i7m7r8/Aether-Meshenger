package com.example

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChatBubble
import androidx.compose.material.icons.filled.AccountCircle
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.outlined.ChatBubbleOutline
import androidx.compose.material.icons.outlined.AccountCircle
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.TextButton
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.data.local.ContactRequestDirection
import com.example.data.local.ContactRequestStatus
import com.example.data.repository.OutboxDiagnostics
import com.example.media.CallNotificationManager
import com.example.update.UpdateState
import com.example.ui.AetherViewModel
import com.example.ui.components.MyQrCardSheet
import com.example.ui.screens.CallScreen
import com.example.ui.screens.ChatDetailScreen
import com.example.ui.screens.ChatsScreen
import com.example.ui.screens.IncomingCallScreen
import com.example.ui.screens.MeshVpnScreen
import com.example.ui.screens.NodeTorScreen
import com.example.ui.screens.QrScannerScreen
import com.example.ui.screens.SwarmScreen
import com.example.ui.screens.VlcPlayerScreen
import com.example.ui.theme.AetherMeshTheme
import com.example.ui.theme.CrimsonAlert

enum class RootTab(
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
) {
    CHATS(R.string.tab_chats, Icons.Filled.ChatBubble, Icons.Outlined.ChatBubbleOutline),
    SWARM(R.string.tab_files, Icons.Filled.Folder, Icons.Outlined.Folder),
    MESH_VPN(R.string.tab_mesh_vpn, Icons.Filled.Hub, Icons.Outlined.Hub),
    NODE_TOR(R.string.tab_account, Icons.Filled.AccountCircle, Icons.Outlined.AccountCircle)
}

class MainActivity : ComponentActivity() {

    private var boundViewModel: AetherViewModel? = null
    private var selectChatsTabCallback: (() -> Unit)? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        CallNotificationManager.ensureChannels(this)
        setContent {
            val vm: AetherViewModel = viewModel()
            boundViewModel = vm
            val settings by vm.settings.collectAsStateWithLifecycle()

            LaunchedEffect(settings.screenshotProtection) {
                if (settings.screenshotProtection) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }

            AetherMeshTheme(
                darkTheme = when (settings.themeMode) {
                    "dark" -> true
                    "light" -> false
                    else -> androidx.compose.foundation.isSystemInDarkTheme()
                },
                torModeActive = settings.torParanoidMode
            ) {
                val density = LocalDensity.current
                CompositionLocalProvider(
                    LocalDensity provides Density(
                        density = density.density,
                        fontScale = density.fontScale *
                            settings.fontScalePercent / 100f
                    )
                ) {
                    AetherMeshRoot(
                        vm = vm,
                        initialIntent = intent,
                        onRegisterSelectChatsTab = { cb ->
                            selectChatsTabCallback = cb
                        }
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        boundViewModel?.handleNotificationIntent(intent) {
            selectChatsTabCallback?.invoke()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AetherMeshRoot(
    vm: AetherViewModel,
    initialIntent: Intent?,
    onRegisterSelectChatsTab: (() -> Unit) -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    val identity by vm.identity.collectAsStateWithLifecycle()
    val peers by vm.peers.collectAsStateWithLifecycle()
    val queuedReasons by vm.queuedReasons.collectAsStateWithLifecycle()
    val outboxEntries by vm.outboxEntries.collectAsStateWithLifecycle()
    val keyChangeWarning by vm.keyChangeWarning.collectAsStateWithLifecycle()
    val notificationWarning by vm.notificationWarning.collectAsStateWithLifecycle()
    val identityChangedWarning by vm.identityChangedWarning.collectAsStateWithLifecycle()
    val filteredChats by vm.filteredChats.collectAsStateWithLifecycle()
    val contactRequests by vm.contactRequests.collectAsStateWithLifecycle()
    val pendingIncomingRequests by vm.pendingIncomingRequests.collectAsStateWithLifecycle()
    val showRequestsSheet by vm.showRequestsSheet.collectAsStateWithLifecycle()
    val swarmFiles by vm.swarmFiles.collectAsStateWithLifecycle()
    val downloads by vm.downloads.collectAsStateWithLifecycle()
    val settings by vm.settings.collectAsStateWithLifecycle()
    val p2pTelemetry by vm.p2pTelemetry.collectAsStateWithLifecycle()
    val globalEndpoint by vm.globalEndpoint.collectAsStateWithLifecycle()
    val torState by vm.torState.collectAsStateWithLifecycle()
    val vpnState by vm.vpnState.collectAsStateWithLifecycle()
    val selectedFolder by vm.selectedFolder.collectAsStateWithLifecycle()
    val searchQuery by vm.searchQuery.collectAsStateWithLifecycle()
    val activeChatId by vm.activeChatId.collectAsStateWithLifecycle()
    val activeChat by vm.activeChat.collectAsStateWithLifecycle()
    val activeMessages by vm.activeMessages.collectAsStateWithLifecycle()
    val chainVerification by vm.chainVerification.collectAsStateWithLifecycle()
    val callOverlay by vm.callOverlay.collectAsStateWithLifecycle()
    val incomingCall by vm.incomingCall.collectAsStateWithLifecycle()
    val micAmplitude by vm.micAmplitude.collectAsStateWithLifecycle()
    val vlcPlayback by vm.vlcPlayback.collectAsStateWithLifecycle()
    val torrentStatus by vm.torrentStatus.collectAsStateWithLifecycle()
    val showQrScanner by vm.showQrScanner.collectAsStateWithLifecycle()
    val showMyQrSheet by vm.showMyQrSheet.collectAsStateWithLifecycle()
    val updateState by vm.updateState.collectAsStateWithLifecycle()
    val typingByChat by vm.typingByChat.collectAsStateWithLifecycle()
    val showArchived by vm.showArchived.collectAsStateWithLifecycle()
    val messageSearchResults by vm.messageSearchResults.collectAsStateWithLifecycle()
    val peerSearchResults by vm.peerSearchResults.collectAsStateWithLifecycle()
    val pendingDeepLink by vm.pendingDeepLink.collectAsStateWithLifecycle()
    val ledgerWarning by vm.ledgerWarning.collectAsStateWithLifecycle()
    val groupMembersState = remember(activeChatId) {
        vm.observeGroupMembers(activeChatId ?: "")
    }.collectAsStateWithLifecycle(
        initialValue = emptyList<com.example.data.local.GroupMemberEntity>()
    )
    val groupMembers = groupMembersState.value
    val messageReadsState = remember(activeChatId) {
        vm.observeMessageReads(activeChatId ?: "")
    }.collectAsStateWithLifecycle(
        initialValue = emptyList<com.example.data.local.MessageReadEntity>()
    )
    val messageReads = messageReadsState.value
    LaunchedEffect(activeChatId, activeMessages.size) {
        activeChatId?.let { vm.markChatRead(it) }
    }

    var currentTab by rememberSaveable { mutableStateOf(RootTab.CHATS) }
    val snackbarHostState = remember { SnackbarHostState() }

    // Shared builder via ViewModel/repository (newest non-blank
    // lastError + per-row detail); no duplicate logic here.
    fun diagnosticsFor(peerNodeId: String?): OutboxDiagnostics? =
        vm.diagnosticsFor(peerNodeId)
    fun contactStateFor(peerNodeId: String?): String? {
        if (peerNodeId.isNullOrBlank()) return null
        val req = contactRequests.firstOrNull {
            it.peerNodeId == peerNodeId &&
                it.direction == ContactRequestDirection.OUTGOING &&
                it.status == ContactRequestStatus.PENDING
        } ?: return null
        val queued = outboxEntries.any {
            it.peerNodeId == peerNodeId && it.frameType == "CONTACT_REQ"
        }
        return if (queued) "QUEUED" else "AWAITING_ACCEPT"
    }

    // Crash evidence from the previous process (Java trace and/or system
    // exit reason for native/FGS kills), shown once with Copy + Share.
    var crashReport by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) {
        crashReport = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching { CrashCapture.consumePendingReport(context) }.getOrNull()
        }
    }
    crashReport?.let { report ->
        AlertDialog(
            onDismissRequest = { crashReport = null },
            title = { Text(stringResource(R.string.crash_report_title)) },
            text = {
                Column {
                    Text(stringResource(R.string.crash_report_body))
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = report,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier
                            .heightIn(max = 360.dp)
                            .verticalScroll(rememberScrollState())
                    )
                    Spacer(Modifier.height(8.dp))
                    Row {
                        TextButton(onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE)
                                as? ClipboardManager
                            cm?.setPrimaryClip(ClipData.newPlainText("crash", report))
                            vm.emitSnackbar(context.getString(R.string.crash_copied))
                        }) { Text(stringResource(R.string.crash_copy)) }
                        TextButton(onClick = {
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_SUBJECT, context.getString(R.string.crash_report_title))
                                putExtra(Intent.EXTRA_TEXT, report)
                            }
                            runCatching {
                                context.startActivity(Intent.createChooser(send, null))
                            }
                        }) { Text(stringResource(R.string.crash_share)) }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { crashReport = null }) {
                    Text(stringResource(R.string.crash_close))
                }
            }
        )
    }

    UpdateDialog(
        state = updateState,
        onDownload = { vm.downloadAndInstallUpdate(it) },
        onDismiss = { vm.dismissUpdate() }
    )

    pendingDeepLink?.let { parsed ->
        AlertDialog(
            onDismissRequest = { vm.dismissDeepLink() },
            title = { Text(stringResource(R.string.deep_link_title)) },
            text = {
                Column {
                    Text(parsed.displayName)
                    Text(parsed.nodeId.take(16))
                    if (parsed.fingerprint.isNotBlank()) {
                        Text(
                            stringResource(
                                R.string.deep_link_fingerprint,
                                parsed.fingerprint
                            )
                        )
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    vm.confirmDeepLink { chatId ->
                        currentTab = RootTab.CHATS
                        vm.openChat(chatId)
                    }
                }) { Text(stringResource(R.string.action_create)) }
            },
            dismissButton = {
                TextButton(onClick = { vm.dismissDeepLink() }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }

    LaunchedEffect(notificationWarning) {
        notificationWarning?.let { msg ->
            val result = snackbarHostState.showSnackbar(
                message = msg, actionLabel = context.getString(R.string.action_settings), withDismissAction = true
            )
            if (result == androidx.compose.material3.SnackbarResult.ActionPerformed) {
                runCatching {
                    val intent = android.content.Intent(
                        android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS
                    ).putExtra(
                        android.provider.Settings.EXTRA_APP_PACKAGE, context.packageName
                    )
                    context.startActivity(intent)
                }
            }
        }
    }
    LaunchedEffect(identityChangedWarning) {
        identityChangedWarning?.let { snackbarHostState.showSnackbar(it) }
    }
    LaunchedEffect(keyChangeWarning) {
        keyChangeWarning?.let { snackbarHostState.showSnackbar(it) }
    }
    LaunchedEffect(Unit) {
        onRegisterSelectChatsTab { currentTab = RootTab.CHATS }
        vm.handleNotificationIntent(initialIntent) { currentTab = RootTab.CHATS }
    }

    LaunchedEffect(currentTab) {
        vm.setForegroundContext(
            inForeground = lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED),
            chatsTabSelected = currentTab == RootTab.CHATS
        )
    }

    DisposableEffect(lifecycleOwner, currentTab) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> vm.setForegroundContext(true, currentTab == RootTab.CHATS)
                Lifecycle.Event.ON_PAUSE -> vm.setForegroundContext(false, currentTab == RootTab.CHATS)
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            vm.onNotificationPermissionGranted()
        }
    }

    // Call permission gate: mic/camera must be granted BEFORE engine/FGS
    // setup. Previously the request happened inside CallScreen after the
    // offer, which created dead-media first calls and an FGS type-mask-0
    // process kill (camera granted, mic not, audio call).
    var pendingCallAction by remember { mutableStateOf<(() -> Unit)?>(null) }
    val callPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        val action = pendingCallAction
        pendingCallAction = null
        if (results[Manifest.permission.RECORD_AUDIO] == true) {
            action?.invoke()
        } else if (action != null) {
            vm.emitSnackbar(context.getString(R.string.mic_permission_required))
        }
    }
    fun gatedCall(isVideo: Boolean, action: () -> Unit) {
        val needed = buildList {
            if (ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                add(Manifest.permission.RECORD_AUDIO)
            }
            if (isVideo && ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
                add(Manifest.permission.CAMERA)
            }
        }
        if (needed.isEmpty()) action() else {
            pendingCallAction = action
            callPermissionLauncher.launch(needed.toTypedArray())
        }
    }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            vm.onNotificationPermissionGranted()
        }
        vm.snackbarEvents.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    val allChats by vm.allChats.collectAsStateWithLifecycle()
    val totalChatBadge = remember(allChats, pendingIncomingRequests) {
        allChats.sumOf { it.unreadCount } + pendingIncomingRequests.size
    }
    val callEglContext by vm.callEglContext.collectAsStateWithLifecycle()
    val localVideoTrack by vm.localVideoTrack.collectAsStateWithLifecycle()
    val remoteVideoTrack by vm.remoteVideoTrack.collectAsStateWithLifecycle()

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val isExpanded = maxWidth >= 600.dp

        val activeVlc = vlcPlayback
        val activeInvite = incomingCall

        if (activeVlc != null) {
            VlcPlayerScreen(
                request = activeVlc,
                torrentStatus = torrentStatus,
                onStartMultiChunkDownload = { url, title, headers ->
                    vm.startMultiChunkDownload(url, title, headers)
                },
                onBack = vm::closeVlcPlayer
            )
        } else if (callOverlay.isActive) {
            CallScreen(
                callState = callOverlay,
                localNodeId = identity?.nodeId ?: "local-node",
                torParanoidMode = settings.torParanoidMode,
                micAmplitude = micAmplitude,
                eglContext = callEglContext,
                localVideoTrack = localVideoTrack,
                remoteVideoTrack = remoteVideoTrack,
                sasEmojis = vm.sasEmojisFor(callOverlay.peerNodeId),
                connectionState = callOverlay.connectionState,
                onPermissionsReady = vm::syncCallServiceIfPermitted,
                onToggleMute = vm::toggleCallMute,
                onToggleSpeaker = vm::toggleCallSpeaker,
                onToggleCamera = vm::toggleCallCamera,
                onToggleVideo = vm::toggleCallVideoEnabled,
                onScreenShareGranted = { code, data ->
                    vm.activateScreenShareWithProjection(code, data, callOverlay.peerName)
                },
                onStopScreenShare = vm::stopScreenShare,
                onDisposeCallEngine = vm::disposeCallEngine,
                onEndCall = vm::endCall
            )
        } else if (activeInvite != null) {
            IncomingCallScreen(
                invite = activeInvite,
                localNodeId = identity?.nodeId ?: "local-node",
                sasEmojis = vm.sasEmojisFor(activeInvite.peerNodeId),
                onAcceptAudio = { gatedCall(false) { vm.acceptIncomingCall(activeInvite, asVideo = false) } },
                onAcceptVideo = { gatedCall(true) { vm.acceptIncomingCall(activeInvite, asVideo = true) } },
                onDecline = { vm.declineIncomingCall(activeInvite) }
            )
        } else if (showQrScanner) {
            QrScannerScreen(
                torParanoidMode = settings.torParanoidMode,
                onPeerScanned = { parsed ->
                    vm.onQrPeerScanned(parsed) { chatId ->
                        currentTab = RootTab.CHATS
                        vm.openChat(chatId)
                    }
                },
                onScanError = vm::emitSnackbar,
                onBack = { vm.openQrScanner(false) }
            )
        } else if (!isExpanded && currentTab == RootTab.CHATS && activeChat != null) {
            val chat = activeChat!!
            ChatDetailScreen(
                chat = chat,
                messages = activeMessages,
                identity = identity,
                chainVerification = chainVerification,
                showBackButton = true,
                onBack = { vm.openChat(null) },
                onSendText = { text, reply -> vm.sendTextMessage(chat.chatId, text, reply) },
                onSendVoiceNote = { path, sec -> vm.sendVoiceNote(chat.chatId, path, sec) },
                onShareMediaOrFile = { uri, isImg -> vm.shareMediaOrFile(uri, chat.chatId, isImg) },
                onPlayVideoInVlc = { pathOrUri, title -> vm.openVlcPlayer(pathOrUri, title) },
                onToggleReaction = vm::toggleReaction,
                onTogglePin = vm::togglePinMessage,
                onSetSelfDestruct = { sec -> vm.setSelfDestruct(chat.chatId, sec) },
                onVerifyBlockchain = { vm.verifyBlockchain(chat.chatId) },
                onStartVideoCall = { gatedCall(true) { vm.startCall(chat, isVideo = true) } },
                onStartAudioCall = { gatedCall(false) { vm.startCall(chat, isVideo = false) } },
                onStartScreenShare = { gatedCall(false) { vm.startCall(chat, isVideo = false, isScreenShare = true) } },
                peerLastSeenAt = peers.firstOrNull { it.nodeId == chat.peerNodeId }?.lastSeenAt ?: 0L,
                queuedReason = chat.peerNodeId?.let { queuedReasons[it] },
                outboxDiagnostics = diagnosticsFor(chat.peerNodeId),
                contactState = contactStateFor(chat.peerNodeId),
                lastEndpoint = peers.firstOrNull { it.nodeId == chat.peerNodeId }
                    ?.let { "${it.ipAddress}:${it.port}" } ?: "",
                lastDiagnostic = vm.peerLastDiagnostic(chat.peerNodeId),
                onRetryNow = { vm.retryOutboxNow(chat.peerNodeId) },
                onEditMessage = vm::editMessage,
                onDeleteForEveryone = vm::deleteMessageForEveryone,
                onDeleteForMe = vm::deleteMessageForMe,
                dhtDiagnostic = vm.dhtDiagnosticsLine(),
                typingNames = typingByChat[chat.chatId]?.values?.map { t ->
                    peers.firstOrNull { it.nodeId == t.peerNodeId }?.displayName
                        ?: t.peerNodeId.take(8)
                } ?: emptyList<String>(),
                allChats = allChats,
                wallpaper = settings.chatWallpaper,
                fontScalePercent = settings.fontScalePercent,
                ledgerWarning = ledgerWarning,
                messageReads = messageReads,
                shareReadReceipts = settings.shareReadReceipts,
                onMediaViewed = vm::markMediaViewed,
                groupMembers = groupMembers,
                peerNames = peers.associate { it.nodeId to it.displayName },
                onTyping = { typing -> vm.sendTyping(chat.chatId, typing) },
                onDraftChange = { draft -> vm.setChatDraft(chat.chatId, draft) },
                onSendScheduled = { text, at ->
                    vm.sendTextMessage(chat.chatId, text, null, at)
                },
                onSendSticker = { emoji -> vm.sendSticker(chat.chatId, emoji) },
                onCreatePoll = { q, opts -> vm.createPoll(chat.chatId, q, opts) },
                onVotePoll = vm::votePoll,
                onForward = vm::forwardMessage,
                onExportChat = {
                    vm.exportChat(chat.chatId) { text ->
                        val send = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, chat.title)
                            putExtra(Intent.EXTRA_TEXT, text)
                        }
                        runCatching {
                            context.startActivity(Intent.createChooser(send, null))
                        }
                    }
                },
                onLedgerCrossCheck = { vm.requestLedgerCrossCheck(chat.chatId) },
                onRetryMedia = { msg -> vm.retryMediaDownload(msg.messageId) },
                onGroupAdmin = { action, target ->
                    vm.groupAdminAction(chat.chatId, action, target)
                }
            )
        } else {
            Scaffold(
                modifier = Modifier.fillMaxSize(),
                snackbarHost = { SnackbarHost(snackbarHostState) },
                bottomBar = {
                    if (!isExpanded) {
                        NavigationBar(
                            containerColor = MaterialTheme.colorScheme.surface
                        ) {
                            RootTab.entries.forEach { tab ->
                                val selected = currentTab == tab
                                NavigationBarItem(
                                    selected = selected,
                                    onClick = { currentTab = tab },
                                    icon = {
                                        if (tab == RootTab.CHATS && totalChatBadge > 0) {
                                            BadgedBox(
                                                badge = {
                                                    Badge(containerColor = CrimsonAlert) {
                                                        Text(totalChatBadge.toString(), color = Color.White)
                                                    }
                                                }
                                            ) {
                                                Icon(
                                                    imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                                    contentDescription = stringResource(tab.labelRes)
                                                )
                                            }
                                        } else {
                                            Icon(
                                                imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                                contentDescription = stringResource(tab.labelRes)
                                            )
                                        }
                                    },
                                    label = { Text(stringResource(tab.labelRes)) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = MaterialTheme.colorScheme.onPrimary,
                                        selectedTextColor = MaterialTheme.colorScheme.primary,
                                        indicatorColor = MaterialTheme.colorScheme.primary,
                                        unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                        unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                                    ),
                                    modifier = Modifier.testTag("nav_tab_${tab.name.lowercase()}")
                                )
                            }
                        }
                    }
                }
            ) { innerPadding ->
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    if (isExpanded) {
                        NavigationRail(
                            containerColor = MaterialTheme.colorScheme.surface
                        ) {
                            RootTab.entries.forEach { tab ->
                                val selected = currentTab == tab
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { currentTab = tab },
                                    icon = {
                                        if (tab == RootTab.CHATS && totalChatBadge > 0) {
                                            BadgedBox(
                                                badge = {
                                                    Badge(containerColor = CrimsonAlert) {
                                                        Text(totalChatBadge.toString(), color = Color.White)
                                                    }
                                                }
                                            ) {
                                                Icon(
                                                    imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                                    contentDescription = stringResource(tab.labelRes)
                                                )
                                            }
                                        } else {
                                            Icon(
                                                imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                                contentDescription = stringResource(tab.labelRes)
                                            )
                                        }
                                    },
                                    label = { Text(stringResource(tab.labelRes)) },
                                    colors = NavigationRailItemDefaults.colors(
                                        selectedIconColor = MaterialTheme.colorScheme.onPrimary,
                                        selectedTextColor = MaterialTheme.colorScheme.primary,
                                        indicatorColor = MaterialTheme.colorScheme.primary,
                                        unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                        unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                                    ),
                                    modifier = Modifier.testTag("rail_tab_${tab.name.lowercase()}")
                                )
                            }
                        }
                        VerticalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }

                    Box(modifier = Modifier.weight(1f).fillMaxHeight()) {
                        AnimatedContent(
                            targetState = currentTab,
                            transitionSpec = {
                                val forward = targetState.ordinal >= initialState.ordinal
                                (fadeIn(tween(220)) + slideInHorizontally(tween(220)) {
                                    if (forward) it / 14 else -it / 14
                                }) togetherWith (fadeOut(tween(160)) +
                                    slideOutHorizontally(tween(160)) {
                                        if (forward) -it / 14 else it / 14
                                    })
                            },
                            label = "root_tab_transition"
                        ) { tab ->
                        when (tab) {
                            RootTab.CHATS -> {
                                if (isExpanded) {
                                    Row(modifier = Modifier.fillMaxSize()) {
                                        ChatsScreen(
                                            chats = filteredChats,
                                            contactRequests = contactRequests,
                                            pendingIncomingRequests = pendingIncomingRequests,
                                            showRequestsSheet = showRequestsSheet,
                                            selectedFolder = selectedFolder,
                                            searchQuery = searchQuery,
                                            identity = identity,
                                            p2pTelemetry = p2pTelemetry,
                                            torState = torState,
                                            torParanoid = settings.torParanoidMode,
                                            vpnConnected = vpnState.isConnected,
                                            peerCount = peers.size,
                                            peers = peers,
                                            selectedChatId = activeChatId,
                                            onSelectFolder = vm::selectFolder,
                                            onSearchQueryChange = vm::updateSearchQuery,
                                            onOpenChat = vm::openChat,
                                            onCreateConversation = { title, type, ttl, members ->
                                                vm.createConversation(title, type, ttl, members) { vm.openChat(it) }
                                            },
                                            onAddDirectPeer = { name, ip, port, nodeId ->
                                                vm.addDirectPeer(name, ip, port, nodeId) { vm.openChat(it) }
                                            },
                                            onSendContactRequest = vm::sendContactRequest,
                                            onAcceptContactRequest = { reqId ->
                                                vm.acceptContactRequest(reqId) { chatId -> vm.openChat(chatId) }
                                            },
                                            onDeclineContactRequest = vm::declineContactRequest,
                                            onDeleteContactRequest = vm::deleteContactRequest,
                                            onOpenRequestsSheet = vm::openRequestsSheet,
                                            onOpenQrScanner = { vm.openQrScanner(true) },
                                            onOpenMyQrCard = { vm.openMyQrSheet(true) },
                                            typingChatIds = typingByChat.keys,
                                            typingNamesByChat = typingByChat.mapValues { (_, typists) ->
                                                typists.values.map { t ->
                                                    peers.firstOrNull { it.nodeId == t.peerNodeId }
                                                        ?.displayName ?: t.peerNodeId.take(8)
                                                }
                                            },
                                            showArchived = showArchived,
                                            onSetShowArchived = vm::setShowArchived,
                                            messageSearchResults = messageSearchResults,
                                            peerSearchResults = peerSearchResults,
                                            onChatPin = { c, v -> vm.setChatPinned(c.chatId, v) },
                                            onChatMute = { c, v -> vm.setChatMuted(c.chatId, v) },
                                            onChatArchive = { c, v -> vm.setChatArchived(c.chatId, v) },
                                            onChatDelete = { c -> vm.deleteChatLocal(c.chatId) },
                                            onChatLeave = { c -> vm.leaveChat(c.chatId) },
                                            onChatBlock = { c, v ->
                                                c.peerNodeId?.let { vm.setPeerBlocked(it, v) }
                                            },
                                            onChatNotifications = { c, v ->
                                                vm.setChatNotifications(c.chatId, v)
                                            },
                                            onChatFolder = { c, f ->
                                                vm.setChatCustomFolder(c.chatId, f)
                                            },
                                            modifier = Modifier.weight(0.44f)
                                        )
                                        VerticalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                        Box(modifier = Modifier.weight(0.56f).fillMaxHeight()) {
                                            val chat = activeChat
                                            if (chat != null) {
                                                ChatDetailScreen(
                                                    chat = chat,
                                                    messages = activeMessages,
                                                    identity = identity,
                                                    chainVerification = chainVerification,
                                                    showBackButton = false,
                                                    onBack = { vm.openChat(null) },
                                                    onSendText = { text, reply -> vm.sendTextMessage(chat.chatId, text, reply) },
                                                    onSendVoiceNote = { path, sec -> vm.sendVoiceNote(chat.chatId, path, sec) },
                                                    onShareMediaOrFile = { uri, isImg -> vm.shareMediaOrFile(uri, chat.chatId, isImg) },
                                                    onPlayVideoInVlc = { pathOrUri, title -> vm.openVlcPlayer(pathOrUri, title) },
                                                    onToggleReaction = vm::toggleReaction,
                                                    onTogglePin = vm::togglePinMessage,
                                                    onSetSelfDestruct = { sec -> vm.setSelfDestruct(chat.chatId, sec) },
                                                    onVerifyBlockchain = { vm.verifyBlockchain(chat.chatId) },
                                                    onStartVideoCall = { gatedCall(true) { vm.startCall(chat, isVideo = true) } },
                                                    onStartAudioCall = { gatedCall(false) { vm.startCall(chat, isVideo = false) } },
                                                    onStartScreenShare = { gatedCall(false) { vm.startCall(chat, isVideo = false, isScreenShare = true) } },
                                                    peerLastSeenAt = peers.firstOrNull { it.nodeId == chat.peerNodeId }?.lastSeenAt ?: 0L,
                                                    queuedReason = chat.peerNodeId?.let { queuedReasons[it] },
                                                    outboxDiagnostics = diagnosticsFor(chat.peerNodeId),
                                                    contactState = contactStateFor(chat.peerNodeId),
                                                    lastEndpoint = peers.firstOrNull { it.nodeId == chat.peerNodeId }
                                                        ?.let { "${it.ipAddress}:${it.port}" } ?: "",
                                                    lastDiagnostic = vm.peerLastDiagnostic(chat.peerNodeId),
                                                    onRetryNow = { vm.retryOutboxNow(chat.peerNodeId) },
                                                    onEditMessage = vm::editMessage,
                                                    onDeleteForEveryone = vm::deleteMessageForEveryone,
                                                    onDeleteForMe = vm::deleteMessageForMe,
                                                    dhtDiagnostic = vm.dhtDiagnosticsLine(),
                                                    typingNames = typingByChat[chat.chatId]?.values?.map { t ->
                                                        peers.firstOrNull { it.nodeId == t.peerNodeId }?.displayName
                                                            ?: t.peerNodeId.take(8)
                                                    } ?: emptyList<String>(),
                                                    allChats = allChats,
                                                    wallpaper = settings.chatWallpaper,
                                                    fontScalePercent = settings.fontScalePercent,
                                                    ledgerWarning = ledgerWarning,
                messageReads = messageReads,
                shareReadReceipts = settings.shareReadReceipts,
                onMediaViewed = vm::markMediaViewed,
                                                    groupMembers = groupMembers,
                                                    peerNames = peers.associate { it.nodeId to it.displayName },
                                                    onTyping = { typing -> vm.sendTyping(chat.chatId, typing) },
                                                    onDraftChange = { draft -> vm.setChatDraft(chat.chatId, draft) },
                                                    onSendScheduled = { text, at ->
                                                        vm.sendTextMessage(chat.chatId, text, null, at)
                                                    },
                                                    onSendSticker = { emoji -> vm.sendSticker(chat.chatId, emoji) },
                                                    onCreatePoll = { q, opts -> vm.createPoll(chat.chatId, q, opts) },
                                                    onVotePoll = vm::votePoll,
                                                    onForward = vm::forwardMessage,
                                                    onExportChat = {
                                                        vm.exportChat(chat.chatId) { text ->
                                                            val send = Intent(Intent.ACTION_SEND).apply {
                                                                type = "text/plain"
                                                                putExtra(Intent.EXTRA_SUBJECT, chat.title)
                                                                putExtra(Intent.EXTRA_TEXT, text)
                                                            }
                                                            runCatching {
                                                                context.startActivity(Intent.createChooser(send, null))
                                                            }
                                                        }
                                                    },
                                                    onLedgerCrossCheck = { vm.requestLedgerCrossCheck(chat.chatId) },
                                                    onRetryMedia = { msg -> vm.retryMediaDownload(msg.messageId) },
                                                    onGroupAdmin = { action, target ->
                                                        vm.groupAdminAction(chat.chatId, action, target)
                                                    }
                                                )
                                            } else {
                                                Box(
                                                    modifier = Modifier.fillMaxSize(),
                                                    contentAlignment = Alignment.Center
                                                ) {
                                                    Text(
                                                        text = stringResource(R.string.chat_select_empty),
                                                        style = MaterialTheme.typography.titleMedium,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                                    )
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    ChatsScreen(
                                        chats = filteredChats,
                                        contactRequests = contactRequests,
                                        pendingIncomingRequests = pendingIncomingRequests,
                                        showRequestsSheet = showRequestsSheet,
                                        selectedFolder = selectedFolder,
                                        searchQuery = searchQuery,
                                        identity = identity,
                                        p2pTelemetry = p2pTelemetry,
                                        torState = torState,
                                        torParanoid = settings.torParanoidMode,
                                        vpnConnected = vpnState.isConnected,
                                        peerCount = peers.size,
                                            peers = peers,
                                        selectedChatId = activeChatId,
                                        onSelectFolder = vm::selectFolder,
                                        onSearchQueryChange = vm::updateSearchQuery,
                                        onOpenChat = vm::openChat,
                                        onCreateConversation = { title, type, ttl, members ->
                                            vm.createConversation(title, type, ttl, members) { vm.openChat(it) }
                                        },
                                        onAddDirectPeer = { name, ip, port, nodeId ->
                                            vm.addDirectPeer(name, ip, port, nodeId) { vm.openChat(it) }
                                        },
                                        onSendContactRequest = vm::sendContactRequest,
                                        onAcceptContactRequest = { reqId ->
                                            vm.acceptContactRequest(reqId) { chatId -> vm.openChat(chatId) }
                                        },
                                        onDeclineContactRequest = vm::declineContactRequest,
                                        onDeleteContactRequest = vm::deleteContactRequest,
                                        onOpenRequestsSheet = vm::openRequestsSheet,
                                        onOpenQrScanner = { vm.openQrScanner(true) },
                                        onOpenMyQrCard = { vm.openMyQrSheet(true) },
                                        typingChatIds = typingByChat.keys,
                                            typingNamesByChat = typingByChat.mapValues { (_, typists) ->
                                                typists.values.map { t ->
                                                    peers.firstOrNull { it.nodeId == t.peerNodeId }
                                                        ?.displayName ?: t.peerNodeId.take(8)
                                                }
                                            },
                                        showArchived = showArchived,
                                        onSetShowArchived = vm::setShowArchived,
                                        messageSearchResults = messageSearchResults,
                                        peerSearchResults = peerSearchResults,
                                        onChatPin = { c, v -> vm.setChatPinned(c.chatId, v) },
                                        onChatMute = { c, v -> vm.setChatMuted(c.chatId, v) },
                                        onChatArchive = { c, v -> vm.setChatArchived(c.chatId, v) },
                                        onChatDelete = { c -> vm.deleteChatLocal(c.chatId) },
                                        onChatLeave = { c -> vm.leaveChat(c.chatId) },
                                        onChatBlock = { c, v ->
                                            c.peerNodeId?.let { vm.setPeerBlocked(it, v) }
                                        },
                                        onChatNotifications = { c, v ->
                                            vm.setChatNotifications(c.chatId, v)
                                        },
                                        onChatFolder = { c, f ->
                                            vm.setChatCustomFolder(c.chatId, f)
                                        }
                                    )
                                }
                            }
                            RootTab.SWARM -> {
                                SwarmScreen(
                                    files = swarmFiles,
                                    downloads = downloads,
                                    onAddFileToSwarm = { uri -> vm.shareMediaOrFile(uri, null, false) },
                                    onStartMultiChunkUrlDownload = { url, title ->
                                        vm.startMultiChunkDownload(url, title)
                                    },
                                    onPauseDownload = vm::pauseDownload,
                                    onResumeDownload = vm::resumeDownload,
                                    onRemoveDownload = vm::removeDownload,
                                    onPlayInVlc = { urlOrPath, title -> vm.openVlcPlayer(urlOrPath, title) },
                                    onTogglePause = vm::toggleSwarmPause,
                                    onTogglePin = vm::toggleSwarmPin,
                                    onVerifyFile = vm::verifySwarmFile,
                                    onDeleteFile = vm::deleteSwarmFile,
                                    onPlayTorrentMagnet = vm::playTorrentMagnet
                                )
                            }
                            RootTab.MESH_VPN -> {
                                MeshVpnScreen(
                                    vpnState = vpnState,
                                    p2pTelemetry = p2pTelemetry,
                                    peers = peers,
                                    settings = settings,
                                    onStartVpn = vm::startMeshVpnService,
                                    onStopVpn = vm::stopMeshVpnService,
                                    onToggleKillSwitch = vm::setVpnKillSwitch,
                                    onToggleSplitTunnel = vm::setVpnSplitTunnel,
                                    onAddPeer = { name, ip, port, nodeId ->
                                        vm.addDirectPeer(name, ip, port, nodeId) {}
                                    },
                                    onOpenQrScanner = { vm.openQrScanner(true) },
                                    onTogglePeerVerified = vm::togglePeerVerified
                                )
                            }
                            RootTab.NODE_TOR -> {
                                NodeTorScreen(
                                    identity = identity,
                                    p2pTelemetry = p2pTelemetry,
                                    globalEndpoint = globalEndpoint,
                                    torState = torState,
                                    settings = settings,
                                    onUpdateProfile = { n, b, u -> vm.updateIdentityProfile(n, b, u) },
                                    onRotateKeys = vm::rotateQuantumKeys,
                                    onRefreshGlobalNat = vm::refreshGlobalNat,
                                    onOpenMyQrCard = { vm.openMyQrSheet(true) },
                                    onOpenQrScanner = { vm.openQrScanner(true) },
                                    onTogglePreloadTor = vm::setPreloadTorDaemon,
                                    onRequestNewTorCircuit = vm::requestNewTorCircuit,
                                    onToggleTorParanoid = vm::setTorParanoidMode,
                                    onToggleTorSocks = vm::setTorSocksBridge,
                                    onSetCircuitHops = vm::setTorCircuitHops,
                                    onToggleScreenshotProtection = vm::setScreenshotProtection,
                                    onToggleStripExif = vm::setStripExif,
                                    onToggle4kVideo = vm::setVideo4kTarget,
                                    onToggleAutoSeed = vm::setAutoSeedSwarm,
                                    onToggleSharePresence = vm::setSharePresence,
                                    onToggleAutoUpdate = vm::setAutoUpdateCheck,
                                    onCheckForUpdates = vm::checkForUpdates,
                                    installedVersionName = vm.installedVersionName,
                                    onShowMessage = vm::emitSnackbar,
                                    onToggleTyping = vm::setTypingIndicators,
                                    onSetThemeMode = vm::setThemeMode,
                                    onSetFontScale = vm::setFontScalePercent,
                                    onSetWallpaper = vm::setChatWallpaper,
                                    onToggleAutoDownload = vm::setAutoDownloadMedia,
                                    onToggleLanDiscovery = vm::setLanDiscovery,
                                    onClearCache = vm::clearCache,
                                    onStorageStats = vm::storageStats,
                                    onResetDataUsage = vm::resetDataUsage,
                                    onToggleReadReceipts = vm::setShareReadReceipts
                                )
                            }
                        }
                        }
                    }
                }
            }
        }
    }

    if (showMyQrSheet && identity != null) {
        MyQrCardSheet(
            identity = identity!!,
            lanIp = p2pTelemetry.localLanIp,
            listenPort = p2pTelemetry.listenPort,
            publicIp = globalEndpoint.publicIp,
            publicPort = globalEndpoint.publicPort,
            realOnionAddress = torState.realOnionAddress,
            defaultParanoid = settings.torParanoidMode,
            bundleSig = vm.bundleSignature(),
            onDismiss = { vm.openMyQrSheet(false) },
            onOpenScanner = { vm.openQrScanner(true) },
            onCopied = vm::emitSnackbar
        )
    }
}


@Composable
private fun UpdateDialog(
    state: UpdateState,
    onDownload: (com.example.update.AvailableUpdate) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    fun fmt(bytes: Long): String = when {
        bytes >= 1024 * 1024 -> "%.1f MB".format(bytes / 1024.0 / 1024.0)
        bytes >= 1024 -> "%.0f KB".format(bytes / 1024.0)
        else -> "$bytes B"
    }
    when (state) {
        is UpdateState.Available -> {
            val update = state.update
            val sizeText = if (update.asset.deltaSize > 0 &&
                update.asset.deltaFromVersionCode == com.example.BuildConfig.VERSION_CODE
            ) {
                context.getString(
                    com.example.R.string.update_delta_size,
                    fmt(update.asset.deltaSize), fmt(update.asset.size)
                )
            } else {
                fmt(update.asset.size)
            }
            AlertDialog(
                onDismissRequest = onDismiss,
                title = {
                    Text(context.getString(com.example.R.string.update_available_title, update.versionName))
                },
                text = {
                    Column {
                        Text(context.getString(com.example.R.string.update_available_body, sizeText))
                        if (update.changelog.isNotBlank()) {
                            Spacer(Modifier.height(8.dp))
                            Text(
                                text = update.changelog.take(600),
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                },
                confirmButton = {
                    Button(onClick = { onDownload(update) }) {
                        Text(context.getString(com.example.R.string.update_download_install))
                    }
                },
                dismissButton = {
                    TextButton(onClick = onDismiss) {
                        Text(context.getString(com.example.R.string.update_later))
                    }
                }
            )
        }
        is UpdateState.Downloading -> {
            AlertDialog(
                onDismissRequest = {},
                title = { Text(context.getString(com.example.R.string.update_section_title)) },
                text = {
                    Column {
                        Text(
                            context.getString(
                                if (state.delta) com.example.R.string.update_downloading_delta
                                else com.example.R.string.update_downloading,
                                state.percent
                            )
                        )
                        Spacer(Modifier.height(8.dp))
                        LinearProgressIndicator(progress = { state.percent / 100f })
                    }
                },
                confirmButton = {}
            )
        }
        is UpdateState.Installing -> {
            AlertDialog(
                onDismissRequest = {},
                title = { Text(context.getString(com.example.R.string.update_section_title)) },
                text = { Text(context.getString(com.example.R.string.update_installing)) },
                confirmButton = {}
            )
        }
        is UpdateState.UpToDate -> {
            AlertDialog(
                onDismissRequest = onDismiss,
                title = { Text(context.getString(com.example.R.string.update_section_title)) },
                text = { Text(context.getString(com.example.R.string.update_up_to_date)) },
                confirmButton = {
                    TextButton(onClick = onDismiss) { Text(stringResource(R.string.common_ok)) }
                }
            )
        }
        is UpdateState.Failed -> {
            AlertDialog(
                onDismissRequest = onDismiss,
                title = { Text(context.getString(com.example.R.string.update_failed_title)) },
                text = { Text(state.message) },
                confirmButton = {
                    TextButton(onClick = onDismiss) { Text(stringResource(R.string.common_ok)) }
                }
            )
        }
        else -> Unit
    }
}

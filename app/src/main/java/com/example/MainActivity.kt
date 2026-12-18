package com.example

import android.Manifest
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
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChatBubble
import androidx.compose.material.icons.filled.CloudQueue
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Movie
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.outlined.ChatBubbleOutline
import androidx.compose.material.icons.outlined.CloudQueue
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Movie
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.media.CallNotificationManager
import com.example.ui.AetherViewModel
import com.example.ui.components.MyQrCardSheet
import com.example.ui.screens.CallScreen
import com.example.ui.screens.ChatDetailScreen
import com.example.ui.screens.ChatsScreen
import com.example.ui.screens.DiscoverScreen
import com.example.ui.screens.IncomingCallScreen
import com.example.ui.screens.MeshVpnScreen
import com.example.ui.screens.NodeTorScreen
import com.example.ui.screens.QrScannerScreen
import com.example.ui.screens.SwarmScreen
import com.example.ui.screens.VlcPlayerScreen
import com.example.ui.theme.AetherMeshTheme
import com.example.ui.theme.ObsidianOutline

enum class RootTab(
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
) {
    CHATS("Chats", Icons.Filled.ChatBubble, Icons.Outlined.ChatBubbleOutline),
    DISCOVER("Discover", Icons.Filled.Movie, Icons.Outlined.Movie),
    SWARM("Swarm", Icons.Filled.CloudQueue, Icons.Outlined.CloudQueue),
    MESH_VPN("Mesh VPN", Icons.Filled.Hub, Icons.Outlined.Hub),
    NODE_TOR("Node & Tor", Icons.Filled.Security, Icons.Outlined.Security)
}

class MainActivity : ComponentActivity() {

    private var boundViewModel: AetherViewModel? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        CallNotificationManager.ensureChannels(this)
        setContent {
            val vm: AetherViewModel = viewModel()
            boundViewModel = vm
            val settings by vm.settings.collectAsStateWithLifecycle()

            LaunchedEffect(Unit) {
                vm.handleNotificationCallIntent(intent)
            }

            LaunchedEffect(settings.screenshotProtection) {
                if (settings.screenshotProtection) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }

            AetherMeshTheme(
                darkTheme = true,
                torModeActive = settings.torParanoidMode
            ) {
                AetherMeshRoot(vm = vm)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        boundViewModel?.handleNotificationCallIntent(intent)
    }
}

@Composable
private fun AetherMeshRoot(vm: AetherViewModel) {
    val context = LocalContext.current
    val identity by vm.identity.collectAsStateWithLifecycle()
    val peers by vm.peers.collectAsStateWithLifecycle()
    val filteredChats by vm.filteredChats.collectAsStateWithLifecycle()
    val swarmFiles by vm.swarmFiles.collectAsStateWithLifecycle()
    val downloads by vm.downloads.collectAsStateWithLifecycle()
    val extensions by vm.extensions.collectAsStateWithLifecycle()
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

    var currentTab by rememberSaveable { mutableStateOf(RootTab.CHATS) }
    val snackbarHostState = remember { SnackbarHostState() }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {}

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        vm.snackbarEvents.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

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
                onPermissionsReady = vm::syncCallServiceIfPermitted,
                onToggleMute = vm::toggleCallMute,
                onToggleSpeaker = vm::toggleCallSpeaker,
                onToggleCamera = vm::toggleCallCamera,
                onToggleVideo = vm::toggleCallVideoEnabled,
                onScreenShareGranted = { code, data ->
                    vm.activateScreenShareWithProjection(code, data, callOverlay.peerName)
                },
                onEndCall = vm::endCall
            )
        } else if (activeInvite != null) {
            IncomingCallScreen(
                invite = activeInvite,
                localNodeId = identity?.nodeId ?: "local-node",
                onAcceptAudio = { vm.acceptIncomingCall(activeInvite, asVideo = false) },
                onAcceptVideo = { vm.acceptIncomingCall(activeInvite, asVideo = true) },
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
                onStartVideoCall = { vm.startCall(chat, isVideo = true) },
                onStartAudioCall = { vm.startCall(chat, isVideo = false) },
                onStartScreenShare = { vm.startCall(chat, isVideo = false, isScreenShare = true) }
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
                                        Icon(
                                            imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                            contentDescription = tab.label
                                        )
                                    },
                                    label = { Text(tab.label) },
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
                                        Icon(
                                            imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                            contentDescription = tab.label
                                        )
                                    },
                                    label = { Text(tab.label) },
                                    modifier = Modifier.testTag("rail_tab_${tab.name.lowercase()}")
                                )
                            }
                        }
                        VerticalDivider(color = ObsidianOutline)
                    }

                    Box(modifier = Modifier.weight(1f).fillMaxHeight()) {
                        when (currentTab) {
                            RootTab.CHATS -> {
                                if (isExpanded) {
                                    Row(modifier = Modifier.fillMaxSize()) {
                                        ChatsScreen(
                                            chats = filteredChats,
                                            selectedFolder = selectedFolder,
                                            searchQuery = searchQuery,
                                            identity = identity,
                                            p2pTelemetry = p2pTelemetry,
                                            torState = torState,
                                            torParanoid = settings.torParanoidMode,
                                            vpnConnected = vpnState.isConnected,
                                            peerCount = peers.size,
                                            selectedChatId = activeChatId,
                                            onSelectFolder = vm::selectFolder,
                                            onSearchQueryChange = vm::updateSearchQuery,
                                            onOpenChat = vm::openChat,
                                            onCreateConversation = { title, type, ttl ->
                                                vm.createConversation(title, type, ttl) { vm.openChat(it) }
                                            },
                                            onAddDirectPeer = { name, ip, port, nodeId ->
                                                vm.addDirectPeer(name, ip, port, nodeId) { vm.openChat(it) }
                                            },
                                            onOpenQrScanner = { vm.openQrScanner(true) },
                                            onOpenMyQrCard = { vm.openMyQrSheet(true) },
                                            modifier = Modifier.weight(0.44f)
                                        )
                                        VerticalDivider(color = ObsidianOutline)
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
                                                    onStartVideoCall = { vm.startCall(chat, isVideo = true) },
                                                    onStartAudioCall = { vm.startCall(chat, isVideo = false) },
                                                    onStartScreenShare = { vm.startCall(chat, isVideo = false, isScreenShare = true) }
                                                )
                                            } else {
                                                Box(
                                                    modifier = Modifier.fillMaxSize(),
                                                    contentAlignment = Alignment.Center
                                                ) {
                                                    Text(
                                                        text = "Select an encrypted mesh chat or channel",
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
                                        selectedFolder = selectedFolder,
                                        searchQuery = searchQuery,
                                        identity = identity,
                                        p2pTelemetry = p2pTelemetry,
                                        torState = torState,
                                        torParanoid = settings.torParanoidMode,
                                        vpnConnected = vpnState.isConnected,
                                        peerCount = peers.size,
                                        selectedChatId = activeChatId,
                                        onSelectFolder = vm::selectFolder,
                                        onSearchQueryChange = vm::updateSearchQuery,
                                        onOpenChat = vm::openChat,
                                        onCreateConversation = { title, type, ttl ->
                                            vm.createConversation(title, type, ttl) { vm.openChat(it) }
                                        },
                                        onAddDirectPeer = { name, ip, port, nodeId ->
                                            vm.addDirectPeer(name, ip, port, nodeId) { vm.openChat(it) }
                                        },
                                        onOpenQrScanner = { vm.openQrScanner(true) },
                                        onOpenMyQrCard = { vm.openMyQrSheet(true) }
                                    )
                                }
                            }
                            RootTab.DISCOVER -> {
                                DiscoverScreen(
                                    directRequestsAllowed = !settings.torParanoidMode,
                                    extensionEngine = vm.extensionEngine,
                                    extensions = extensions,
                                    onInstallExtension = vm::installExtension,
                                    onToggleExtension = vm::toggleExtension,
                                    onToggleSubPlugin = vm::toggleSubPlugin,
                                    onRemoveExtension = vm::removeExtension,
                                    onPlayStreamInVlc = vm::openVlcPlayer,
                                    onPlayTorrentInVlc = { stream, title ->
                                        val hash = stream.infoHash
                                        if (!hash.isNullOrBlank()) {
                                            vm.playTorrentStreamInVlc(hash, title, stream.fileIdx, stream.sources)
                                        }
                                    },
                                    buildTorrentMagnet = { hash, title, sources ->
                                        vm.buildTorrentMagnet(hash, title, sources)
                                    },
                                    onStartMultiChunkDownload = { url, title, headers ->
                                        vm.startMultiChunkDownload(url, title, headers)
                                    },
                                    onShowMessage = vm::emitSnackbar
                                )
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
                                    onDeleteFile = vm::deleteSwarmFile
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
                                    onUpdateProfile = vm::updateIdentityProfile,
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
                                    onShowMessage = vm::emitSnackbar
                                )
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
            onDismiss = { vm.openMyQrSheet(false) },
            onOpenScanner = { vm.openQrScanner(true) },
            onCopied = vm::emitSnackbar
        )
    }
}

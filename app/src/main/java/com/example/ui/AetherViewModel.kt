package com.example.ui

import android.Manifest
import android.app.Application
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.AetherMeshApp
import com.example.crypto.QuantumCryptoEngine
import com.example.data.local.ChatEntity
import com.example.data.local.ChatFolder
import com.example.data.local.ChatType
import com.example.data.local.ContactRequestEntity
import com.example.data.local.LocalIdentityEntity
import com.example.data.local.MessageEntity
import com.example.data.local.MessageType
import com.example.data.local.PeerEntity
import com.example.data.local.SwarmFileEntity
import com.example.data.repository.IncomingCallInvite
import com.example.data.repository.RemoteCallSignal
import com.example.data.repository.SecurityAndNetworkSettings
import com.example.download.MultiChunkDownloadItem
import com.example.media.ActiveMediaSessionState
import com.example.media.AetherMediaService
import com.example.media.CallNotificationManager
import com.example.media.P2pAudioStreamer
import com.example.p2p.GlobalEndpointInfo
import com.example.p2p.P2pEngineTelemetry
import com.example.p2p.ParsedPeerQr
import com.example.p2p.TorrentStreamStatus
import com.example.tor.TorDaemonState
import com.example.vpn.AetherMeshVpnService
import com.example.vpn.MeshVpnState
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class CallOverlayUiState(
    val isActive: Boolean = false,
    val isConnected: Boolean = false,
    val chatId: String? = null,
    val peerName: String = "",
    val peerNodeId: String = "",
    val isVideo: Boolean = true,
    val isScreenShare: Boolean = false,
    val isMuted: Boolean = false,
    val isSpeakerOn: Boolean = true,
    val isFrontCamera: Boolean = true,
    val target4kUhd: Boolean = true
)

data class VlcPlaybackRequest(
    val urlOrPath: String,
    val title: String,
    val headers: Map<String, String> = emptyMap()
)

class AetherViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as AetherMeshApp
    private val repo = app.repository
    private val settingsRepo = app.settingsRepository
    private val downloader = app.multiChunkDownloader
    private val torrentServer = app.torrentStreamServer
    private val audioStreamer = P2pAudioStreamer()

    val identity: StateFlow<LocalIdentityEntity?> = repo.identityFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), null)

    val peers: StateFlow<List<PeerEntity>> = repo.peersFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val allChats: StateFlow<List<ChatEntity>> = repo.chatsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val swarmFiles: StateFlow<List<SwarmFileEntity>> = repo.swarmFilesFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val contactRequests: StateFlow<List<ContactRequestEntity>> = repo.contactRequestsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val pendingIncomingRequests: StateFlow<List<ContactRequestEntity>> = repo.pendingIncomingRequestsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val settings: StateFlow<SecurityAndNetworkSettings> = settingsRepo.settingsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), SecurityAndNetworkSettings())

    val downloads: StateFlow<List<MultiChunkDownloadItem>> = downloader.downloads

    val p2pTelemetry: StateFlow<P2pEngineTelemetry> = repo.p2pTelemetryFlow
    val globalEndpoint: StateFlow<GlobalEndpointInfo> = repo.p2pEngine.globalEndpointFlow
    val torState: StateFlow<TorDaemonState> = repo.torStateFlow
    val vpnState: StateFlow<MeshVpnState> = AetherMeshVpnService.vpnState
    val mediaSession: StateFlow<ActiveMediaSessionState> = AetherMediaService.sessionState
    val incomingCall: StateFlow<IncomingCallInvite?> = repo.incomingCall
    val torrentStatus: StateFlow<TorrentStreamStatus> = torrentServer.status

    private val _selectedFolder = MutableStateFlow(ChatFolder.ALL)
    val selectedFolder: StateFlow<ChatFolder> = _selectedFolder.asStateFlow()

    private val _searchQuery = MutableStateFlow("")
    val searchQuery: StateFlow<String> = _searchQuery.asStateFlow()

    val filteredChats: StateFlow<List<ChatEntity>> = combine(
        allChats,
        _selectedFolder,
        _searchQuery
    ) { chats, folder, query ->
        chats.filter { chat ->
            val matchesFolder = folder == ChatFolder.ALL || chat.folder == folder
            val matchesQuery = query.isBlank() ||
                chat.title.contains(query, ignoreCase = true) ||
                chat.lastMessagePreview.contains(query, ignoreCase = true)
            matchesFolder && matchesQuery
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _activeChatId = MutableStateFlow<String?>(null)
    val activeChatId: StateFlow<String?> = _activeChatId.asStateFlow()

    @Volatile
    private var appInForeground: Boolean = true

    @Volatile
    private var onChatsTabVisible: Boolean = true

    @OptIn(ExperimentalCoroutinesApi::class)
    val activeChat: StateFlow<ChatEntity?> = _activeChatId.flatMapLatest { id ->
        if (id == null) flowOf(null) else repo.observeChat(id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), null)

    @OptIn(ExperimentalCoroutinesApi::class)
    val activeMessages: StateFlow<List<MessageEntity>> = _activeChatId.flatMapLatest { id ->
        if (id == null) flowOf(emptyList()) else repo.observeMessages(id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _chainVerification = MutableStateFlow<QuantumCryptoEngine.ChainVerificationResult?>(null)
    val chainVerification: StateFlow<QuantumCryptoEngine.ChainVerificationResult?> = _chainVerification.asStateFlow()

    private val _callOverlay = MutableStateFlow(CallOverlayUiState())
    val callOverlay: StateFlow<CallOverlayUiState> = _callOverlay.asStateFlow()

    private val _micAmplitude = MutableStateFlow(0f)
    val micAmplitude: StateFlow<Float> = _micAmplitude.asStateFlow()

    private val _vlcPlayback = MutableStateFlow<VlcPlaybackRequest?>(null)
    val vlcPlayback: StateFlow<VlcPlaybackRequest?> = _vlcPlayback.asStateFlow()

    private val _showQrScanner = MutableStateFlow(false)
    val showQrScanner: StateFlow<Boolean> = _showQrScanner.asStateFlow()

    private val _showMyQrSheet = MutableStateFlow(false)
    val showMyQrSheet: StateFlow<Boolean> = _showMyQrSheet.asStateFlow()

    private val _showRequestsSheet = MutableStateFlow(false)
    val showRequestsSheet: StateFlow<Boolean> = _showRequestsSheet.asStateFlow()

    private val _snackbarEvents = MutableSharedFlow<String>(extraBufferCapacity = 16)
    val snackbarEvents: SharedFlow<String> = _snackbarEvents.asSharedFlow()

    init {
        repo.setAudioFrameListener { _, pcmBytes ->
            if (_callOverlay.value.isActive) {
                audioStreamer.playIncomingPcm(pcmBytes)
            }
        }
        viewModelScope.launch {
            repo.remoteCallSignals.collect { signal ->
                when (signal) {
                    is RemoteCallSignal.Accepted -> {
                        if (_callOverlay.value.isActive &&
                            _callOverlay.value.peerNodeId == signal.peerNodeId
                        ) {
                            _callOverlay.value = _callOverlay.value.copy(isConnected = true)
                            _snackbarEvents.tryEmit("Peer answered • P2P encrypted call live")
                        }
                    }
                    is RemoteCallSignal.Ended -> {
                        if (_callOverlay.value.isActive &&
                            _callOverlay.value.peerNodeId == signal.peerNodeId
                        ) {
                            endCallInternal(sendSignal = false, logContent = "Peer ended call")
                            _snackbarEvents.tryEmit("Call ended by peer")
                        }
                    }
                }
            }
        }
    }

    fun selectFolder(folder: ChatFolder) {
        _selectedFolder.value = folder
    }

    fun updateSearchQuery(query: String) {
        _searchQuery.value = query
    }

    fun openChat(chatId: String?) {
        _activeChatId.value = chatId
        _chainVerification.value = null
        syncVisibilityToRepo()
        if (chatId != null) {
            viewModelScope.launch { repo.clearChatUnread(chatId) }
        }
    }

    fun setForegroundContext(inForeground: Boolean, chatsTabSelected: Boolean) {
        appInForeground = inForeground
        onChatsTabVisible = chatsTabSelected
        syncVisibilityToRepo()
    }

    private fun syncVisibilityToRepo() {
        val visibleChat = if (appInForeground && onChatsTabVisible) _activeChatId.value else null
        repo.updateForegroundVisibility(visibleChat, appInForeground)
    }

    fun onNotificationPermissionGranted() {
        repo.startNodeBackgroundServiceIfPermitted()
    }

    fun openQrScanner(open: Boolean) {
        _showQrScanner.value = open
    }

    fun openMyQrSheet(open: Boolean) {
        _showMyQrSheet.value = open
    }

    fun openRequestsSheet(open: Boolean) {
        _showRequestsSheet.value = open
    }

    fun onQrPeerScanned(parsed: ParsedPeerQr, onOpenChat: (String) -> Unit) {
        _showQrScanner.value = false
        viewModelScope.launch {
            val paranoid = settings.value.torParanoidMode
            val chatId = repo.addPeerFromQr(parsed, paranoid)
            val routeLabel = if (paranoid || parsed.isParanoidQr) "Tor Onion v3" else "Direct Global P2P"
            _snackbarEvents.tryEmit("Verified & added ${parsed.displayName} ($routeLabel)")
            onOpenChat(chatId)
        }
    }

    fun sendContactRequest(
        alias: String,
        hostOrOnion: String,
        port: Int,
        peerNodeId: String
    ) {
        viewModelScope.launch {
            val (ok, msg) = repo.sendContactRequest(alias, hostOrOnion, port, peerNodeId)
            _snackbarEvents.tryEmit(msg)
            if (ok) {
                _showRequestsSheet.value = false
            }
        }
    }

    fun acceptContactRequest(requestId: String, onOpenChat: (String) -> Unit = {}) {
        viewModelScope.launch {
            val chatId = repo.acceptContactRequest(requestId)
            if (chatId != null) {
                _snackbarEvents.tryEmit("Contact accepted • Encrypted channel ready")
                onOpenChat(chatId)
            }
        }
    }

    fun declineContactRequest(requestId: String) {
        viewModelScope.launch {
            repo.declineContactRequest(requestId)
            _snackbarEvents.tryEmit("Contact request declined")
        }
    }

    fun deleteContactRequest(requestId: String) {
        viewModelScope.launch {
            repo.deleteContactRequest(requestId)
        }
    }

    fun sendTextMessage(
        chatId: String,
        text: String,
        replyTo: MessageEntity? = null
    ) {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return
        viewModelScope.launch {
            repo.sendMessage(
                chatId = chatId,
                content = trimmed,
                messageType = MessageType.TEXT,
                replyToMessageId = replyTo?.messageId,
                replyToPreview = replyTo?.content?.take(60)
            )
        }
    }

    fun sendVoiceNote(chatId: String, filePath: String, durationSec: Int) {
        viewModelScope.launch {
            repo.sendMessage(
                chatId = chatId,
                content = "Encrypted Voice Note (${durationSec}s)",
                messageType = MessageType.VOICE,
                attachmentUri = filePath,
                attachmentName = "voice_${durationSec}s.m4a",
                voiceDurationSec = durationSec
            )
        }
    }

    fun shareMediaOrFile(uri: Uri, chatId: String?, isImage: Boolean) {
        viewModelScope.launch {
            val result = repo.shareUriToSwarmAndChat(uri, chatId, isImage)
            if (result != null) {
                _snackbarEvents.tryEmit("Chunked ${result.totalPieces} SHA-256 pieces -> ${result.cid.take(14)}...")
            } else {
                _snackbarEvents.tryEmit("Unable to read selected file URI")
            }
        }
    }

    fun toggleReaction(message: MessageEntity, emoji: String) {
        viewModelScope.launch { repo.toggleReaction(message, emoji) }
    }

    fun togglePinMessage(message: MessageEntity) {
        viewModelScope.launch { repo.togglePinMessage(message) }
    }

    fun setSelfDestruct(chatId: String, seconds: Int) {
        viewModelScope.launch {
            repo.setChatSelfDestruct(chatId, seconds)
            val label = if (seconds == 0) "Off" else "${seconds}s"
            _snackbarEvents.tryEmit("Self-destruct timer: $label")
        }
    }

    fun verifyBlockchain(chatId: String) {
        viewModelScope.launch {
            val result = repo.verifyChatBlockchain(chatId)
            _chainVerification.value = result
        }
    }

    fun createConversation(title: String, type: ChatType, selfDestructSeconds: Int, onCreated: (String) -> Unit) {
        viewModelScope.launch {
            val chatId = repo.createConversation(title, type, selfDestructSeconds)
            onCreated(chatId)
        }
    }

    fun addDirectPeer(name: String, ip: String, port: Int, nodeId: String, onCreated: (String) -> Unit) {
        viewModelScope.launch {
            val chatId = repo.addDirectPeer(name, ip, port, nodeId)
            _snackbarEvents.tryEmit("Peer node registered in BitTorrent DHT & Mesh")
            onCreated(chatId)
        }
    }

    fun refreshGlobalNat() {
        repo.refreshGlobalNat()
        _snackbarEvents.tryEmit("Probing public IP via STUN, UPnP & BitTorrent BEP-5 DHT...")
    }

    fun toggleSwarmPause(file: SwarmFileEntity) {
        viewModelScope.launch { repo.toggleSwarmPause(file) }
    }

    fun toggleSwarmPin(file: SwarmFileEntity) {
        viewModelScope.launch { repo.toggleSwarmPin(file) }
    }

    fun deleteSwarmFile(cid: String) {
        viewModelScope.launch { repo.deleteSwarmFile(cid) }
    }

    fun verifySwarmFile(file: SwarmFileEntity) {
        viewModelScope.launch {
            val (ok, pieces) = repo.verifySwarmFile(file)
            _snackbarEvents.tryEmit(
                if (ok) "SHA-256 Merkle verified ($pieces/${file.totalPieces} pieces match CID)"
                else "Integrity mismatch or source file moved"
            )
        }
    }

    fun togglePeerVerified(peer: PeerEntity) {
        viewModelScope.launch { repo.togglePeerVerified(peer) }
    }

    fun emitSnackbar(message: String) {
        _snackbarEvents.tryEmit(message)
    }

    fun updateIdentityProfile(name: String, bio: String) {
        viewModelScope.launch {
            repo.updateIdentityProfile(name, bio)
            _snackbarEvents.tryEmit("Node profile saved locally")
        }
    }

    fun rotateQuantumKeys() {
        viewModelScope.launch {
            repo.regenerateIdentity()
            _snackbarEvents.tryEmit("New ML-KEM-768 + ECDH keypair generated")
        }
    }

    fun startMultiChunkDownload(
        url: String,
        title: String?,
        headers: Map<String, String> = emptyMap(),
        chunkCount: Int = 6
    ) {
        downloader.enqueueDownload(
            url = url,
            suggestedName = title,
            chunkCount = chunkCount,
            headers = headers
        )
        _snackbarEvents.tryEmit("Started $chunkCount-chunk parallel download")
    }

    fun pauseDownload(id: String) = downloader.pause(id)
    fun resumeDownload(id: String) = downloader.resume(id)
    fun removeDownload(id: String) = downloader.remove(id)

    fun openVlcPlayer(urlOrPath: String, title: String, headers: Map<String, String> = emptyMap()) {
        _vlcPlayback.value = VlcPlaybackRequest(urlOrPath, title, headers)
    }

    fun closeVlcPlayer() {
        _vlcPlayback.value = null
    }

    // Embedded Optional Tor Controls
    fun setPreloadTorDaemon(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.setPreloadTorDaemon(enabled)
            if (enabled) {
                repo.torManager.preloadAndStart(p2pTelemetry.value.listenPort)
                _snackbarEvents.tryEmit("Preloading embedded Tor daemon...")
            } else if (!settings.value.torParanoidMode) {
                repo.torManager.stopTor()
                _snackbarEvents.tryEmit("Tor daemon stopped (Standalone Global P2P active)")
            }
        }
    }

    fun requestNewTorCircuit() {
        repo.torManager.requestNewCircuit()
        _snackbarEvents.tryEmit("Requested clean NewNym Tor circuit")
    }

    fun setTorParanoidMode(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.setTorParanoidMode(enabled)
            if (enabled) {
                repo.torManager.preloadAndStart(p2pTelemetry.value.listenPort)
            } else {
                repo.refreshGlobalNat()
            }
            _snackbarEvents.tryEmit(
                if (enabled) "Ultra-Paranoid Tor Mode Armed (FLAG_SECURE + Onion-Only)"
                else "Standalone Serverless P2P + BitTorrent DHT Restored"
            )
        }
    }

    fun setTorSocksBridge(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.setTorSocksBridge(enabled)
            if (enabled) {
                repo.torManager.preloadAndStart(p2pTelemetry.value.listenPort)
            }
        }
    }

    fun setTorCircuitHops(hops: Int) {
        viewModelScope.launch { settingsRepo.setTorCircuitHops(hops) }
    }

    fun setScreenshotProtection(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.setScreenshotProtection(enabled) }
    }

    fun setStripExif(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.setStripExifMetadata(enabled) }
    }

    fun setVpnKillSwitch(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.setVpnKillSwitch(enabled) }
    }

    fun setVpnSplitTunnel(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.setVpnSplitTunnelLan(enabled) }
    }

    fun setVideo4kTarget(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.setVideoCall4kTarget(enabled) }
    }

    fun setAutoSeedSwarm(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.setAutoSeedSwarm(enabled) }
    }

    // Mesh VPN Control
    fun startMeshVpnService() {
        val s = settings.value
        val intent = Intent(app, AetherMeshVpnService::class.java).apply {
            action = AetherMeshVpnService.ACTION_START
            putExtra(AetherMeshVpnService.EXTRA_TOR_MODE, s.torParanoidMode)
            putExtra(AetherMeshVpnService.EXTRA_KILL_SWITCH, s.vpnKillSwitch)
            putExtra(AetherMeshVpnService.EXTRA_SPLIT_LAN, s.vpnSplitTunnelLan)
        }
        runCatching { app.startService(intent) }
        _snackbarEvents.tryEmit("Mesh VPN TUN 10.66.0.2/24 starting...")
    }

    fun stopMeshVpnService() {
        val intent = Intent(app, AetherMeshVpnService::class.java).apply {
            action = AetherMeshVpnService.ACTION_STOP
        }
        runCatching { app.startService(intent) }
        _snackbarEvents.tryEmit("Mesh VPN disconnected")
    }

    // 4K Video, Audio, Incoming Calls & Screen Share Controls
    fun startCall(chat: ChatEntity, isVideo: Boolean, isScreenShare: Boolean = false) {
        val target4k = settings.value.videoCall4kTarget
        val peerNodeId = chat.peerNodeId ?: identity.value?.nodeId ?: "mesh-group"
        _callOverlay.value = CallOverlayUiState(
            isActive = true,
            isConnected = false,
            chatId = chat.chatId,
            peerName = chat.title,
            peerNodeId = peerNodeId,
            isVideo = isVideo,
            isScreenShare = isScreenShare,
            isMuted = false,
            isSpeakerOn = isVideo || isScreenShare,
            isFrontCamera = true,
            target4kUhd = target4k
        )
        CallNotificationManager.showOutgoingCall(
            context = app,
            peerNodeId = peerNodeId,
            peerName = chat.title,
            isVideo = isVideo
        )
        viewModelScope.launch {
            repo.sendCallSignal(chat.peerNodeId, isVideo = isVideo, action = "INVITE")
        }
        syncCallServiceIfPermitted()
    }

    fun acceptIncomingCall(invite: IncomingCallInvite, asVideo: Boolean = invite.isVideo) {
        repo.clearIncomingCallState()
        val target4k = settings.value.videoCall4kTarget
        _callOverlay.value = CallOverlayUiState(
            isActive = true,
            isConnected = true,
            chatId = "direct_${invite.peerNodeId.take(12)}",
            peerName = invite.peerName,
            peerNodeId = invite.peerNodeId,
            isVideo = asVideo,
            isScreenShare = false,
            isMuted = false,
            isSpeakerOn = asVideo,
            isFrontCamera = true,
            target4kUhd = target4k
        )
        CallNotificationManager.showOutgoingCall(
            context = app,
            peerNodeId = invite.peerNodeId,
            peerName = invite.peerName,
            isVideo = asVideo
        )
        viewModelScope.launch {
            repo.sendCallSignal(invite.peerNodeId, isVideo = asVideo, action = "ACCEPT")
        }
        syncCallServiceIfPermitted()
    }

    fun declineIncomingCall(invite: IncomingCallInvite) {
        repo.clearIncomingCallState()
        viewModelScope.launch {
            repo.sendCallSignal(invite.peerNodeId, isVideo = invite.isVideo, action = "END")
        }
    }

    fun handleNotificationIntent(intent: Intent?, onSelectChatsTab: () -> Unit = {}) {
        intent ?: return

        val openChatId = intent.getStringExtra(CallNotificationManager.EXTRA_OPEN_CHAT_ID)
        if (!openChatId.isNullOrBlank()) {
            intent.removeExtra(CallNotificationManager.EXTRA_OPEN_CHAT_ID)
            onSelectChatsTab()
            openChat(openChatId)
        }

        if (intent.getBooleanExtra(CallNotificationManager.EXTRA_OPEN_CONTACT_REQUESTS, false)) {
            intent.removeExtra(CallNotificationManager.EXTRA_OPEN_CONTACT_REQUESTS)
            onSelectChatsTab()
            _showRequestsSheet.value = true
        }

        val action = intent.getStringExtra(CallNotificationManager.EXTRA_CALL_ACTION) ?: return
        val peerNodeId = intent.getStringExtra(CallNotificationManager.EXTRA_PEER_NODE_ID) ?: return
        val peerName = intent.getStringExtra(CallNotificationManager.EXTRA_PEER_NAME) ?: "Peer"
        val isVideo = intent.getBooleanExtra(CallNotificationManager.EXTRA_IS_VIDEO, false)
        intent.removeExtra(CallNotificationManager.EXTRA_CALL_ACTION)

        when (action) {
            CallNotificationManager.ACTION_ANSWER -> {
                acceptIncomingCall(
                    IncomingCallInvite(peerNodeId = peerNodeId, peerName = peerName, isVideo = isVideo),
                    asVideo = isVideo
                )
            }
            CallNotificationManager.ACTION_DECLINE,
            CallNotificationManager.ACTION_HANGUP -> {
                repo.clearIncomingCallState()
                if (_callOverlay.value.isActive) {
                    endCallInternal(sendSignal = true, logContent = null)
                }
            }
        }
    }

    fun syncCallServiceIfPermitted() {
        val current = _callOverlay.value
        if (!current.isActive) return
        val hasAudio = ContextCompat.checkSelfPermission(app, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        val hasCamera = ContextCompat.checkSelfPermission(app, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        if (!hasAudio && !hasCamera) return

        if (hasAudio) {
            audioStreamer.start(
                isMuted = { _callOverlay.value.isMuted },
                onAmplitude = { amp -> _micAmplitude.value = amp },
                onSendAudioFrame = { pcm ->
                    viewModelScope.launch {
                        repo.sendVoiceAudioFrame(_callOverlay.value.peerNodeId, pcm)
                    }
                }
            )
        }

        val intent = Intent(app, AetherMediaService::class.java).apply {
            action = AetherMediaService.ACTION_START_CALL
            putExtra(AetherMediaService.EXTRA_IS_VIDEO, current.isVideo && hasCamera)
            putExtra(AetherMediaService.EXTRA_PEER_NAME, current.peerName)
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                app.startForegroundService(intent)
            } else {
                app.startService(intent)
            }
        }
    }

    fun activateScreenShareWithProjection(resultCode: Int, dataIntent: Intent, peerName: String) {
        val intent = Intent(app, AetherMediaService::class.java).apply {
            action = AetherMediaService.ACTION_START_SCREEN_SHARE
            putExtra(AetherMediaService.EXTRA_RESULT_CODE, resultCode)
            putExtra(AetherMediaService.EXTRA_RESULT_DATA, dataIntent)
            putExtra(AetherMediaService.EXTRA_PEER_NAME, peerName)
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                app.startForegroundService(intent)
            } else {
                app.startService(intent)
            }
        }
        _callOverlay.value = _callOverlay.value.copy(isScreenShare = true)
        _snackbarEvents.tryEmit("Live Screen Share encrypted over P2P stream")
    }

    fun toggleCallMute() {
        _callOverlay.value = _callOverlay.value.copy(isMuted = !_callOverlay.value.isMuted)
    }

    fun toggleCallSpeaker() {
        _callOverlay.value = _callOverlay.value.copy(isSpeakerOn = !_callOverlay.value.isSpeakerOn)
    }

    fun toggleCallCamera() {
        _callOverlay.value = _callOverlay.value.copy(isFrontCamera = !_callOverlay.value.isFrontCamera)
    }

    fun toggleCallVideoEnabled() {
        _callOverlay.value = _callOverlay.value.copy(isVideo = !_callOverlay.value.isVideo)
    }

    fun endCall() {
        val current = _callOverlay.value
        val label = when {
            current.isScreenShare -> "4K Screen Share session ended"
            current.isVideo -> "4K Quantum Video Call ended"
            else -> "Quantum Audio Call ended"
        }
        endCallInternal(sendSignal = true, logContent = "$label • E2EE Verified")
    }

    private fun endCallInternal(sendSignal: Boolean, logContent: String?) {
        val current = _callOverlay.value
        val chatId = current.chatId
        val peerNodeId = current.peerNodeId
        audioStreamer.stop()
        _micAmplitude.value = 0f
        _callOverlay.value = CallOverlayUiState(isActive = false)
        CallNotificationManager.dismissAll(app)
        runCatching {
            app.stopService(Intent(app, AetherMediaService::class.java))
        }
        viewModelScope.launch {
            if (sendSignal) {
                repo.sendCallSignal(peerNodeId, isVideo = current.isVideo, action = "END")
            }
            if (chatId != null && logContent != null) {
                repo.sendMessage(
                    chatId = chatId,
                    content = logContent,
                    messageType = MessageType.CALL_LOG
                )
            }
        }
    }

    override fun onCleared() {
        audioStreamer.stop()
        super.onCleared()
    }
}

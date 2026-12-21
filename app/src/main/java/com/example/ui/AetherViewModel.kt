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
import com.example.data.local.OutboxEntity
import com.example.data.local.PeerEntity
import com.example.data.local.SwarmFileEntity
import com.example.data.repository.IncomingCallInvite
import com.example.data.repository.RemoteCallSignal
import com.example.data.repository.SecurityAndNetworkSettings
import com.example.data.repository.OutboxDiagnostics
import com.example.download.MultiChunkDownloadItem
import com.example.media.ActiveMediaSessionState
import com.example.media.AetherMediaService
import com.example.media.CallNotificationManager
import com.example.media.WebRtcCallEngine
import com.example.p2p.GlobalEndpointInfo
import com.example.p2p.P2pEngineTelemetry
import com.example.p2p.ParsedPeerQr
import com.example.p2p.TorrentStreamStatus
import com.example.tor.TorDaemonState
import com.example.update.AvailableUpdate
import com.example.update.UpdateState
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
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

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
    val target4kUhd: Boolean = true,
    val callId: String = "",
    val connectionState: String = "",
    /** ICE diagnostics line (candidate types / selected pair), for support. */
    val iceDiagnostics: String = "",
    /** "Signaling not ACKed" warning while OFFER/ICE is TTL-queued. */
    val signalingWarning: String = ""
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
    // One WebRTC engine per call; recreated for each call. Lazy: creating it
    // loads libjingle_peerconnection_so natively, which must never be able to
    // crash app startup / first frame.
    private var callEngine: WebRtcCallEngine? = null
    /** Engine whose call UI is gone but whose disposal waits for the
     *  CallScreen renderers to uncompose (see disposeCallEngine). */
    @Volatile private var pendingDisposeEngine: WebRtcCallEngine? = null
    private val _callEglContext = MutableStateFlow<org.webrtc.EglBase.Context?>(null)
    /** All UI launches go through here: failures surface as snackbar
     *  + diagnostic instead of crashing the process. */
    private fun launchUi(block: suspend () -> Unit) {
        viewModelScope.launch(
            CoroutineExceptionHandler { _, e ->
                if (e !is CancellationException) {
                    _snackbarEvents.tryEmit("Error: ${e.message}")
                    repo.p2pEngine.recordSendDiagnostic("ui launch failed: ${e.message}")
                }
            }
        ) { block() }
    }

    val callEglContext: StateFlow<org.webrtc.EglBase.Context?> = _callEglContext.asStateFlow()
    private val _localVideoTrack = MutableStateFlow<org.webrtc.VideoTrack?>(null)
    val localVideoTrack: StateFlow<org.webrtc.VideoTrack?> = _localVideoTrack.asStateFlow()
    private val _remoteVideoTrack = MutableStateFlow<org.webrtc.VideoTrack?>(null)
    val remoteVideoTrack: StateFlow<org.webrtc.VideoTrack?> = _remoteVideoTrack.asStateFlow()
    private val _isScreenSharing = MutableStateFlow(false)
    val isScreenSharing: StateFlow<Boolean> = _isScreenSharing.asStateFlow()
    private var callEngineJobs: List<kotlinx.coroutines.Job> = emptyList()
    private var callWatchdogJob: kotlinx.coroutines.Job? = null
    private var callSetupJob: kotlinx.coroutines.Job? = null
    @Volatile private var callAnswered: Boolean = false
    @Volatile private var callIsOutgoing: Boolean = false
    @Volatile private var callRestartAttempts: Int = 0
    @Volatile private var restartInFlight: Boolean = false
    /** Pre-accept ICE buffered per callId (callee P0 fix). */
    private val preAcceptIce = java.util.concurrent.ConcurrentHashMap<String, MutableList<String>>()
    private val iceBatchBuffer = mutableListOf<String>()
    private var iceBatchJob: kotlinx.coroutines.Job? = null
    private var disconnectedTimerJob: kotlinx.coroutines.Job? = null
    private val _pendingDeepLink = MutableStateFlow<ParsedPeerQr?>(null)
    /** Deep-link contact awaiting user confirmation (C5). */
    val pendingDeepLink: StateFlow<ParsedPeerQr?> = _pendingDeepLink.asStateFlow()

    fun confirmDeepLink(onOpenChat: (String) -> Unit) {
        val parsed = _pendingDeepLink.value ?: return
        _pendingDeepLink.value = null
        onQrPeerScanned(parsed, onOpenChat)
    }

    fun dismissDeepLink() { _pendingDeepLink.value = null }
    /** Bumped on every call start/end; listener callbacks tagged with an
     *  older generation (stale engine) are dropped. */
    @Volatile private var callGeneration: Int = 0

    /** Backstop: a call-path coroutine failure logs + snackbars, never crashes. */
    private val callExceptionHandler = CoroutineExceptionHandler { _, t ->
        if (t !is CancellationException) {
            android.util.Log.e("AetherCall", "Call coroutine failed", t)
            _snackbarEvents.tryEmit("Call error: ${t.javaClass.simpleName}: ${t.message}")
        }
    }

    private fun launchCall(block: suspend () -> Unit): kotlinx.coroutines.Job =
        viewModelScope.launch(callExceptionHandler) {
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                android.util.Log.e("AetherCall", "Call task failed", t)
                _snackbarEvents.tryEmit("Call error: ${t.javaClass.simpleName}: ${t.message}")
            }
        }

    /**
     * Dispose the engine parked by end/abort. Called from CallScreen's
     * DisposableEffect onDispose (renderers already sink-free) and from a
     * post-frame fallback timer in case the screen never composed.
     * Only ever disposes the PENDING engine, never a live call's.
     */
    fun disposeCallEngine() {
        val engine = pendingDisposeEngine ?: return
        pendingDisposeEngine = null
        if (callEngine === engine) callEngine = null
        if (_callEglContext.value === engine.eglContext) _callEglContext.value = null
        runCatching { engine.dispose() }
            .onFailure { android.util.Log.w("AetherCall", "Engine dispose failed: ${it.message}") }
    }

    /** Park [engine] for deferred disposal + schedule the fallback. */
    private fun parkEngineForDispose(engine: WebRtcCallEngine?) {
        if (engine == null) return
        // A previously parked engine's screen is long gone: dispose now.
        if (pendingDisposeEngine != null && pendingDisposeEngine !== engine) {
            disposeCallEngine()
        }
        pendingDisposeEngine = engine
        launchCall {
            delay(600)
            // Post-frame fallback: if CallScreen uncomposition did not
            // already dispose it (e.g. setup aborted before composing).
            if (pendingDisposeEngine === engine) disposeCallEngine()
        }
    }

    private fun freshCallEngine(wantVideo: Boolean): WebRtcCallEngine? {
        callEngineJobs.forEach { it.cancel() }
        disposeCallEngine()
        runCatching { callEngine?.dispose() }
        callEngine = null
        _callEglContext.value = null
        // Native WebRTC load happens here, on first dial (lazy engine),
        // OFF the main thread (callers use Dispatchers.Default) so the
        // foreground service can promote within its deadline.
        // Any failure — UnsatisfiedLinkError, JNI abort surfaced as Error,
        // EGL/ADM/factory throw — must become a diagnosable call error,
        // never an app crash. Catch Throwable: Errors are not Exceptions.
        val engine = try {
            WebRtcCallEngine(app, wantVideo = wantVideo, target4k = settings.value.videoCall4kTarget)
        } catch (t: Throwable) {
            android.util.Log.e("AetherCall", "Call engine creation failed", t)
            _snackbarEvents.tryEmit(
                "Call engine failed to start: ${t.javaClass.simpleName}: ${t.message}"
            )
            return null
        }
        callEngine = engine
        _callEglContext.value = engine.eglContext // null for audio until video needed
        _localVideoTrack.value = null
        _remoteVideoTrack.value = null
        _isScreenSharing.value = false
        callEngineJobs = listOf(
            viewModelScope.launch(callExceptionHandler) {
                engine.eglContextFlow.collect { ctx ->
                    if (ctx != null) _callEglContext.value = ctx
                }
            },
            viewModelScope.launch(callExceptionHandler) {
                engine.localVideoTrack.collect { _localVideoTrack.value = it }
            },
            viewModelScope.launch(callExceptionHandler) {
                engine.remoteVideoTrack.collect { _remoteVideoTrack.value = it }
            },
            viewModelScope.launch(callExceptionHandler) {
                engine.isScreenSharing.collect { sharing ->
                    _isScreenSharing.value = sharing
                    if (!sharing && _callOverlay.value.isScreenShare) {
                        _callOverlay.value = _callOverlay.value.copy(isScreenShare = false)
                    }
                }
            }
        )
        return engine
    }

    val identity: StateFlow<LocalIdentityEntity?> = repo.identityFlow
        .catch { emit(null) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), null)

    val peers: StateFlow<List<PeerEntity>> = repo.peersFlow
        .catch { emit(emptyList<PeerEntity>()) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList<PeerEntity>())

    val allChats: StateFlow<List<ChatEntity>> = repo.chatsFlow
        .catch { emit(emptyList<ChatEntity>()) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList<ChatEntity>())

    val swarmFiles: StateFlow<List<SwarmFileEntity>> = repo.swarmFilesFlow
        .catch { emit(emptyList<SwarmFileEntity>()) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList<SwarmFileEntity>())

    val contactRequests: StateFlow<List<ContactRequestEntity>> = repo.contactRequestsFlow
        .catch { emit(emptyList<ContactRequestEntity>()) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList<ContactRequestEntity>())

    val pendingIncomingRequests: StateFlow<List<ContactRequestEntity>> = repo.pendingIncomingRequestsFlow
        .catch { emit(emptyList<ContactRequestEntity>()) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList<ContactRequestEntity>())

    val settings: StateFlow<SecurityAndNetworkSettings> = settingsRepo.settingsFlow
        .catch { emit(SecurityAndNetworkSettings()) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), SecurityAndNetworkSettings())

    val downloads: StateFlow<List<MultiChunkDownloadItem>> = downloader.downloads

    val p2pTelemetry: StateFlow<P2pEngineTelemetry> = repo.p2pTelemetryFlow
    val globalEndpoint: StateFlow<GlobalEndpointInfo> = repo.p2pEngine.globalEndpointFlow
    val torState: StateFlow<TorDaemonState> = repo.torStateFlow
    val vpnState: StateFlow<MeshVpnState> = AetherMeshVpnService.vpnState
    val mediaSession: StateFlow<ActiveMediaSessionState> = AetherMediaService.sessionState
    val incomingCall: StateFlow<IncomingCallInvite?> = repo.incomingCall
    /** peerNodeId -> queued reason code for chat UI. */
    val queuedReasons: StateFlow<Map<String, String>> = repo.queuedReasons
    val typingByChat = repo.typingByChat
    val ledgerWarning: StateFlow<String?> = repo.ledgerWarning
    /** Persisted outbox (DB-derived banner/diagnostics). */
    val outboxEntries: StateFlow<List<OutboxEntity>> = repo.outboxFlow
        .catch { emit(emptyList<OutboxEntity>()) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList<OutboxEntity>())
    val keyChangeWarning: StateFlow<String?> = repo.keyChangeWarning
    val notificationWarning: StateFlow<String?> = repo.notificationWarning
    val identityChangedWarning: StateFlow<String?> = repo.identityChangedWarning
    /** DHT diagnostics line for Copy diagnostics. */
    fun bundleSignature(): String = repo.bundleSignature()
    fun dhtDiagnosticsLine(): String =
        repo.p2pEngine.globalTransport.mainlineDht.status.value.diagnosticsLine() +
            "\n" + repo.p2pEngine.telemetry.value.natDiagnosticsLine() +
            "\n" + repo.p2pEngine.receiverDiagnosticsLine()

    /** Shared diagnostics builder (same as repository). */
    fun diagnosticsFor(peerNodeId: String?): OutboxDiagnostics? {
        if (peerNodeId.isNullOrBlank()) return null
        val entries = outboxEntries.value
        if (entries.none { it.peerNodeId == peerNodeId }) return null
        return repo.diagnosticsFor(peerNodeId, entries)
    }

    /** Latest breadcrumb mentioning this peer, for the chat diag view. */
    fun peerLastDiagnostic(peerNodeId: String?): String {
        if (peerNodeId.isNullOrBlank()) return p2pTelemetry.value.lastSendDiagnostic
        return repo.peerBreadcrumbs(peerNodeId).lastOrNull()
            ?: p2pTelemetry.value.lastSendDiagnostic
    }
    val bootstrapError: StateFlow<String?> = repo.bootstrapError
    val torrentStatus: StateFlow<TorrentStreamStatus> = torrentServer.status

    private val _selectedFolder = MutableStateFlow(ChatFolder.ALL)
    val selectedFolder: StateFlow<ChatFolder> = _selectedFolder.asStateFlow()

    private val _searchQuery = MutableStateFlow("")
    val searchQuery: StateFlow<String> = _searchQuery.asStateFlow()

    private val _showArchived = MutableStateFlow(false)
    val showArchived: StateFlow<Boolean> = _showArchived.asStateFlow()
    private val _customFolderFilter = MutableStateFlow<String?>(null)
    val customFolderFilter: StateFlow<String?> = _customFolderFilter.asStateFlow()

    fun setShowArchived(show: Boolean) { _showArchived.value = show }
    fun setCustomFolderFilter(folder: String?) {
        _customFolderFilter.value = folder?.takeIf { it.isNotBlank() }
    }

    val filteredChats: StateFlow<List<ChatEntity>> = combine(
        allChats, _selectedFolder, _searchQuery, _showArchived, _customFolderFilter
    ) { chats, folder, query, archived, custom ->
        chats.filter { chat ->
            val matchesArchived = if (archived) chat.archived else !chat.archived
            val matchesFolder = custom?.let { chat.customFolder == it }
                ?: (folder == ChatFolder.ALL || chat.folder == folder)
            val matchesQuery = query.isBlank() ||
                chat.title.contains(query, ignoreCase = true) ||
                chat.lastMessagePreview.contains(query, ignoreCase = true)
            matchesArchived && matchesFolder && matchesQuery
        }.sortedWith(
            compareByDescending<ChatEntity> { it.isPinned }
                .thenByDescending { it.lastMessageTime }
        )
    }.catch { emit(emptyList<ChatEntity>()) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList<ChatEntity>())

    private val _messageSearchResults =
        MutableStateFlow<List<MessageEntity>>(emptyList())
    val messageSearchResults: StateFlow<List<MessageEntity>> =
        _messageSearchResults.asStateFlow()
    private val _peerSearchResults = MutableStateFlow<List<PeerEntity>>(emptyList())
    val peerSearchResults: StateFlow<List<PeerEntity>> =
        _peerSearchResults.asStateFlow()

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
        if (id == null) flowOf(emptyList<MessageEntity>()) else repo.observeMessages(id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList<MessageEntity>())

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

    val updateState: StateFlow<UpdateState> = app.updateManager.state
    val installedVersionName: String get() = app.updateManager.installedVersionName()

    private val _snackbarEvents = MutableSharedFlow<String>(extraBufferCapacity = 16)
    val snackbarEvents: SharedFlow<String> = _snackbarEvents.asSharedFlow()

    /**
     * Listener tagged with the call generation + callId that created it.
     * WebRTC invokes these on native threads; every callback is marshaled
     * to the main thread (viewModelScope) and dropped if its engine/call
     * is stale, so a dying engine can never mutate a newer call's state.
     */
    private fun makeCallListener(generation: Int, callId: String) =
        object : WebRtcCallEngine.Listener {
            private fun isStale(): Boolean =
                generation != callGeneration || _callOverlay.value.callId != callId

            override fun onLocalIceCandidate(candidateJson: String) {
                launchCall {
                    if (isStale()) return@launchCall
                    val current = _callOverlay.value
                    if (!current.isActive) return@launchCall
                    // Batch ICE for 250ms into one ICE_BATCH frame.
                    synchronized(iceBatchBuffer) { iceBatchBuffer.add(candidateJson) }
                    if (iceBatchJob?.isActive == true) return@launchCall
                    iceBatchJob = launchCall {
                        delay(250L)
                        val batch = synchronized(iceBatchBuffer) {
                            val copy = iceBatchBuffer.toList()
                            iceBatchBuffer.clear()
                            copy
                        }
                        if (batch.isEmpty() || isStale()) return@launchCall
                        val cur = _callOverlay.value
                        if (!cur.isActive) return@launchCall
                        repo.sendCallPayload(
                            cur.peerNodeId,
                            org.json.JSONObject()
                                .put("kind", "call").put("action", "ICE_BATCH")
                                .put("callId", cur.callId)
                                .put("candidates", org.json.JSONArray(batch))
                        )
                    }
                }
            }

            override fun onConnectionStateChanged(state: String) {
                launchCall {
                    if (isStale()) return@launchCall
                    val current = _callOverlay.value
                    if (!current.isActive) return@launchCall
                    if (state.equals("CONNECTED", true)) {
                        restartInFlight = false
                        disconnectedTimerJob?.cancel()
                        launchCall {
                            delay(5_000L)
                            if (_callOverlay.value.connectionState
                                    .equals("CONNECTED", true)
                            ) {
                                callRestartAttempts = 0
                            }
                        }
                    }
                    if (state.equals("DISCONNECTED", true)) {
                        disconnectedTimerJob?.cancel()
                        disconnectedTimerJob = launchCall {
                            delay(4_000L)
                            val cur = _callOverlay.value
                            if (cur.isActive &&
                                cur.connectionState.equals("DISCONNECTED", true) &&
                                callRestartAttempts < MAX_CALL_RESTARTS
                            ) {
                                restartCallIce(reason = "disconnected timer")
                            }
                        }
                    }
                    _callOverlay.value = current.copy(
                        connectionState = state,
                        isConnected = state.equals("CONNECTED", true) || current.isConnected &&
                            !state.equals("DISCONNECTED", true) && !state.equals("FAILED", true)
                    )
                    // Single FAILED driver (engine no longer also forwards
                    // ICE FAILED): restart or surface, exactly once.
                    if (state.equals("FAILED", true)) {
                        if (callRestartAttempts < MAX_CALL_RESTARTS) {
                            restartCallIce(reason = "ICE failed")
                        } else {
                            _snackbarEvents.tryEmit(
                                "Call connection failed (NAT may block direct media; Tor cannot carry calls)"
                            )
                        }
                    }
                }
            }

            override fun onError(message: String) {
                launchCall {
                    if (!isStale()) _snackbarEvents.tryEmit(message)
                }
            }

            override fun onIceDiagnostics(summary: String) {
                if (!com.example.BuildConfig.DEBUG) return
                launchCall {
                    if (isStale()) return@launchCall
                    val current = _callOverlay.value
                    if (current.isActive) {
                        _callOverlay.value = current.copy(iceDiagnostics = summary)
                    }
                }
            }
        }

    init {
        // Auto update check on launch (throttled to 6h inside the manager)
        // and periodically while the app stays alive.
        launchUi {
            delay(3_000)
            while (true) {
                app.updateManager.maybeAutoCheck(
                    viewModelScope,
                    settings.value.autoUpdateCheck && !settings.value.torParanoidMode
                )
                delay(6L * 60 * 60 * 1000)
            }
        }
        com.example.media.CallActionHooks.onHangupRequested = {
            if (_callOverlay.value.isActive) {
                endCallInternal(sendSignal = true, logContent = null)
            } else {
                repo.clearIncomingCallState()
            }
        }
        launchUi {
            repo.callSignalingWarning.collect { warning ->
                val current = _callOverlay.value
                if (current.isActive) {
                    _callOverlay.value = current.copy(signalingWarning = warning ?: "")
                }
                if (!warning.isNullOrBlank()) _snackbarEvents.tryEmit(warning)
            }
        }
        launchUi {
            repo.bootstrapError.collect { error ->
                if (!error.isNullOrBlank()) _snackbarEvents.tryEmit(error)
            }
        }
        viewModelScope.launch(callExceptionHandler) {
            repo.remoteCallSignals.collect { signal ->
              try {
                val current = _callOverlay.value
                when (signal) {
                    is RemoteCallSignal.Accepted -> {
                        if (current.isActive && current.peerNodeId == signal.peerNodeId) {
                            _callOverlay.value = current.copy(isConnected = true)
                        }
                    }
                    is RemoteCallSignal.Answer -> {
                        if (current.isActive && current.peerNodeId == signal.peerNodeId) {
                            callAnswered = true
                            runCatching { callEngine?.setRemoteAnswer(signal.sdp) }
                                .onFailure { android.util.Log.w("AetherCall", "setRemoteAnswer failed: ${it.message}") }
                            _callOverlay.value = current.copy(isConnected = true)
                        }
                    }
                    is RemoteCallSignal.Ice -> {
                        if (current.isActive && current.peerNodeId == signal.peerNodeId) {
                            runCatching { callEngine?.addRemoteIceCandidate(signal.candidateJson) }
                        } else {
                            // Ringing / pre-accept: buffer per callId,
                            // never drop (callee P0).
                            val invite = incomingCall.value
                            if (invite != null && invite.peerNodeId == signal.peerNodeId) {
                                val key = invite.callId.ifBlank { signal.peerNodeId }
                                synchronized(preAcceptIce) {
                                    val list = preAcceptIce.getOrPut(key) { mutableListOf() }
                                    if (list.size < 64) list.add(signal.candidateJson)
                                }
                            }
                        }
                    }
                    is RemoteCallSignal.Offer -> {
                        // Same call already active: this is the caller's ICE
                        // restart offer (network change / retry), answer it
                        // on the live peer connection.
                        if (current.isActive && current.peerNodeId == signal.peerNodeId &&
                            signal.callId == current.callId
                        ) {
                            runCatching {
                            callEngine?.handleRestartOffer(signal.sdp) { sdp ->
                                launchCall {
                                    repo.sendCallPayload(
                                        signal.peerNodeId,
                                        org.json.JSONObject()
                                            .put("kind", "call").put("action", "ANSWER")
                                            .put("callId", signal.callId)
                                            .put("isVideo", current.isVideo)
                                            .put("sdp", sdp)
                                    )
                                }
                            }
                            }.onFailure {
                                android.util.Log.w("AetherCall", "handleRestartOffer failed: ${it.message}")
                            }
                            _callOverlay.value = current.copy(connectionState = "Reconnecting...")
                        }
                    }
                    is RemoteCallSignal.Ended -> {
                        if (current.isActive && current.peerNodeId == signal.peerNodeId) {
                            endCallInternal(sendSignal = false, logContent = "Peer ended call")
                            _snackbarEvents.tryEmit("Call ended by peer")
                        }
                    }
                }
              } catch (e: CancellationException) {
                throw e
              } catch (t: Throwable) {
                // One bad signal must not kill the collector (or the app).
                android.util.Log.e("AetherCall", "Remote call signal handling failed", t)
              }
            }
        }
    }

    init {
        viewModelScope.launch(callExceptionHandler) {
            repo.networkChanged.collect {
                // No foreground network-change restart: ICE
                // DISCONNECTED/FAILED timers drive recovery; an
                // immediate restart corrupts a healthy call.
                val current = _callOverlay.value
                if (current.isActive) {
                    runCatching { repo.prepareCallRoute(current.peerNodeId) }
                }
            }
        }
    }

    /**
     * Re-offers with ICE restart after refreshing NAT/DHT routes. Used by
     * the no-answer watchdog, ICE FAILED, and network-change handling —
     * the mobile-data initial-check failure now retries itself instead of
     * needing a manual "refresh network" + redial.
     */
    private fun restartCallIce(reason: String) {
        // Guarded + de-duplicated: callable from WebRTC callback threads,
        // the watchdog, and network-change; overlapping restarts raced
        // createOffer on the same PeerConnection.
        runCatching {
            val current = _callOverlay.value
            if (!current.isActive || current.peerNodeId.isBlank()) return
            if (restartInFlight) {
                android.util.Log.i("AetherCall", "ICE restart already in flight ($reason); skipping")
                return
            }
            restartInFlight = true
            callRestartAttempts++
            _callOverlay.value = current.copy(connectionState = "Reconnecting...")
            runCatching { repo.prepareCallRoute(current.peerNodeId) }
                .onFailure { android.util.Log.w("AetherCall", "prepareCallRoute failed: ${it.message}") }
            val engine = callEngine
            if (engine == null) {
                restartInFlight = false
                return
            }
            engine.createRestartOffer(
                onSdp = { sdp ->
                    restartInFlight = false
                    launchCall {
                        repo.sendCallPayload(
                            current.peerNodeId,
                            org.json.JSONObject()
                                .put("kind", "call").put("action", "OFFER")
                                .put("callId", current.callId).put("isVideo", current.isVideo)
                                .put("restart", true)
                                .put("sdp", sdp)
                        )
                    }
                },
                onFailure = { restartInFlight = false }
            )
            // Safety: never leave the guard latched if native never replies.
            launchCall {
                delay(RESTART_GUARD_TIMEOUT_MS)
                restartInFlight = false
            }
        }.onFailure {
            restartInFlight = false
            android.util.Log.e("AetherCall", "restartCallIce failed ($reason)", it)
        }
    }

    fun sasEmojisFor(peerNodeId: String): String {
        val me = identity.value ?: return ""
        val peer = peers.value.firstOrNull { it.nodeId == peerNodeId } ?: return ""
        val localKeys = com.example.crypto.PeerPublicKeys.decode(me.publicBundle) ?: return ""
        val peerKeys = com.example.crypto.PeerPublicKeys.decode(peer.publicBundle) ?: return ""
        return com.example.crypto.IdentityCrypto.sasEmojis(localKeys, peerKeys).joinToString(" ")
    }

    fun selectFolder(folder: ChatFolder) {
        _selectedFolder.value = folder
    }

    fun updateSearchQuery(query: String) {
        launchUi {
            if (query.trim().length >= 2) {
                _messageSearchResults.value = repo.searchMessages(query)
                _peerSearchResults.value = repo.searchPeers(query)
            } else {
                _messageSearchResults.value = emptyList()
                _peerSearchResults.value = emptyList()
            }
        }
        _searchQuery.value = query
    }

    fun openChat(chatId: String?) {
        _activeChatId.value = chatId
        _chainVerification.value = null
        syncVisibilityToRepo()
        if (chatId != null) {
            launchUi { repo.clearChatUnread(chatId) }
        }
    }

    fun setForegroundContext(inForeground: Boolean, chatsTabSelected: Boolean) {
        val wasForeground = appInForeground
        appInForeground = inForeground
        onChatsTabVisible = chatsTabSelected
        syncVisibilityToRepo()
        if (inForeground && !wasForeground) {
            // Foreground self-heal: re-HELLO/re-announce + force outbox.
            repo.onAppForeground()
        }
    }

    fun retryOutboxNow(peerNodeId: String?) = repo.retryOutboxNow(peerNodeId)

    private fun syncVisibilityToRepo() {
        val visibleChat = if (appInForeground && onChatsTabVisible) _activeChatId.value else null
        repo.updateForegroundVisibility(visibleChat, appInForeground)
    }

    fun onNotificationPermissionGranted() {
        repo.startNodeBackgroundServiceIfPermitted()
        // Repost PENDING incoming notifications now permission exists.
        launchUi { repo.repostPendingContactNotifications() }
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
        launchUi {
            val paranoid = settings.value.torParanoidMode
            val chatId = repo.addPeerFromQr(parsed, paranoid)
            if (chatId.isBlank()) {
                _snackbarEvents.tryEmit(
                    repo.qrRejection.value ?: "QR rejected: it does not carry a verifiable identity key"
                )
            } else {
                val routeLabel = if (paranoid || parsed.isParanoidQr) "Tor onion" else "direct P2P + DHT"
                _snackbarEvents.tryEmit("Added ${parsed.displayName} ($routeLabel)")
                onOpenChat(chatId)
            }
        }
    }

    fun sendContactRequest(
        alias: String,
        hostOrOnion: String,
        port: Int,
        peerNodeId: String
    ) {
        launchUi {
            val (ok, msg) = repo.sendContactRequest(alias, hostOrOnion, port, peerNodeId)
            _snackbarEvents.tryEmit(msg)
            if (ok) {
                _showRequestsSheet.value = false
            }
        }
    }

    fun acceptContactRequest(requestId: String, onOpenChat: (String) -> Unit = {}) {
        launchUi {
            val chatId = repo.acceptContactRequest(requestId)
            if (chatId != null) {
                _snackbarEvents.tryEmit("Contact accepted")
                onOpenChat(chatId)
            }
        }
    }

    fun declineContactRequest(requestId: String) {
        launchUi {
            repo.declineContactRequest(requestId)
            _snackbarEvents.tryEmit("Contact request declined")
        }
    }

    fun deleteContactRequest(requestId: String) {
        launchUi {
            repo.deleteContactRequest(requestId)
        }
    }

    fun sendTextMessage(
        chatId: String,
        text: String,
        replyTo: MessageEntity? = null,
        scheduledAtMs: Long = 0L
    ) {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return
        launchUi {
            repo.sendMessage(
                chatId = chatId,
                content = trimmed,
                messageType = MessageType.TEXT,
                replyToMessageId = replyTo?.messageId,
                replyToPreview = replyTo?.content?.take(60),
                scheduledAtMs = scheduledAtMs
            )
            repo.setChatDraft(chatId, "")
        }
    }

    fun sendVoiceNote(chatId: String, filePath: String, durationSec: Int) {
        launchUi {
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
        launchUi {
            val result = repo.shareUriToSwarmAndChat(uri, chatId, isImage)
            if (result != null) {
                _snackbarEvents.tryEmit("Chunked ${result.totalPieces} SHA-256 pieces -> ${result.cid.take(14)}...")
            } else {
                _snackbarEvents.tryEmit("Unable to read selected file URI")
            }
        }
    }

    fun toggleReaction(message: MessageEntity, emoji: String) {
        launchUi { repo.toggleReaction(message, emoji) }
    }

    fun togglePinMessage(message: MessageEntity) {
        launchUi { repo.togglePinMessage(message) }
    }

    fun editMessage(message: MessageEntity, newContent: String) {
        launchUi {
            repo.editMessage(message, newContent)?.let { _snackbarEvents.tryEmit(it) }
        }
    }

    fun deleteMessageForEveryone(message: MessageEntity) {
        launchUi {
            repo.deleteMessageForEveryone(message)?.let { _snackbarEvents.tryEmit(it) }
        }
    }

    fun deleteMessageForMe(message: MessageEntity) {
        launchUi { repo.deleteMessageForMe(message) }
    }

    fun setSelfDestruct(chatId: String, seconds: Int) {
        launchUi {
            repo.setChatSelfDestruct(chatId, seconds)
            val label = if (seconds == 0) "Off" else "${seconds}s"
            _snackbarEvents.tryEmit("Self-destruct timer: $label")
        }
    }

    fun verifyBlockchain(chatId: String) {
        launchUi {
            val result = repo.verifyChatBlockchain(chatId)
            _chainVerification.value = result
        }
    }

    fun createConversation(
        title: String,
        type: ChatType,
        selfDestructSeconds: Int,
        memberNodeIds: List<String> = emptyList(),
        onCreated: (String) -> Unit
    ) {
        launchUi {
            val chatId = repo.createConversation(title, type, selfDestructSeconds, memberNodeIds)
            onCreated(chatId)
        }
    }

    fun addDirectPeer(name: String, ip: String, port: Int, nodeId: String, onCreated: (String) -> Unit) {
        launchUi {
            val chatId = repo.addDirectPeer(name, ip, port, nodeId)
            if (chatId.isBlank()) {
                _snackbarEvents.tryEmit("Invalid peer node ID (must be 40 hex characters)")
            } else {
                _snackbarEvents.tryEmit("Peer added; discovering via LAN/DHT")
                onCreated(chatId)
            }
        }
    }

    fun refreshGlobalNat() {
        repo.refreshGlobalNat()
        _snackbarEvents.tryEmit("Probing public IP via STUN, UPnP & BitTorrent BEP-5 DHT...")
    }

    fun toggleSwarmPause(file: SwarmFileEntity) {
        launchUi { repo.toggleSwarmPause(file) }
    }

    fun toggleSwarmPin(file: SwarmFileEntity) {
        launchUi { repo.toggleSwarmPin(file) }
    }

    fun deleteSwarmFile(cid: String) {
        launchUi { repo.deleteSwarmFile(cid) }
    }

    fun verifySwarmFile(file: SwarmFileEntity) {
        launchUi {
            val (ok, pieces) = repo.verifySwarmFile(file)
            _snackbarEvents.tryEmit(
                if (ok) "SHA-256 Merkle verified ($pieces/${file.totalPieces} pieces match CID)"
                else "Integrity mismatch or source file moved"
            )
        }
    }

    fun togglePeerVerified(peer: PeerEntity) {
        launchUi { repo.togglePeerVerified(peer) }
    }

    fun emitSnackbar(message: String) {
        _snackbarEvents.tryEmit(message)
    }

    fun updateIdentityProfile(
        name: String, bio: String,
        username: String? = null, profilePhotoUri: String? = null
    ) {
        launchUi {
            repo.updateIdentityProfile(name, bio, username, profilePhotoUri)
            _snackbarEvents.tryEmit("Node profile saved locally")
        }
    }

    fun rotateQuantumKeys() {
        // Explicit user action = confirmed regeneration (guard in repo
        // refuses unconfirmed regeneration over a stored identity).
        launchUi {
            val done = repo.regenerateIdentity(confirmed = true)
            _snackbarEvents.tryEmit(
                if (done) {
                    "New identity generated — contacts must re-add you with the new QR"
                } else {
                    "Identity regeneration refused: confirmation required"
                }
            )
        }
    }

    fun startMultiChunkDownload(
        url: String,
        title: String?,
        headers: Map<String, String> = emptyMap(),
        chunkCount: Int = 6
    ) {
        if (settings.value.torParanoidMode) {
            _snackbarEvents.tryEmit("Downloads are blocked in Tor paranoid mode")
            return
        }
        if (!url.startsWith("https://")) {
            _snackbarEvents.tryEmit("Only https downloads are allowed")
            return
        }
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
        launchUi {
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
        launchUi {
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
        launchUi {
            settingsRepo.setTorSocksBridge(enabled)
            if (enabled) {
                repo.torManager.preloadAndStart(p2pTelemetry.value.listenPort)
            }
        }
    }

    fun setTorCircuitHops(hops: Int) {
        launchUi { settingsRepo.setTorCircuitHops(hops) }
    }

    fun setScreenshotProtection(enabled: Boolean) {
        launchUi { settingsRepo.setScreenshotProtection(enabled) }
    }

    fun setStripExif(enabled: Boolean) {
        launchUi { settingsRepo.setStripExifMetadata(enabled) }
    }

    fun setVpnKillSwitch(enabled: Boolean) {
        launchUi { settingsRepo.setVpnKillSwitch(enabled) }
    }

    fun setVpnSplitTunnel(enabled: Boolean) {
        launchUi { settingsRepo.setVpnSplitTunnelLan(enabled) }
    }

    fun setVideo4kTarget(enabled: Boolean) {
        launchUi { settingsRepo.setVideoCall4kTarget(enabled) }
    }

    fun setAutoSeedSwarm(enabled: Boolean) {
        launchUi { settingsRepo.setAutoSeedSwarm(enabled) }
    }

    fun setSharePresence(enabled: Boolean) {
        launchUi { settingsRepo.setSharePresence(enabled) }
    }

    fun setAutoUpdateCheck(enabled: Boolean) {
        launchUi { settingsRepo.setAutoUpdateCheck(enabled) }
    }

    // ---- v1.2.0 feature passthroughs ----
    fun sendTyping(chatId: String, isTyping: Boolean) {
        launchUi { repo.sendTyping(chatId, isTyping) }
    }
    fun setChatArchived(chatId: String, archived: Boolean) =
        launchUi { repo.setChatArchived(chatId, archived) }
    fun setChatPinned(chatId: String, pinned: Boolean) =
        launchUi { repo.setChatPinned(chatId, pinned) }
    fun setChatMuted(chatId: String, muted: Boolean, untilMs: Long = 0L) =
        launchUi { repo.setChatMuted(chatId, muted, untilMs) }
    fun setChatDraft(chatId: String, draft: String) =
        launchUi { repo.setChatDraft(chatId, draft) }
    fun setChatCustomFolder(chatId: String, folder: String) =
        launchUi { repo.setChatCustomFolder(chatId, folder) }
    fun setChatNotifications(chatId: String, enabled: Boolean) =
        launchUi { repo.setChatNotifications(chatId, enabled) }
    fun deleteChatLocal(chatId: String) =
        launchUi { repo.deleteChatLocal(chatId) }
    fun leaveChat(chatId: String) = launchUi { repo.leaveChat(chatId) }
    fun setPeerBlocked(peerNodeId: String, blocked: Boolean) =
        launchUi { repo.setPeerBlocked(peerNodeId, blocked) }
    fun forwardMessage(message: MessageEntity, targetChatId: String) =
        launchUi { repo.forwardMessage(message, targetChatId) }
    fun createPoll(chatId: String, question: String, options: List<String>) =
        launchUi { repo.createPoll(chatId, question, options) }
    fun votePoll(message: MessageEntity, optionIndex: Int) =
        launchUi { repo.votePoll(message, optionIndex) }
    fun sendSticker(chatId: String, emoji: String) =
        launchUi { repo.sendSticker(chatId, emoji) }
    fun exportChat(chatId: String, onDone: (String) -> Unit) {
        launchUi { onDone(repo.exportChat(chatId)) }
    }
    fun storageStats(onDone: (String) -> Unit) {
        launchUi {
            val st = withContext(Dispatchers.IO) { repo.storageStats() }
            onDone(
                "cache=${st.cacheBytes / 1024}KiB media=${st.mediaBytes / 1024}KiB " +
                    "partial=${st.partialBytes / 1024}KiB"
            )
        }
    }
    fun clearCache() {
        launchUi {
            val freed = withContext(Dispatchers.IO) { repo.clearCache() }
            _snackbarEvents.tryEmit("Cache cleared: ${freed / 1024} KiB")
        }
    }
    fun groupAdminAction(
        chatId: String, action: String, targetNodeId: String? = null,
        title: String? = null
    ) = launchUi { repo.groupAdminAction(chatId, action, targetNodeId, title) }
    fun observeGroupMembers(chatId: String) = repo.observeGroupMembers(chatId)
    fun requestLedgerCrossCheck(chatId: String) =
        launchUi { repo.requestLedgerCrossCheck(chatId) }
    fun retryMediaDownload(messageId: String) =
        launchUi { repo.retryMediaDownload(messageId) }
    fun sasCodeForPeer(peer: PeerEntity, onDone: (String?) -> Unit) {
        launchUi { onDone(repo.sasCodeForPeer(peer)) }
    }
    fun confirmSas(peer: PeerEntity, code: String) {
        launchUi {
            val ok = repo.confirmSas(peer, code)
            _snackbarEvents.tryEmit(
                if (ok) "SAS verified" else "SAS code does not match"
            )
        }
    }
    fun setTypingIndicators(enabled: Boolean) =
        launchUi { settingsRepo.setTypingIndicators(enabled) }
    fun setThemeMode(mode: String) =
        launchUi { settingsRepo.setThemeMode(mode) }
    fun setFontScalePercent(percent: Int) =
        launchUi { settingsRepo.setFontScalePercent(percent) }
    fun setChatWallpaper(wallpaper: String) =
        launchUi { settingsRepo.setChatWallpaper(wallpaper) }
    fun setAutoDownloadMedia(enabled: Boolean) =
        launchUi { settingsRepo.setAutoDownloadMedia(enabled) }
    fun setLanDiscovery(enabled: Boolean) =
        launchUi { settingsRepo.setLanDiscoveryEnabled(enabled) }
    fun resetDataUsage() = launchUi { settingsRepo.resetDataUsage() }
    fun setShareReadReceipts(enabled: Boolean) =
        launchUi { settingsRepo.setShareReadReceipts(enabled) }
    fun markChatRead(chatId: String) = launchUi { repo.markChatRead(chatId) }
    fun markMediaViewed(message: MessageEntity) =
        launchUi { repo.markMediaViewed(message) }
    fun observeMessageReads(chatId: String) = repo.observeMessageReads(chatId)

    /** Torrent streamer entry point (magnet / infohash). */
    fun playTorrentMagnet(magnetOrHash: String) {
        if (settings.value.torParanoidMode) {
            _snackbarEvents.tryEmit("Torrent streaming is blocked in Tor paranoid mode")
            return
        }
        val input = magnetOrHash.trim()
        val hash = Regex("(?i)(?:btih:)?([0-9a-f]{40})").find(input)
            ?.groupValues?.get(1)?.lowercase()
        if (hash == null) {
            _snackbarEvents.tryEmit("Invalid magnet link / infohash")
            return
        }
        val title = Regex("(?i)[?&]dn=([^&]+)").find(input)?.groupValues?.get(1)
            ?.let { runCatching { java.net.URLDecoder.decode(it, "UTF-8") }.getOrNull() }
            ?: "Torrent ${hash.take(8)}"
        launchUi {
            val url = withContext(Dispatchers.IO) {
                torrentServer.prepareStreamUrl(hash, title, null)
            }
            openVlcPlayer(url, title)
        }
    }

    fun checkForUpdates() {
        app.updateManager.check(viewModelScope, userInitiated = true)
    }

    fun downloadAndInstallUpdate(update: AvailableUpdate) {
        app.updateManager.downloadAndInstall(viewModelScope, update)
    }

    fun dismissUpdate() {
        app.updateManager.dismiss()
    }

    // Mesh VPN Control
    fun startMeshVpnService() {
        if (settings.value.torParanoidMode) {
            _snackbarEvents.tryEmit("Mesh VPN is blocked in Tor paranoid mode")
            return
        }
        val s = settings.value
        val intent = Intent(app, AetherMeshVpnService::class.java).apply {
            action = AetherMeshVpnService.ACTION_START
            putExtra(AetherMeshVpnService.EXTRA_TOR_MODE, s.torParanoidMode)
            putExtra(AetherMeshVpnService.EXTRA_KILL_SWITCH, s.vpnKillSwitch)
            putExtra(AetherMeshVpnService.EXTRA_SPLIT_LAN, s.vpnSplitTunnelLan)
            putExtra(AetherMeshVpnService.EXTRA_OWN_NODE_ID, identity.value?.nodeId ?: "")
        }
        runCatching { app.startService(intent) }
        _snackbarEvents.tryEmit("Mesh VPN starting (10.66.0.0/16)")
    }

    fun stopMeshVpnService() {
        val intent = Intent(app, AetherMeshVpnService::class.java).apply {
            action = AetherMeshVpnService.ACTION_STOP
        }
        runCatching { app.startService(intent) }
        _snackbarEvents.tryEmit("Mesh VPN disconnected")
    }

    // Calls: WebRTC media, signaling inside the ratchet channel.
    //
    // Threading rule (v1.1.2): engine creation + createOffer/createAnswer
    // run OFF the main thread. Previously they ran synchronously after
    // startForegroundService(), blocking the looper that must deliver
    // AetherMediaService.onStartCommand — the ~5s FGS promotion deadline
    // could expire behind our own native init and the system killed the
    // process (ForegroundServiceDidNotStartInTimeException). Now: set
    // overlay (starting state) -> start FGS -> launch setup on
    // Dispatchers.Default; the looper stays free to promote the FGS.
    fun startCall(chat: ChatEntity, isVideo: Boolean, isScreenShare: Boolean = false) {
        if (_callOverlay.value.isActive) return
        if (settings.value.torParanoidMode) {
            _snackbarEvents.tryEmit(
                "Calls are blocked in Tor paranoid mode (WebRTC would leak your IP)"
            )
            return
        }
        val peerNodeId = chat.peerNodeId
        if (peerNodeId.isNullOrBlank() || chat.type != ChatType.DIRECT) {
            _snackbarEvents.tryEmit("Group calls: audio-first mesh is limited by peer upload; unlimited group video is not possible without a server/relay")
            return
        }
        val callId = java.util.UUID.randomUUID().toString()
        val generation = ++callGeneration
        restartInFlight = false
        _callOverlay.value = CallOverlayUiState(
            isActive = true,
            isConnected = false,
            chatId = chat.chatId,
            peerName = chat.title,
            peerNodeId = peerNodeId,
            isVideo = isVideo,
            isScreenShare = false,
            isMuted = false,
            isSpeakerOn = isVideo,
            isFrontCamera = true,
            callId = callId,
            connectionState = "Calling..."
        )
        runCatching {
            CallNotificationManager.showOutgoingCall(app, peerNodeId, chat.title, isVideo)
        }.onFailure { android.util.Log.w("AetherCall", "showOutgoingCall failed: ${it.message}") }
        syncCallServiceIfPermitted()
        callAnswered = false
        callIsOutgoing = true
        callRestartAttempts = 0
        callSetupJob = launchCall {
            val engine = withContext(Dispatchers.Default) {
                // Fresh STUN/DHT routes + synchronized hole-punch before
                // the first offer (mobile-data stale-endpoint fix).
                runCatching { repo.prepareCallRoute(peerNodeId) }
                    .onFailure {
                        android.util.Log.w("AetherCall", "prepareCallRoute failed: ${it.message}")
                    }
                val created = freshCallEngine(wantVideo = isVideo) ?: return@withContext null
                runCatching { created.setSpeakerphone(isVideo) }
                val offerResult = runCatching {
                    created.createOffer(isVideo, makeCallListener(generation, callId)) { sdp ->
                        launchCall {
                            repo.sendCallPayload(
                                peerNodeId,
                                org.json.JSONObject()
                                    .put("kind", "call").put("action", "OFFER")
                                    .put("callId", callId).put("isVideo", isVideo)
                                    .put("sdp", sdp)
                            )
                        }
                    }
                }
                if (offerResult.isFailure) {
                    android.util.Log.e("AetherCall", "createOffer failed", offerResult.exceptionOrNull())
                }
                if (offerResult.isFailure) null else created
            }
            // Stale check: user hung up / a newer call superseded us while
            // native init ran on Default (not cancellable mid-init).
            if (generation != callGeneration || _callOverlay.value.callId != callId ||
                !_callOverlay.value.isActive
            ) {
                if (engine != null && callEngine === engine) {
                    callEngine = null
                    parkEngineForDispose(engine)
                }
                return@launchCall
            }
            if (engine == null) {
                _snackbarEvents.tryEmit("Call failed to start")
                abortCallSetup()
                return@launchCall
            }
            if (isScreenShare) {
                _snackbarEvents.tryEmit("Tap screen share in the call to start sharing")
            }
            startCallWatchdog(callId)
        }
    }

    /** Tears down call UI/notification/FGS after a setup failure. */
    private fun abortCallSetup() {
        callGeneration++
        restartInFlight = false
        callWatchdogJob?.cancel()
        callWatchdogJob = null
        _callOverlay.value = CallOverlayUiState(isActive = false)
        _localVideoTrack.value = null
        _remoteVideoTrack.value = null
        val engine = callEngine
        callEngine = null
        // Deferred: CallScreen renderers uncompose first (fallback timer
        // in parkEngineForDispose covers the never-composed case).
        parkEngineForDispose(engine)
        runCatching { CallNotificationManager.dismissAll(app) }
        runCatching { app.stopService(Intent(app, AetherMediaService::class.java)) }
    }

    /**
     * If the callee has not answered within the window, ICE-restart with
     * fresh routes (up to [MAX_CALL_RESTARTS] times) before giving up.
     */
    private fun startCallWatchdog(callId: String) {
        callWatchdogJob?.cancel()
        callWatchdogJob = launchCall {
            while (true) {
                delay(CALL_ANSWER_TIMEOUT_MS)
                val current = _callOverlay.value
                if (!current.isActive || current.callId != callId) return@launchCall
                if (callAnswered && current.isConnected) return@launchCall
                if (!callAnswered) {
                    // Still ringing: restarting corrupts the invite
                    // SDP the callee is about to answer. Wait longer.
                    if (callRestartAttempts >= MAX_CALL_RESTARTS) {
                        _snackbarEvents.tryEmit("No answer")
                        endCallInternal(sendSignal = true, logContent = "No answer")
                        return@launchCall
                    }
                    callRestartAttempts++
                    continue
                }
                if (callRestartAttempts >= MAX_CALL_RESTARTS) {
                    _snackbarEvents.tryEmit(
                        "Call did not connect after retries (peer offline or NAT blocks direct media)"
                    )
                    endCallInternal(sendSignal = true, logContent = "Call did not connect")
                    return@launchCall
                }
                restartCallIce(reason = "no answer")
            }
        }
    }

    fun acceptIncomingCall(invite: IncomingCallInvite, asVideo: Boolean = invite.isVideo) {
        if (_callOverlay.value.isActive) return
        runCatching { repo.clearIncomingCallState() }
        val callId = invite.callId.ifBlank { java.util.UUID.randomUUID().toString() }
        val generation = ++callGeneration
        restartInFlight = false
        _callOverlay.value = CallOverlayUiState(
            isActive = true,
            isConnected = false,
            chatId = "direct_${invite.peerNodeId.take(16)}",
            peerName = invite.peerName,
            peerNodeId = invite.peerNodeId,
            isVideo = asVideo,
            isScreenShare = false,
            isMuted = false,
            isSpeakerOn = asVideo,
            isFrontCamera = true,
            callId = callId,
            connectionState = "Connecting..."
        )
        runCatching {
            CallNotificationManager.showOutgoingCall(app, invite.peerNodeId, invite.peerName, asVideo)
        }.onFailure { android.util.Log.w("AetherCall", "showOutgoingCall failed: ${it.message}") }
        syncCallServiceIfPermitted()
        callAnswered = true
        callIsOutgoing = false
        callRestartAttempts = 0
        // Engine init + createAnswer off the main thread, fully guarded:
        // previously both ran unwrapped on main after startForegroundService.
        callSetupJob = launchCall {
            val offer = invite.offerSdp
            val engine = withContext(Dispatchers.Default) {
                val created = freshCallEngine(wantVideo = asVideo) ?: return@withContext null
                runCatching { created.setSpeakerphone(asVideo) }
                    .onFailure {
                        android.util.Log.w("AetherCall", "setSpeakerphone failed: ${it.message}")
                    }
                if (!offer.isNullOrBlank()) {
                    val answerResult = runCatching {
                        created.createAnswer(offer, asVideo, makeCallListener(generation, callId)) { sdp ->
                            launchCall {
                                repo.sendCallPayload(
                                    invite.peerNodeId,
                                    org.json.JSONObject()
                                        .put("kind", "call").put("action", "ANSWER")
                                        .put("callId", callId).put("isVideo", asVideo)
                                        .put("sdp", sdp)
                                )
                            }
                        }
                    }
                    if (answerResult.isFailure) {
                        android.util.Log.e(
                            "AetherCall", "createAnswer failed", answerResult.exceptionOrNull()
                        )
                        return@withContext null
                    }
                }
                created
            }
            if (generation != callGeneration || _callOverlay.value.callId != callId ||
                !_callOverlay.value.isActive
            ) {
                if (engine != null && callEngine === engine) {
                    callEngine = null
                    parkEngineForDispose(engine)
                }
                return@launchCall
            }
            if (engine == null) {
                _snackbarEvents.tryEmit("Call failed to start")
                abortCallSetup()
                return@launchCall
            }
            val buffered = synchronized(preAcceptIce) {
                preAcceptIce.remove(callId) ?: preAcceptIce.remove(invite.peerNodeId)
            }
            buffered?.forEach { candidate ->
                runCatching { engine.addRemoteIceCandidate(candidate) }
            }
            if (offer.isNullOrBlank()) {
                repo.sendCallPayload(
                    invite.peerNodeId,
                    org.json.JSONObject()
                        .put("kind", "call").put("action", "ACCEPT")
                        .put("callId", callId).put("isVideo", asVideo)
                )
            }
        }
    }

    fun declineIncomingCall(invite: IncomingCallInvite) {
        runCatching { repo.clearIncomingCallState() }
        launchCall {
            repo.sendCallPayload(
                invite.peerNodeId,
                org.json.JSONObject()
                    .put("kind", "call").put("action", "END")
                    .put("callId", invite.callId).put("isVideo", invite.isVideo)
            )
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
        // Deep link: aethermesh://peer?... contact URI
        val data = intent.data
        if (data != null && data.scheme == "aethermesh") {
            val parsed = com.example.p2p.QrContactCodec.parseContactUri(data.toString())
            if (parsed != null) {
                // Confirmation sheet with fingerprint before adding.
                onSelectChatsTab()
                _pendingDeepLink.value = parsed
            }
            intent.data = null
        }
        val action = intent.getStringExtra(CallNotificationManager.EXTRA_CALL_ACTION) ?: return
        val peerNodeId = intent.getStringExtra(CallNotificationManager.EXTRA_PEER_NODE_ID) ?: return
        val peerName = intent.getStringExtra(CallNotificationManager.EXTRA_PEER_NAME) ?: "Peer"
        val isVideo = intent.getBooleanExtra(CallNotificationManager.EXTRA_IS_VIDEO, false)
        intent.removeExtra(CallNotificationManager.EXTRA_CALL_ACTION)
        when (action) {
            CallNotificationManager.ACTION_ANSWER -> {
                // Only a matching live incoming call may be answered
                // from intent extras (exported activity, C5).
                val invite = incomingCall.value?.takeIf { it.peerNodeId == peerNodeId }
                if (invite != null) {
                    acceptIncomingCall(invite, asVideo = isVideo)
                } else {
                    _snackbarEvents.tryEmit("No live incoming call to answer")
                }
            }
            CallNotificationManager.ACTION_DECLINE,
            CallNotificationManager.ACTION_HANGUP -> {
                runCatching { repo.clearIncomingCallState() }
                if (_callOverlay.value.isActive) {
                    endCallInternal(sendSignal = true, logContent = null)
                }
            }
        }
    }

    fun syncCallServiceIfPermitted() {
        // Permission checks + Intent construction inside the guard too.
        runCatching {
            val current = _callOverlay.value
            if (!current.isActive) return
            // phoneCall is the FGS base type now, so the service can always
            // promote (mask never 0) even before mic/camera grants are known;
            // camera type is only claimed when granted (service-side check).
            val hasCamera = ContextCompat.checkSelfPermission(app, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
            val intent = Intent(app, AetherMediaService::class.java).apply {
                action = AetherMediaService.ACTION_START_CALL
                putExtra(AetherMediaService.EXTRA_IS_VIDEO, current.isVideo && hasCamera)
                putExtra(AetherMediaService.EXTRA_PEER_NAME, current.peerName)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                app.startForegroundService(intent)
            } else {
                app.startService(intent)
            }
        }.onFailure {
            android.util.Log.w("AetherCall", "syncCallService failed: ${it.message}")
        }
    }

    fun activateScreenShareWithProjection(resultCode: Int, dataIntent: Intent, peerName: String) {
        // Defer capture until the mediaProjection FGS promotion is
        // CONFIRMED: the consent token is single-use on Android 14+ and
        // must not be consumed before the service holds the type.
        val generation = callGeneration
        val callId = _callOverlay.value.callId
        val settled = java.util.concurrent.atomic.AtomicBoolean(false)
        AetherMediaService.onScreenSharePromoted = { ready ->
            if (settled.compareAndSet(false, true)) {
                launchCall {
                    if (generation != callGeneration || _callOverlay.value.callId != callId ||
                        !_callOverlay.value.isActive
                    ) {
                        return@launchCall // stale: token deliberately unconsumed
                    }
                    if (!ready) {
                        _callOverlay.value = _callOverlay.value.copy(isScreenShare = false)
                        _snackbarEvents.tryEmit("Screen share could not start (foreground service)")
                        return@launchCall
                    }
                    val started = runCatching {
                        callEngine?.startScreenShare(resultCode, dataIntent) ?: false
                    }.getOrDefault(false)
                    _callOverlay.value = _callOverlay.value.copy(isScreenShare = started)
                    _snackbarEvents.tryEmit(
                        if (started) "Screen sharing started" else "Screen share could not start"
                    )
                }
            }
        }
        val intent = Intent(app, AetherMediaService::class.java).apply {
            action = AetherMediaService.ACTION_START_SCREEN_SHARE
            putExtra(AetherMediaService.EXTRA_RESULT_CODE, resultCode)
            putExtra(AetherMediaService.EXTRA_RESULT_DATA, dataIntent)
            putExtra(AetherMediaService.EXTRA_PEER_NAME, peerName)
        }
        val startedService = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                app.startForegroundService(intent)
            } else {
                app.startService(intent)
            }
        }
        if (startedService.isFailure) {
            settled.set(true)
            AetherMediaService.onScreenSharePromoted = null
            _snackbarEvents.tryEmit("Screen share could not start")
            return
        }
        // Timeout: if promotion never confirms, do not consume the token.
        launchCall {
            delay(SCREEN_SHARE_PROMOTION_TIMEOUT_MS)
            if (settled.compareAndSet(false, true)) {
                AetherMediaService.onScreenSharePromoted = null
                if (generation == callGeneration && _callOverlay.value.isActive) {
                    _snackbarEvents.tryEmit("Screen share could not start (service timeout)")
                }
            }
        }
    }

    fun stopScreenShare() {
        runCatching { callEngine?.stopScreenShare() }
        _callOverlay.value = _callOverlay.value.copy(isScreenShare = false)
        runCatching {
            app.startService(
                Intent(app, AetherMediaService::class.java).apply {
                    action = AetherMediaService.ACTION_STOP_SCREEN_SHARE
                }
            )
        }
    }

    fun toggleCallMute() {
        val muted = !_callOverlay.value.isMuted
        _callOverlay.value = _callOverlay.value.copy(isMuted = muted)
        runCatching { callEngine?.setMicEnabled(!muted) }
    }

    fun toggleCallSpeaker() {
        val speaker = !_callOverlay.value.isSpeakerOn
        _callOverlay.value = _callOverlay.value.copy(isSpeakerOn = speaker)
        runCatching { callEngine?.setSpeakerphone(speaker) }
    }

    fun toggleCallCamera() {
        _callOverlay.value = _callOverlay.value.copy(
            isFrontCamera = !_callOverlay.value.isFrontCamera
        )
        runCatching { callEngine?.switchCamera() }
    }

    fun toggleCallVideoEnabled() {
        val video = !_callOverlay.value.isVideo
        _callOverlay.value = _callOverlay.value.copy(isVideo = video)
        runCatching { callEngine?.setCameraEnabled(video) }
    }

    fun endCall() {
        val current = _callOverlay.value
        val label = when {
            current.isScreenShare -> "Screen share call ended"
            current.isVideo -> "Video call ended"
            else -> "Audio call ended"
        }
        endCallInternal(sendSignal = true, logContent = label)
    }

    private fun endCallInternal(sendSignal: Boolean, logContent: String?) {
        callGeneration++
        restartInFlight = false
        callWatchdogJob?.cancel()
        callWatchdogJob = null
        val current = _callOverlay.value
        val chatId = current.chatId
        val peerNodeId = current.peerNodeId
        // Uncompose call UI/renderers BEFORE disposing engine/EGL/tracks:
        // overlay off + tracks null now; engine parked until CallScreen's
        // DisposableEffect (or the fallback timer) disposes it.
        _callOverlay.value = CallOverlayUiState(isActive = false)
        _localVideoTrack.value = null
        _remoteVideoTrack.value = null
        val engine = callEngine
        callEngine = null
        parkEngineForDispose(engine)
        _micAmplitude.value = 0f
        runCatching { CallNotificationManager.dismissAll(app) }
        runCatching { app.stopService(Intent(app, AetherMediaService::class.java)) }
        launchCall {
            if (sendSignal && peerNodeId.isNotBlank()) {
                runCatching {
                    repo.sendCallPayload(
                        peerNodeId,
                        org.json.JSONObject()
                            .put("kind", "call").put("action", "END")
                            .put("callId", current.callId).put("isVideo", current.isVideo)
                    )
                }.onFailure {
                    android.util.Log.w("AetherCall", "END signal failed: ${it.message}")
                }
            }
            if (chatId != null && logContent != null) {
                runCatching {
                    repo.sendMessage(
                        chatId = chatId,
                        content = logContent,
                        messageType = MessageType.CALL_LOG
                    )
                }.onFailure {
                    android.util.Log.w("AetherCall", "Call-log message failed: ${it.message}")
                }
            }
        }
    }

    override fun onCleared() {
        com.example.media.CallActionHooks.onHangupRequested = null
        iceBatchJob?.cancel()
        disconnectedTimerJob?.cancel()
        preAcceptIce.clear()
        disposeCallEngine()
        runCatching { callEngine?.dispose() }
        callEngine = null
        _callEglContext.value = null
        super.onCleared()
    }

    companion object {
        private const val MAX_CALL_RESTARTS = 3
        private const val CALL_ANSWER_TIMEOUT_MS = 30_000L
        private const val RESTART_GUARD_TIMEOUT_MS = 10_000L
        private const val SCREEN_SHARE_PROMOTION_TIMEOUT_MS = 4_000L
    }
}

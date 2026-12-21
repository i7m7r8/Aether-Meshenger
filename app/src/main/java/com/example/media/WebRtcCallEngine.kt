package com.example.media

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.media.projection.MediaProjection
import android.os.Build
import android.util.Log
import android.view.WindowManager
import androidx.core.content.ContextCompat
import com.example.CrashCapture
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import org.webrtc.AudioSource
import org.webrtc.AudioTrack
import org.webrtc.Camera1Enumerator
import org.webrtc.CandidatePairChangeEvent
import org.webrtc.Camera2Enumerator
import org.webrtc.CameraVideoCapturer
import org.webrtc.DataChannel
import org.webrtc.DefaultVideoDecoderFactory
import org.webrtc.DefaultVideoEncoderFactory
import org.webrtc.EglBase
import org.webrtc.IceCandidate
import org.webrtc.Logging
import org.webrtc.MediaConstraints
import org.webrtc.MediaStream
import org.webrtc.PeerConnection
import org.webrtc.PeerConnectionFactory
import org.webrtc.RtpParameters
import org.webrtc.RtpReceiver
import org.webrtc.RtpSender
import org.webrtc.RtpTransceiver
import org.webrtc.ScreenCapturerAndroid
import org.webrtc.SdpObserver
import org.webrtc.SessionDescription
import org.webrtc.SoftwareVideoDecoderFactory
import org.webrtc.SoftwareVideoEncoderFactory
import org.webrtc.VideoDecoderFactory
import org.webrtc.VideoEncoderFactory
import org.webrtc.SurfaceTextureHelper
import org.webrtc.VideoSource
import org.webrtc.VideoTrack
import org.webrtc.audio.JavaAudioDeviceModule

/**
 * Real WebRTC media engine for one 1:1 call. One instance per call: create it,
 * run exactly one of [createOffer] / [createAnswer], feed remote SDP/ICE in,
 * and [dispose] when the call ends. Signaling transport is the caller's job;
 * this class only produces/consumes SDP strings and ICE-candidate JSON.
 *
 * Media is DTLS-SRTP encrypted by WebRTC itself between the two peers. There
 * is no media server and no TURN relay: only public STUN servers are used for
 * NAT traversal. Honest limit: when both peers are behind carrier-grade NAT
 * (CGNAT) or symmetric NAT, STUN alone cannot punch a path and the call will
 * fail to connect (ICE state "failed"). Fixing that requires a TURN server,
 * which this project deliberately does not operate.
 *
 * The video m-line is always negotiated (even for audio calls) with the
 * camera track disabled and the capturer stopped, so video can be turned on
 * mid-call and screen share can replace the camera track on the same sender
 * without renegotiation. The camera is only opened while video is enabled
 * and screen share is not active.
 *
 * Threading: [Listener] callbacks arrive on WebRTC internal threads, not the
 * main thread. Hop threads in the listener if you touch UI.
 *
 * Screen share ordering (Android 14+): the caller must first start
 * [AetherMediaService] with ACTION_START_SCREEN_SHARE so a mediaProjection
 * foreground service is running, then call [startScreenShare] with the
 * consent result. The consent token is single-use on Android 14+, so nothing
 * else may call getMediaProjection with the same result data — the engine's
 * [ScreenCapturerAndroid] is the sole consumer.
 */
class WebRtcCallEngine(
    context: Context,
    private val wantVideo: Boolean = true,
    /** 4K toggle: higher capture/bitrate ceiling when on. */
    private val target4k: Boolean = false
) {

    interface Listener {
        fun onLocalIceCandidate(candidateJson: String)
        fun onConnectionStateChanged(state: String)
        fun onError(message: String)
        /** Human-readable ICE diagnostics: candidate types, selected pair. */
        fun onIceDiagnostics(summary: String) {}
    }

    // ICE diagnostics state (candidate types seen, for the call UI/log so a
    // failed mobile-data call shows exactly where it stopped).
    private val localCandidateTypes = linkedSetOf<String>()
    private val remoteCandidateTypes = linkedSetOf<String>()
    @Volatile private var iceGatheringState: String = "new"
    @Volatile private var selectedPairSummary: String = ""

    private fun candidateTypeOf(sdp: String): String {
        val typ = Regex(" typ (\\w+)").find(sdp)?.groupValues?.get(1) ?: "?"
        val proto = when {
            sdp.contains(" udp ", ignoreCase = true) -> "udp"
            sdp.contains(" tcp ", ignoreCase = true) -> "tcp"
            else -> "?"
        }
        return "$typ/$proto"
    }

    private fun emitDiagnostics() {
        // Diagnostics are debug-only; release builds capture no logs.
        if (!com.example.BuildConfig.DEBUG) return
        val local = synchronized(localCandidateTypes) { localCandidateTypes.toList() }
        val remote = synchronized(remoteCandidateTypes) { remoteCandidateTypes.toList() }
        val summary = buildString {
            append("ICE gathering: ").append(iceGatheringState)
            append(" | local: ")
            append(if (local.isEmpty()) "none" else local.joinToString(","))
            append(" | remote: ")
            append(if (remote.isEmpty()) "none" else remote.joinToString(","))
            if (selectedPairSummary.isNotBlank()) {
                append(" | selected: ").append(selectedPairSummary)
            }
            if (iceGatheringState == "complete" && local.none { it.startsWith("srflx") }) {
                append(" | no srflx: carrier may block STUN/UDP")
            }
        }
        Log.i(TAG, summary)
        runCatching { listener?.onIceDiagnostics(summary) }
    }

    private val appContext: Context = context.applicationContext
    private val lock = Any()

    // Created in init AFTER PeerConnectionFactory.initialize loads the
    // native library (field initializers would run before it). For an
    // AUDIO call it is NOT created at dial time at all: EglBase.create()
    // and HW codec enumeration are native/HAL paths an audio call does
    // not need, and the reported failure is an immediate auto-close on
    // dial. Created lazily on first video enable / remote video track /
    // screen share (see ensureEglContext); mid-call video upgrade then
    // uses the software codec factories chosen at construction.
    @Volatile private var eglBase: EglBase? = null
    val eglContext: EglBase.Context? get() = eglBase?.eglBaseContext
    private val _eglContextFlow = MutableStateFlow<EglBase.Context?>(null)
    val eglContextFlow: StateFlow<EglBase.Context?> = _eglContextFlow.asStateFlow()

    /** Create EGL on first actual video need; null on failure (guarded). */
    fun ensureEglContext(): EglBase.Context? {
        eglBase?.let { return it.eglBaseContext }
        return synchronized(lock) {
            eglBase?.let { return@synchronized it.eglBaseContext }
            val created = runCatching { EglBase.create() }
                .onFailure { Log.w(TAG, "EglBase.create failed", it) }
                .getOrNull() ?: return@synchronized null
            eglBase = created
            _eglContextFlow.value = created.eglBaseContext
            created.eglBaseContext
        }
    }

    private val _localVideoTrack = MutableStateFlow<VideoTrack?>(null)
    val localVideoTrack: StateFlow<VideoTrack?> = _localVideoTrack.asStateFlow()

    private val _remoteVideoTrack = MutableStateFlow<VideoTrack?>(null)
    val remoteVideoTrack: StateFlow<VideoTrack?> = _remoteVideoTrack.asStateFlow()

    private val _isScreenSharing = MutableStateFlow(false)
    val isScreenSharing: StateFlow<Boolean> = _isScreenSharing.asStateFlow()

    @Volatile
    private var listener: Listener? = null

    @Volatile
    private var disposed = false

    private var factory: PeerConnectionFactory? = null
    private var audioDeviceModule: JavaAudioDeviceModule? = null
    private var peerConnection: PeerConnection? = null

    private var audioSource: AudioSource? = null
    private var audioTrack: AudioTrack? = null

    private var cameraSource: VideoSource? = null
    private var cameraTrack: VideoTrack? = null
    private var cameraCapturer: CameraVideoCapturer? = null
    private var cameraHelper: SurfaceTextureHelper? = null
    private var cameraCapturing = false
    private var cameraEnabled = false
    private var isFrontCamera = true

    private var screenSource: VideoSource? = null
    private var screenTrack: VideoTrack? = null
    private var screenCapturer: ScreenCapturerAndroid? = null
    private var screenHelper: SurfaceTextureHelper? = null

    private var videoSender: RtpSender? = null

    /** Remote ICE candidates received before the remote description was set. */
    private val pendingRemoteCandidates = mutableListOf<IceCandidate>()
    private var remoteDescriptionSet = false
    /** Local TCP candidates held until ICE restart (faster first
     *  connect; TCP only as the restart fallback). */
    private val heldTcpCandidates = mutableListOf<String>()
    @Volatile private var iceRestarted = false

    init {
        CrashCapture.markStage(appContext, "engine-init")
        ensureNativeInitialized(appContext)
        CrashCapture.markStage(appContext, "native-initialized")
        if (wantVideo) {
            eglBase = EglBase.create()
            _eglContextFlow.value = eglBase?.eglBaseContext
        }
        // Hardware AEC/NS OFF: enabling them makes JavaAudioDeviceModule
        // call AudioEffect.create() asynchronously from a native
        // @CalledByNative thread; on vendor HALs that throw there, the
        // Java exception cannot unwind through JNI and native aborts the
        // whole process (uncatchable SIGABRT). WebRTC's software AEC/NS
        // still runs via the goog* audio constraints in
        // ensurePeerConnection, so echo/noise handling is not lost.
        CrashCapture.markStage(appContext, "adm-create")
        val adm = JavaAudioDeviceModule.builder(appContext)
            .setUseHardwareAcousticEchoCanceler(false)
            .setUseHardwareNoiseSuppressor(false)
            // Surface ADM init/start failures instead of silent dead audio
            // (or an unlogged native-side error path).
            .setAudioRecordErrorCallback(object :
                JavaAudioDeviceModule.AudioRecordErrorCallback {
                override fun onWebRtcAudioRecordInitError(errorMessage: String) {
                    Log.e(TAG, "AudioRecord init error: $errorMessage")
                    runCatching { listener?.onError("Microphone init failed: $errorMessage") }
                }
                override fun onWebRtcAudioRecordStartError(
                    errorCode: JavaAudioDeviceModule.AudioRecordStartErrorCode,
                    errorMessage: String
                ) {
                    Log.e(TAG, "AudioRecord start error $errorCode: $errorMessage")
                    runCatching { listener?.onError("Microphone start failed: $errorMessage") }
                }
                override fun onWebRtcAudioRecordError(errorMessage: String) {
                    Log.e(TAG, "AudioRecord error: $errorMessage")
                    runCatching { listener?.onError("Microphone error: $errorMessage") }
                }
            })
            .setAudioTrackErrorCallback(object :
                JavaAudioDeviceModule.AudioTrackErrorCallback {
                override fun onWebRtcAudioTrackInitError(errorMessage: String) {
                    Log.e(TAG, "AudioTrack init error: $errorMessage")
                    runCatching { listener?.onError("Speaker init failed: $errorMessage") }
                }
                override fun onWebRtcAudioTrackStartError(
                    errorCode: JavaAudioDeviceModule.AudioTrackStartErrorCode,
                    errorMessage: String
                ) {
                    Log.e(TAG, "AudioTrack start error $errorCode: $errorMessage")
                    runCatching { listener?.onError("Speaker start failed: $errorMessage") }
                }
                override fun onWebRtcAudioTrackError(errorMessage: String) {
                    Log.e(TAG, "AudioTrack error: $errorMessage")
                    runCatching { listener?.onError("Speaker error: $errorMessage") }
                }
            })
            .createAudioDeviceModule()
        audioDeviceModule = adm
        // Codec preflight, guarded: DefaultVideoEncoderFactory enumerates
        // hardware codecs (MediaCodecList) and native later calls
        // getSupportedCodecs() from @CalledByNative during createOffer —
        // a throw there is an uncatchable native abort. Enumerate here,
        // on our own thread inside the caller's guard; on any failure
        // fall back to the pure-software VP8/VP9 factories.
        var encoderFactory: VideoEncoderFactory = SoftwareVideoEncoderFactory()
        var decoderFactory: VideoDecoderFactory = SoftwareVideoDecoderFactory()
        // Audio dial: no EGL, no HW codec enumeration at all (software
        // factories only). Video dial: preflight runs here, inside engine
        // construction, which the ViewModel runs on Dispatchers.Default —
        // never on main (ANR + abort surface). Software-only for video
        // was considered; guarded off-main preflight + fallback keeps HW
        // quality while converting Java throws, and any native HAL abort
        // during preflight will now be captured by the exit-info dialog.
        if (wantVideo) try {
            val egl = eglContext ?: throw IllegalStateException("EGL unavailable")
            val hwEncoder = DefaultVideoEncoderFactory(egl, true, true)
            val hwDecoder = DefaultVideoDecoderFactory(egl)
            val encCodecs = hwEncoder.supportedCodecs
            val decCodecs = hwDecoder.supportedCodecs
            encoderFactory = hwEncoder
            decoderFactory = hwDecoder
            Log.i(TAG, "Codec preflight OK: ${encCodecs.size} encoders, ${decCodecs.size} decoders")
        } catch (t: Throwable) {
            Log.w(TAG, "Hardware codec preflight failed; using software codecs", t)
        }
        CrashCapture.markStage(appContext, "factory-create")
        factory = PeerConnectionFactory.builder()
            .setOptions(PeerConnectionFactory.Options().apply {
                // disableNetworkMonitor: WebRTC's NetworkMonitorAutoDetect
                // registers its own ConnectivityManager callbacks and
                // delivers them into native; a throw in that path aborts
                // the process. This app already owns network-change
                // detection (P2pNetworkEngine NetworkCallback ->
                // repository.networkChanged -> ViewModel ICE restart on
                // network change), so native monitoring is redundant.
                disableNetworkMonitor = true
                // Passing an Options object at all overrides defaults;
                // keep the default loopback-ignore explicitly.
                networkIgnoreMask = PeerConnectionFactory.Options.ADAPTER_TYPE_LOOPBACK
            })
            .setAudioDeviceModule(adm)
            .setVideoEncoderFactory(encoderFactory)
            .setVideoDecoderFactory(decoderFactory)
            .createPeerConnectionFactory()
    }

    // ------------------------------------------------------------------ setup

    /**
     * Creates the peer connection with local audio (+ always-negotiated video)
     * tracks. Returns false and reports via [Listener.onError] if this engine
     * was already used or disposed.
     */
    private fun ensurePeerConnection(isVideo: Boolean, includeVideo: Boolean): PeerConnection? {
        synchronized(lock) {
            if (disposed) {
                listener?.onError("Call engine already disposed")
                return null
            }
            peerConnection?.let {
                listener?.onError("Call already started on this engine")
                return null
            }
            val pcFactory = factory ?: run {
                listener?.onError("PeerConnectionFactory unavailable")
                return null
            }

            if (!hasPermission(Manifest.permission.RECORD_AUDIO)) {
                // Not fatal to SDP creation, but the peer will hear silence.
                // The caller is expected to gate on permission before calling.
                listener?.onError("Microphone permission not granted")
            }

            // Several STUN servers on 19302/3478/443: some carriers filter
            // specific UDP ports/hosts, and srflx gathering must not depend
            // on a single endpoint answering.
            val iceServers = listOf(
                PeerConnection.IceServer.builder("stun:stun.l.google.com:19302").createIceServer(),
                PeerConnection.IceServer.builder("stun:stun.cloudflare.com:3478").createIceServer(),
                PeerConnection.IceServer.builder("stun:stun.nextcloud.com:443").createIceServer()
            )
            val config = PeerConnection.RTCConfiguration(iceServers).apply {
                sdpSemantics = PeerConnection.SdpSemantics.UNIFIED_PLAN
                bundlePolicy = PeerConnection.BundlePolicy.MAXBUNDLE
                rtcpMuxPolicy = PeerConnection.RtcpMuxPolicy.REQUIRE
                iceTransportsType = PeerConnection.IceTransportsType.ALL
                // Keep gathering candidates so a WiFi<->mobile-data switch
                // mid-call produces fresh candidates for ICE restart.
                continualGatheringPolicy = PeerConnection.ContinualGatheringPolicy.GATHER_CONTINUALLY
                // ICE-TCP candidates: when carrier UDP is blocked/throttled,
                // a TCP candidate to the peer's reflexive endpoint can still
                // carry media. ALL networks: do not suppress cellular.
                tcpCandidatePolicy = PeerConnection.TcpCandidatePolicy.ENABLED
                candidateNetworkPolicy = PeerConnection.CandidateNetworkPolicy.ALL
                iceCandidatePoolSize = 10
                // Do NOT set stunCandidateKeepaliveIntervalMs (or any other
                // nullable Integer ICE field): in libwebrtc 144,
                // P2PTransportChannel::SetIceConfig dereferences
                // allocator_session() when the keepalive value differs from
                // the channel default, but at first ApplyDescription the
                // allocator_sessions_ vector is still empty -> null deref
                // SIGSEGV on network_thread (owner tombstone 2026-12-18,
                // pc 0x911fc8, both audio+video). Leave null: native
                // default STUN keepalive applies.
                // No TURN server: CGNAT/symmetric-NAT pairs may fail to connect.
            }
            CrashCapture.markStage(appContext, "peerconnection-create")
            val pc = pcFactory.createPeerConnection(config, peerConnectionObserver)
            if (pc == null) {
                listener?.onError("Failed to create PeerConnection")
                return null
            }
            peerConnection = pc

            // Audio track: always present.
            val audioConstraints = MediaConstraints().apply {
                optional.add(MediaConstraints.KeyValuePair("googEchoCancellation", "true"))
                optional.add(MediaConstraints.KeyValuePair("googAutoGainControl", "true"))
                optional.add(MediaConstraints.KeyValuePair("googNoiseSuppression", "true"))
                optional.add(MediaConstraints.KeyValuePair("googHighpassFilter", "true"))
            }
            val aSource = pcFactory.createAudioSource(audioConstraints)
            val aTrack = pcFactory.createAudioTrack(AUDIO_TRACK_ID, aSource)
            audioSource = aSource
            audioTrack = aTrack
            pc.addTrack(aTrack, listOf(STREAM_ID))

            // Video track: always negotiated so mid-call video/screen-share
            // needs no renegotiation. Capturer only runs when enabled.
            if (includeVideo) {
                val vSource = pcFactory.createVideoSource(false)
                val vTrack = pcFactory.createVideoTrack(VIDEO_TRACK_ID, vSource)
                cameraSource = vSource
                cameraTrack = vTrack
                vTrack.setEnabled(false)
                videoSender = pc.addTrack(vTrack, listOf(STREAM_ID))
                _localVideoTrack.value = vTrack
            }

            setAudioModeInCommunication()
            // Camera capturer deliberately NOT started here: defer until
            // after the offer/answer is created and set (createOffer /
            // createAnswer), so a camera HAL failure cannot take down
            // call setup before signaling even leaves the device.
            return pc
        }
    }

    // -------------------------------------------------------------- signaling

    fun createOffer(isVideo: Boolean, listener: Listener, onSdp: (String) -> Unit) {
        this.listener = listener
        val pc = ensurePeerConnection(isVideo = isVideo, includeVideo = true) ?: return
        CrashCapture.markStage(appContext, "offer-create")
        pc.createOffer(object : SdpObserver {
            override fun onCreateSuccess(description: SessionDescription) {
                pc.setLocalDescription(object : SdpObserver {
                    override fun onSetSuccess() {
                        onSdp(description.description)
                        if (isVideo) runCatching { setCameraEnabled(true) }
                    }
                    override fun onSetFailure(error: String) {
                        listener.onError("Failed to set local offer: $error")
                        }
                    override fun onCreateSuccess(d: SessionDescription) = Unit
                    override fun onCreateFailure(error: String) = Unit
                }, description)
            }

            override fun onCreateFailure(error: String) {
                listener.onError("Failed to create offer: $error")
                }

            override fun onSetSuccess() = Unit
            override fun onSetFailure(error: String) = Unit
        }, MediaConstraints())
    }

    fun createAnswer(
        remoteOfferSdp: String,
        isVideo: Boolean,
        listener: Listener,
        onSdp: (String) -> Unit
    ) {
        this.listener = listener
        // Only negotiate video if the offer has a video m-line; adding an
        // unassociated video transceiver to an audio-only offer would produce
        // an invalid answer. Our own offers always include video.
        val offerHasVideo = remoteOfferSdp.lineSequence().any { it.startsWith("m=video") }
        val pc = ensurePeerConnection(isVideo = isVideo, includeVideo = offerHasVideo) ?: return
        CrashCapture.markStage(appContext, "answer-set-remote")
        val offer = SessionDescription(SessionDescription.Type.OFFER, remoteOfferSdp)
        pc.setRemoteDescription(object : SdpObserver {
            override fun onSetSuccess() {
                onRemoteDescriptionSet()
                pc.createAnswer(object : SdpObserver {
                    override fun onCreateSuccess(description: SessionDescription) {
                        pc.setLocalDescription(object : SdpObserver {
                            override fun onSetSuccess() {
                                onSdp(description.description)
                                if (isVideo) runCatching { setCameraEnabled(true) }
                            }
                            override fun onSetFailure(error: String) {
                                listener.onError("Failed to set local answer: $error")
                                }
                            override fun onCreateSuccess(d: SessionDescription) = Unit
                            override fun onCreateFailure(error: String) = Unit
                        }, description)
                    }

                    override fun onCreateFailure(error: String) {
                        listener.onError("Failed to create answer: $error")
                        }

                    override fun onSetSuccess() = Unit
                    override fun onSetFailure(error: String) = Unit
                }, MediaConstraints())
            }

            override fun onSetFailure(error: String) {
                listener.onError("Failed to set remote offer: $error")
                }

            override fun onCreateSuccess(d: SessionDescription) = Unit
            override fun onCreateFailure(error: String) = Unit
        }, offer)
    }

    /**
     * ICE restart (caller side): new offer with fresh ICE ufrag/pwd after a
     * network change or ICE failure. The peer answers via
     * [handleRestartOffer]; media tracks/senders are untouched.
     */
    fun createRestartOffer(onSdp: (String) -> Unit, onFailure: () -> Unit = {}) {
        iceRestarted = true
        synchronized(lock) { remoteDescriptionSet = false }
        flushHeldTcpCandidates()
        val pc = synchronized(lock) { peerConnection } ?: run {
            listener?.onError("ICE restart before call started")
            runCatching { onFailure() }
            return
        }
        val constraints = MediaConstraints().apply {
            mandatory.add(MediaConstraints.KeyValuePair("IceRestart", "true"))
        }
        pc.createOffer(object : SdpObserver {
            override fun onCreateSuccess(description: SessionDescription) {
                pc.setLocalDescription(object : SdpObserver {
                    override fun onSetSuccess() { onSdp(description.description) }
                    override fun onSetFailure(error: String) {
                        listener?.onError("Failed to set restart offer: $error")
                        runCatching { onFailure() }
                    }
                    override fun onCreateSuccess(d: SessionDescription) = Unit
                    override fun onCreateFailure(error: String) = Unit
                }, description)
            }
            override fun onCreateFailure(error: String) {
                listener?.onError("Failed to create restart offer: $error")
                runCatching { onFailure() }
            }
            override fun onSetSuccess() = Unit
            override fun onSetFailure(error: String) = Unit
        }, constraints)
    }

    /** ICE restart (callee side): answer a restart offer on the live PC. */
    fun handleRestartOffer(remoteOfferSdp: String, onSdp: (String) -> Unit) {
        iceRestarted = true
        synchronized(lock) { remoteDescriptionSet = false }
        flushHeldTcpCandidates()
        val pc = synchronized(lock) { peerConnection } ?: run {
            listener?.onError("Restart offer before call started")
            return
        }
        val offer = SessionDescription(SessionDescription.Type.OFFER, remoteOfferSdp)
        pc.setRemoteDescription(object : SdpObserver {
            override fun onSetSuccess() {
                onRemoteDescriptionSet()
                pc.createAnswer(object : SdpObserver {
                    override fun onCreateSuccess(description: SessionDescription) {
                        pc.setLocalDescription(object : SdpObserver {
                            override fun onSetSuccess() { onSdp(description.description) }
                            override fun onSetFailure(error: String) {
                                listener?.onError("Failed to set restart answer: $error")
                            }
                            override fun onCreateSuccess(d: SessionDescription) = Unit
                            override fun onCreateFailure(error: String) = Unit
                        }, description)
                    }
                    override fun onCreateFailure(error: String) {
                        listener?.onError("Failed to create restart answer: $error")
                    }
                    override fun onSetSuccess() = Unit
                    override fun onSetFailure(error: String) = Unit
                }, MediaConstraints())
            }
            override fun onSetFailure(error: String) {
                listener?.onError("Failed to set restart offer: $error")
            }
            override fun onCreateSuccess(d: SessionDescription) = Unit
            override fun onCreateFailure(error: String) = Unit
        }, offer)
    }

    fun setRemoteAnswer(sdp: String) {
        val pc = synchronized(lock) { peerConnection }
        if (pc == null) {
            listener?.onError("Remote answer received before offer was created")
            return
        }
        val answer = SessionDescription(SessionDescription.Type.ANSWER, sdp)
        pc.setRemoteDescription(object : SdpObserver {
            override fun onSetSuccess() { onRemoteDescriptionSet() }
            override fun onSetFailure(error: String) {
                listener?.onError("Failed to set remote answer: $error")
                }

            override fun onCreateSuccess(d: SessionDescription) = Unit
            override fun onCreateFailure(error: String) = Unit
        }, answer)
    }

    /** [candidateJson] is `{"sdpMid":...,"sdpMLineIndex":...,"candidate":...}`. */
    fun addRemoteIceCandidate(candidateJson: String) {
        val candidate = try {
            val json = JSONObject(candidateJson)
            IceCandidate(
                if (json.isNull("sdpMid")) null else json.optString("sdpMid"),
                json.optInt("sdpMLineIndex", 0),
                json.getString("candidate")
            )
        } catch (e: Exception) {
            listener?.onError("Invalid remote ICE candidate: ${e.message}")
            return
        }
        synchronized(remoteCandidateTypes) { remoteCandidateTypes.add(candidateTypeOf(candidate.sdp)) }
        emitDiagnostics()
        synchronized(lock) {
            val pc = peerConnection
            if (pc == null || !remoteDescriptionSet) {
                // Trickle ICE can beat the SDP; buffer until remote SDP is set.
                pendingRemoteCandidates.add(candidate)
                return
            }
            pc.addIceCandidate(candidate)
        }
    }

    private fun flushHeldTcpCandidates() {
        val held = synchronized(heldTcpCandidates) {
            val copy = heldTcpCandidates.toList()
            heldTcpCandidates.clear()
            copy
        }
        held.forEach { listener?.onLocalIceCandidate(it) }
    }

    /** getStats telemetry summary (selected pair RTT/bitrate). */
    fun requestStats(onSummary: (String) -> Unit) {
        val pc = synchronized(lock) { peerConnection } ?: return
        runCatching {
            pc.getStats { report ->
                val summary = report.statsMap.values
                    .filter { it.type == "candidate-pair" }
                    .joinToString(";") { stat ->
                        val rtt = stat.members["currentRoundTripTime"]
                        val sent = stat.members["bytesSent"]
                        val recv = stat.members["bytesReceived"]
                        "pair rtt=$rtt sent=$sent recv=$recv"
                    }
                if (summary.isNotBlank()) onSummary(summary)
            }
        }
    }

    private fun applyBitrateCaps(screen: Boolean) {
        val sender = videoSender ?: return
        runCatching {
            val params = sender.parameters
            val capBps = when {
                screen && target4k -> 2_500_000
                screen -> 1_800_000
                target4k -> 1_800_000
                else -> 1_200_000
            }
            params.encodings.forEach { encoding ->
                encoding.maxBitrateBps = capBps
                encoding.maxFramerate = if (screen) SCREEN_FPS else CAMERA_FPS
            }
            sender.setParameters(params)
        }.onFailure { Log.w(TAG, "bitrate cap failed: ${it.message}") }
    }

    private fun onRemoteDescriptionSet() {
        synchronized(lock) {
            remoteDescriptionSet = true
            val pc = peerConnection ?: return
            pendingRemoteCandidates.forEach { pc.addIceCandidate(it) }
            pendingRemoteCandidates.clear()
        }
    }

    // ------------------------------------------------------------ local media

    fun setMicEnabled(enabled: Boolean) {
        synchronized(lock) { audioTrack?.setEnabled(enabled) }
    }

    fun setCameraEnabled(enabled: Boolean) {
        synchronized(lock) { setCameraEnabledLocked(enabled) }
    }

    /** Caller must hold [lock]. */
    private fun setCameraEnabledLocked(enabled: Boolean) {
        cameraEnabled = enabled
        val track = cameraTrack ?: return
        if (_isScreenSharing.value) {
            // Screen track stays on the sender; camera state applies when
            // sharing stops. Keep the camera closed while sharing.
            track.setEnabled(false)
            return
        }
        if (enabled) {
            if (!hasPermission(Manifest.permission.CAMERA)) {
                track.setEnabled(false)
                listener?.onError("Camera permission not granted")
                return
            }
            if (startCameraCaptureLocked()) {
                track.setEnabled(true)
            } else {
                track.setEnabled(false)
            }
        } else {
            track.setEnabled(false)
            stopCameraCaptureLocked()
        }
    }

    fun switchCamera() {
        synchronized(lock) {
            val capturer = cameraCapturer
            if (capturer == null || !cameraCapturing) {
                listener?.onError("Camera is not running")
                return
            }
            capturer.switchCamera(object : CameraVideoCapturer.CameraSwitchHandler {
                override fun onCameraSwitchDone(frontCamera: Boolean) {
                    isFrontCamera = frontCamera
                }

                override fun onCameraSwitchError(error: String) {
                    listener?.onError("Failed to switch camera: $error")
                }
            })
        }
    }

    /** Caller must hold [lock]. Returns true if capture is running. */
    private fun startCameraCaptureLocked(): Boolean {
        if (cameraCapturing) return true
        val source = cameraSource ?: return false
        try {
            if (cameraCapturer == null) {
                cameraCapturer = createCameraCapturer()
                if (cameraCapturer == null) {
                    listener?.onError("No camera available on this device")
                    return false
                }
                val egl = ensureEglContext() ?: return false
                val helper = SurfaceTextureHelper.create("CameraCaptureThread", egl)
                if (helper == null) {
                    listener?.onError("Failed to create camera capture thread")
                    return false
                }
                cameraHelper = helper
                cameraCapturer?.initialize(helper, appContext, source.capturerObserver)
            }
            cameraCapturer?.startCapture(
                if (target4k) 1920 else CAMERA_WIDTH,
                if (target4k) 1080 else CAMERA_HEIGHT,
                CAMERA_FPS
            )
            applyBitrateCaps(screen = false)
            cameraCapturing = true
            return true
        } catch (t: Throwable) {
            Log.w(TAG, "Camera start failed", t)
            val e = t
            listener?.onError("Failed to start camera: ${e.message}")
            return false
        }
    }

    /** Caller must hold [lock]. */
    private fun stopCameraCaptureLocked() {
        if (!cameraCapturing) return
        cameraCapturing = false
        runCatching { cameraCapturer?.stopCapture() }
            .onFailure { Log.w(TAG, "Camera stop failed: ${it.message}") }
    }

    private fun createCameraCapturer(): CameraVideoCapturer? {
        val enumerator = if (Camera2Enumerator.isSupported(appContext)) {
            Camera2Enumerator(appContext)
        } else {
            Camera1Enumerator(false)
        }
        val deviceNames = enumerator.deviceNames?.toList().orEmpty()
        // Prefer the front camera; fall back to any camera that exists.
        val ordered = deviceNames.sortedByDescending { enumerator.isFrontFacing(it) }
        for (name in ordered) {
            val capturer = enumerator.createCapturer(name, cameraEventsHandler)
            if (capturer != null) {
                isFrontCamera = enumerator.isFrontFacing(name)
                return capturer as? CameraVideoCapturer
            }
        }
        return null
    }

    private val cameraEventsHandler = object : CameraVideoCapturer.CameraEventsHandler {
        override fun onCameraError(error: String) {
            runCatching { listener?.onError("Camera error: $error") }
        }

        override fun onCameraDisconnected() {
            runCatching { listener?.onError("Camera disconnected") }
        }

        override fun onCameraFreezed(error: String) {
            runCatching { listener?.onError("Camera frozen: $error") }
        }

        override fun onCameraOpening(cameraName: String) = Unit
        override fun onFirstFrameAvailable() = Unit
        override fun onCameraClosed() = Unit
    }

    // ------------------------------------------------------------- screen share

    /**
     * Starts sending the screen on the existing video sender (no
     * renegotiation). The mediaProjection foreground service must already be
     * running (see class docs). Returns false on any failure; the camera
     * track stays on the sender in that case.
     */
    fun startScreenShare(resultCode: Int, data: Intent): Boolean {
        synchronized(lock) {
            if (disposed) return false
            if (_isScreenSharing.value) return true
            if (resultCode != Activity.RESULT_OK) {
                listener?.onError("Screen share permission was not granted")
                return false
            }
            val sender = videoSender
            val pcFactory = factory
            if (sender == null || pcFactory == null) {
                listener?.onError("Screen share needs an active call with a video track")
                return false
            }
            return try {
                val source = pcFactory.createVideoSource(true)
                val track = pcFactory.createVideoTrack(SCREEN_TRACK_ID, source)
                val capturer = ScreenCapturerAndroid(
                    data,
                    object : MediaProjection.Callback() {
                        override fun onStop() {
                            // User/system stopped the projection (e.g. the
                            // system "stop sharing" chip). Fall back to camera.
                            stopScreenShare()
                        }
                    }
                )
                val egl = ensureEglContext()
                    ?: throw IllegalStateException("EGL unavailable for screen share")
                val helper = SurfaceTextureHelper.create("ScreenCaptureThread", egl)
                    ?: throw IllegalStateException("Failed to create screen capture thread")
                capturer.initialize(helper, appContext, source.capturerObserver)
                val (width, height) = screenCaptureSize()
                capturer.startCapture(width, height, SCREEN_FPS)

                // RtpSender.setTrack is the Android Java API's replaceTrack:
                // swaps the sent track without renegotiation. Ownership stays
                // with us (false) so dispose order is explicit.
                if (!sender.setTrack(track, false)) {
                    runCatching { capturer.stopCapture() }
                    capturer.dispose()
                    helper.dispose()
                    track.dispose()
                    source.dispose()
                    listener?.onError("Failed to switch video sender to screen share")
                    return false
                }
                setSenderDegradationPreference(RtpParameters.DegradationPreference.MAINTAIN_RESOLUTION)

                screenSource = source
                screenTrack = track
                screenCapturer = capturer
                screenHelper = helper
                // Camera closes while sharing; it reopens on stop if enabled.
                stopCameraCaptureLocked()
                cameraTrack?.setEnabled(false)
                _localVideoTrack.value = track
                _isScreenSharing.value = true
                AetherMediaService.updateScreenSharing(true)
                true
            } catch (e: Exception) {
                Log.w(TAG, "Screen share start failed", e)
                listener?.onError("Failed to start screen share: ${e.message}")
                false
            }
        }
    }

    fun stopScreenShare() {
        synchronized(lock) {
            if (!_isScreenSharing.value && screenCapturer == null) return
            // Clear state first: stopping the capturer stops the projection,
            // which fires onStop -> stopScreenShare() again. The re-entrant
            // call must be a no-op.
            val capturer = screenCapturer
            val helper = screenHelper
            val track = screenTrack
            val source = screenSource
            screenCapturer = null
            screenHelper = null
            screenTrack = null
            screenSource = null
            _isScreenSharing.value = false
            AetherMediaService.updateScreenSharing(false)

            // Put the camera track back on the sender before disposing the
            // screen track so the sender never points at a disposed track.
            val camTrack = cameraTrack
            if (camTrack != null) {
                videoSender?.setTrack(camTrack, false)
                setSenderDegradationPreference(RtpParameters.DegradationPreference.BALANCED)
                _localVideoTrack.value = camTrack
            } else {
                videoSender?.setTrack(null, false)
                _localVideoTrack.value = null
            }

            runCatching { capturer?.stopCapture() }
            runCatching { capturer?.dispose() }
            runCatching { helper?.dispose() }
            runCatching { track?.dispose() }
            runCatching { source?.dispose() }

            if (!disposed && cameraEnabled) {
                setCameraEnabledLocked(true)
            }
        }
    }

    private fun setSenderDegradationPreference(preference: RtpParameters.DegradationPreference) {
        val sender = videoSender ?: return
        runCatching {
            val params = sender.parameters
            params.degradationPreference = preference
            sender.setParameters(params)
        }.onFailure { Log.w(TAG, "setParameters failed: ${it.message}") }
    }

    /** Display size capped at 1920 wide, even dimensions for the encoder. */
    private fun screenCaptureSize(): Pair<Int, Int> {
        val (rawWidth, rawHeight) = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val wm = appContext.getSystemService(Context.WINDOW_SERVICE) as WindowManager
            val bounds = wm.currentWindowMetrics.bounds
            bounds.width() to bounds.height()
        } else {
            val metrics = appContext.resources.displayMetrics
            metrics.widthPixels to metrics.heightPixels
        }
        var width = rawWidth.coerceAtLeast(2)
        var height = rawHeight.coerceAtLeast(2)
        val maxLongEdge = if (target4k) 1600 else 1280
        val longEdge = maxOf(width, height)
        if (longEdge > maxLongEdge) {
            width = (width.toLong() * maxLongEdge / longEdge).toInt()
            height = (height.toLong() * maxLongEdge / longEdge).toInt()
        }
        // H.264/VP8 encoders want even dimensions.
        width -= width % 2
        height -= height % 2
        return width.coerceAtLeast(2) to height.coerceAtLeast(2)
    }

    // ------------------------------------------------------------------ audio

    /**
     * Routes call audio to the loudspeaker or back to the earpiece/default
     * communication device. Also puts the AudioManager in
     * MODE_IN_COMMUNICATION; [dispose] restores MODE_NORMAL.
     */
    fun setSpeakerphone(enabled: Boolean) {
        val audioManager = appContext.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            ?: return
        runCatching {
            audioManager.mode = AudioManager.MODE_IN_COMMUNICATION
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                if (enabled) {
                    val speaker = audioManager.availableCommunicationDevices.firstOrNull {
                        it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER
                    }
                    if (speaker != null) {
                        audioManager.setCommunicationDevice(speaker)
                    } else {
                        @Suppress("DEPRECATION")
                        audioManager.isSpeakerphoneOn = true
                    }
                } else {
                    audioManager.clearCommunicationDevice()
                }
            } else {
                @Suppress("DEPRECATION")
                audioManager.isSpeakerphoneOn = enabled
            }
        }.onFailure { Log.w(TAG, "Speakerphone toggle failed: ${it.message}") }
    }

    private fun setAudioModeInCommunication() {
        val audioManager = appContext.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
        runCatching { audioManager?.mode = AudioManager.MODE_IN_COMMUNICATION }
    }

    private fun restoreAudioMode() {
        val audioManager = appContext.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            ?: return
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                audioManager.clearCommunicationDevice()
            }
            @Suppress("DEPRECATION")
            audioManager.isSpeakerphoneOn = false
            audioManager.mode = AudioManager.MODE_NORMAL
        }
    }

    // ----------------------------------------------------------------- dispose

    fun dispose() {
        synchronized(lock) {
            if (disposed) return
            disposed = true
        }
        // stopScreenShare takes the lock itself and must run while the sender
        // still exists; it also flips the service session state back.
        stopScreenShare()
        synchronized(lock) {
            stopCameraCaptureLocked()
            runCatching { cameraCapturer?.dispose() }
            cameraCapturer = null
            runCatching { cameraHelper?.dispose() }
            cameraHelper = null

            _localVideoTrack.value = null
            _remoteVideoTrack.value = null
            _isScreenSharing.value = false

            runCatching { peerConnection?.close() }
            runCatching { peerConnection?.dispose() }
            peerConnection = null
            videoSender = null

            runCatching { cameraTrack?.dispose() }
            cameraTrack = null
            runCatching { cameraSource?.dispose() }
            cameraSource = null
            runCatching { audioTrack?.dispose() }
            audioTrack = null
            runCatching { audioSource?.dispose() }
            audioSource = null

            pendingRemoteCandidates.clear()
            listener = null

            runCatching { factory?.dispose() }
            factory = null
            runCatching { audioDeviceModule?.release() }
            audioDeviceModule = null
            runCatching { eglBase?.release() }
            _eglContextFlow.value = null
        }
        restoreAudioMode()
    }

    // ---------------------------------------------------------------- observer

    private val peerConnectionObserver = object : PeerConnection.Observer {
        override fun onSignalingChange(state: PeerConnection.SignalingState) = Unit

        override fun onIceConnectionChange(state: PeerConnection.IceConnectionState) {
            when (state) {
                PeerConnection.IceConnectionState.FAILED -> {
                    // Deliberately NOT forwarded: onConnectionChange(FAILED)
                    // fires for the same failure and is the single driver
                    // of ICE restart / user error. Forwarding both raced
                    // two restarts (and two error snackbars) per failure.
                    Log.w(TAG, "ICE connection FAILED (handled via onConnectionChange)")
                }
                PeerConnection.IceConnectionState.DISCONNECTED ->
                    listener?.onConnectionStateChanged("disconnected")
                PeerConnection.IceConnectionState.CLOSED ->
                    listener?.onConnectionStateChanged("closed")
                else -> Unit
            }
        }

        override fun onIceConnectionReceivingChange(receiving: Boolean) = Unit

        override fun onIceGatheringChange(state: PeerConnection.IceGatheringState) {
            CrashCapture.markStage(appContext, "ice-gathering-" + state.name.lowercase())
            iceGatheringState = state.name.lowercase()
            emitDiagnostics()
        }

        override fun onIceCandidate(candidate: IceCandidate) {
            synchronized(localCandidateTypes) { localCandidateTypes.add(candidateTypeOf(candidate.sdp)) }
            emitDiagnostics()
            val json = JSONObject().apply {
                put("sdpMid", candidate.sdpMid ?: JSONObject.NULL)
                put("sdpMLineIndex", candidate.sdpMLineIndex)
                put("candidate", candidate.sdp)
            }.toString()
            val isTcp = candidate.sdp.contains(" tcp ", ignoreCase = true)
            if (isTcp && !iceRestarted) {
                synchronized(heldTcpCandidates) {
                    if (heldTcpCandidates.size < 32) heldTcpCandidates.add(json)
                }
                return
            }
            listener?.onLocalIceCandidate(json)
        }

        override fun onIceCandidatesRemoved(candidates: Array<out IceCandidate>) {
            val pc = synchronized(lock) { peerConnection }
            pc?.removeIceCandidates(candidates.toList().toTypedArray())
        }

        override fun onAddStream(stream: MediaStream) = Unit
        override fun onRemoveStream(stream: MediaStream) = Unit
        override fun onDataChannel(channel: DataChannel) = Unit
        override fun onRenegotiationNeeded() = Unit

        override fun onAddTrack(receiver: RtpReceiver, streams: Array<out MediaStream>) {
            (receiver.track() as? VideoTrack)?.let {
                ensureEglContext() // renderer needs EGL even on audio-first calls
                _remoteVideoTrack.value = it
            }
        }

        override fun onRemoveTrack(receiver: RtpReceiver) {
            val removed = receiver.track() as? VideoTrack ?: return
            if (_remoteVideoTrack.value === removed) {
                _remoteVideoTrack.value = null
            }
        }

        override fun onTrack(transceiver: RtpTransceiver) {
            (transceiver.receiver.track() as? VideoTrack)?.let {
                ensureEglContext()
                _remoteVideoTrack.value = it
            }
        }

        override fun onConnectionChange(state: PeerConnection.PeerConnectionState) {
            if (state == PeerConnection.PeerConnectionState.CONNECTED) {
                CrashCapture.clearStage(appContext)
            } else {
                CrashCapture.markStage(appContext, "connection-" + state.name.lowercase())
            }
            listener?.onConnectionStateChanged(
                when (state) {
                    PeerConnection.PeerConnectionState.NEW -> "new"
                    PeerConnection.PeerConnectionState.CONNECTING -> "connecting"
                    PeerConnection.PeerConnectionState.CONNECTED -> "connected"
                    PeerConnection.PeerConnectionState.DISCONNECTED -> "disconnected"
                    PeerConnection.PeerConnectionState.FAILED -> "failed"
                    PeerConnection.PeerConnectionState.CLOSED -> "closed"
                }
            )
        }

        override fun onSelectedCandidatePairChanged(event: CandidatePairChangeEvent) {
            selectedPairSummary =
                "${candidateTypeOf(event.local.sdp)} -> ${candidateTypeOf(event.remote.sdp)}"
            emitDiagnostics()
        }
    }

    private fun hasPermission(permission: String): Boolean =
        ContextCompat.checkSelfPermission(appContext, permission) == PackageManager.PERMISSION_GRANTED

    private companion object {
        const val TAG = "WebRtcCallEngine"
        const val STREAM_ID = "aether-call-stream"
        const val AUDIO_TRACK_ID = "aether-audio"
        const val VIDEO_TRACK_ID = "aether-video"
        const val SCREEN_TRACK_ID = "aether-screen"
        const val CAMERA_WIDTH = 1280
        const val CAMERA_HEIGHT = 720
        const val CAMERA_FPS = 30
        const val SCREEN_FPS = 15
        const val MAX_SCREEN_WIDTH = 1920

        @Volatile private var nativeInitialized = false

        /** Loads libjingle + Android globals exactly once per process. */
        fun ensureNativeInitialized(context: Context) {
            if (nativeInitialized) return
            synchronized(WebRtcCallEngine::class.java) {
                if (nativeInitialized) return
                // Latch BEFORE initialize: if native init partially
                // completes and then throws/aborts partway, a second
                // initialize() call into half-initialized native state
                // is itself an abort risk. One attempt per process.
                nativeInitialized = true
                PeerConnectionFactory.initialize(
                    PeerConnectionFactory.InitializationOptions.builder(context.applicationContext)
                        .createInitializationOptions()
                )
                if (com.example.BuildConfig.DEBUG) {
                    // Pre-abort native diagnostics in debug builds only;
                    // release log-stripping is unaffected.
                    runCatching {
                        Logging.enableLogToDebugOutput(Logging.Severity.LS_INFO)
                    }
                }
            }
        }
    }
}

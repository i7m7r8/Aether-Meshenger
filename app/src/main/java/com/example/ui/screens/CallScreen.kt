package com.example.ui.screens

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material.icons.filled.Cameraswitch
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.MicOff
import androidx.compose.material.icons.filled.ScreenShare
import androidx.compose.material.icons.filled.StopScreenShare
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.VideocamOff
import androidx.compose.material.icons.filled.VolumeOff
import androidx.compose.material.icons.filled.VolumeUp
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.res.stringResource
import com.example.R
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import com.example.ui.CallOverlayUiState
import com.example.ui.components.NodeAvatar
import com.example.ui.components.StatusPill
import kotlinx.coroutines.delay
import org.webrtc.EglBase
import org.webrtc.RendererCommon
import org.webrtc.SurfaceViewRenderer
import org.webrtc.VideoTrack

/**
 * In-call screen rendering the real WebRTC tracks from WebRtcCallEngine:
 * remote video full-screen, local video (or shared screen) as picture-in-
 * picture. Everything shown is either a real track, the connection state
 * reported by the engine, or a control wired to a callback — no simulated
 * resolution/fps/encryption claims.
 *
 * @param eglContext engine's EGL context, required to init the renderers.
 * @param localVideoTrack engine local track (camera, or screen while sharing).
 * @param remoteVideoTrack engine remote track; null until the peer's video
 *   track arrives.
 * @param sasEmojis short authentication string computed by the caller from
 *   the peers' public keys; shown only when non-blank.
 * @param connectionState engine connection state ("connecting", "connected",
 *   "disconnected", "failed", ...); blank falls back to [CallOverlayUiState].
 * @param onStopScreenShare stops an active screen share (starting goes
 *   through the system consent dialog and [onScreenShareGranted]).
 */
@Composable
fun CallScreen(
    callState: CallOverlayUiState,
    localNodeId: String,
    torParanoidMode: Boolean,
    micAmplitude: Float,
    eglContext: EglBase.Context? = null,
    localVideoTrack: VideoTrack? = null,
    remoteVideoTrack: VideoTrack? = null,
    sasEmojis: String = "",
    connectionState: String = "",
    onPermissionsReady: () -> Unit,
    onToggleMute: () -> Unit,
    onToggleSpeaker: () -> Unit,
    onToggleCamera: () -> Unit,
    onToggleVideo: () -> Unit,
    onScreenShareGranted: (Int, Intent) -> Unit,
    onStopScreenShare: () -> Unit = {},
    /** Called when this screen leaves composition: renderers have
     *  removed their sinks, so the engine/EGL may now be disposed. */
    onDisposeCallEngine: () -> Unit = {},
    onEndCall: () -> Unit
) {
    BackHandler(onBack = onEndCall)
    val scheme = MaterialTheme.colorScheme

    // Engine disposal is deferred until here: disposing engine/EGL/tracks
    // while a SurfaceViewRenderer is still attached with a sink can abort
    // natively. Child renderer effects dispose before this parent effect,
    // so sinks are removed and renderers released first.
    DisposableEffect(Unit) {
        onDispose { runCatching { onDisposeCallEngine() } }
    }

    val context = LocalContext.current
    var elapsedSec by remember { mutableLongStateOf(0L) }

    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        )
    }
    var hasAudioPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        )
    }

    val permissionsLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        hasCameraPermission = results[Manifest.permission.CAMERA] ?: hasCameraPermission
        hasAudioPermission = results[Manifest.permission.RECORD_AUDIO] ?: hasAudioPermission
        onPermissionsReady()
    }

    val screenCaptureLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val data = result.data
        if (result.resultCode == Activity.RESULT_OK && data != null) {
            onScreenShareGranted(result.resultCode, data)
        }
    }

    LaunchedEffect(Unit) {
        val needed = buildList {
            if (!hasAudioPermission) add(Manifest.permission.RECORD_AUDIO)
            if (callState.isVideo && !hasCameraPermission) add(Manifest.permission.CAMERA)
        }
        if (needed.isNotEmpty()) {
            permissionsLauncher.launch(needed.toTypedArray())
        } else {
            onPermissionsReady()
        }
    }

    // Call duration counts only once media is actually connected.
    LaunchedEffect(callState.isConnected) {
        if (callState.isConnected) {
            while (true) {
                delay(1000)
                elapsedSec++
            }
        }
    }

    val formattedTime = "%02d:%02d".format(elapsedSec / 60, elapsedSec % 60)
    val stateLabel = connectionState.ifBlank {
        if (callState.isConnected) "connected" else "connecting"
    }
    val showRemoteVideo = remoteVideoTrack != null && eglContext != null
    val showLocalPreview = (callState.isVideo || callState.isScreenShare) &&
        localVideoTrack != null && eglContext != null

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(scheme.background)
    ) {
        if (showRemoteVideo) {
            VideoTrackRenderer(
                track = remoteVideoTrack,
                eglContext = eglContext,
                mirror = false,
                modifier = Modifier.fillMaxSize()
            )
        } else {
            AudioCallCenter(
                peerName = callState.peerName,
                stateLabel = stateLabel,
                isScreenShare = callState.isScreenShare,
                isConnected = callState.isConnected,
                micAmplitude = if (callState.isMuted) 0f else micAmplitude,
                modifier = Modifier.align(Alignment.Center)
            )
        }

        // Local preview picture-in-picture. Mirrored only for the front
        // camera; a shared screen must never be mirrored.
        if (showLocalPreview) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = Color.Black,
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .statusBarsPadding()
                    .padding(top = 96.dp, end = 16.dp)
                    .width(108.dp)
                    .height(144.dp)
            ) {
                Box(modifier = Modifier.fillMaxSize()) {
                    VideoTrackRenderer(
                        track = localVideoTrack,
                        eglContext = eglContext,
                        mirror = !callState.isScreenShare && callState.isFrontCamera,
                        zOrderMediaOverlay = true,
                        modifier = Modifier.fillMaxSize()
                    )
                    if (callState.isVideo && !callState.isScreenShare) {
                        Surface(
                            shape = CircleShape,
                            color = Color.Black.copy(alpha = 0.55f),
                            modifier = Modifier
                                .align(Alignment.BottomEnd)
                                .padding(6.dp)
                                .size(36.dp)
                        ) {
                            IconButton(
                                onClick = onToggleCamera,
                                modifier = Modifier
                                    .fillMaxSize()
                                    .testTag("flip_camera_button")
                            ) {
                                Icon(
                                    Icons.Filled.Cameraswitch,
                                    contentDescription = stringResource(R.string.call_flip),
                                    tint = Color.White,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                    }
                }
            }
        }

        // Header: peer, real connection state, SAS verification.
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .statusBarsPadding()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                StatusPill(
                    label = when {
                        callState.isScreenShare -> stringResource(R.string.call_sharing_screen)
                        stateLabel == "connected" -> stringResource(R.string.call_connected)
                        stateLabel == "failed" -> stringResource(R.string.call_failed)
                        stateLabel == "disconnected" -> stringResource(R.string.call_disconnected)
                        stateLabel == "connecting" -> stringResource(R.string.call_connecting)
                        else -> stateLabel.replaceFirstChar { it.uppercase() }
                    },
                    color = when {
                        callState.isConnected -> scheme.secondary
                        stateLabel == "failed" -> scheme.error
                        else -> scheme.tertiary
                    }
                )
                if (callState.isConnected) {
                    StatusPill(label = formattedTime, color = scheme.primary)
                }
            }
            Surface(
                color = scheme.surfaceContainerHigh.copy(alpha = 0.92f),
                shape = RoundedCornerShape(14.dp)
            ) {
                Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                    Text(
                        text = callState.peerName,
                        style = MaterialTheme.typography.titleLarge,
                        color = scheme.onSurface
                    )
                    if (callState.signalingWarning.isNotBlank()) {
                        Text(
                            text = stringResource(R.string.call_signaling_not_acked),
                            style = MaterialTheme.typography.labelMedium,
                            color = scheme.tertiary
                        )
                    }
                    if (callState.iceDiagnostics.isNotBlank()) {
                        Text(
                            text = callState.iceDiagnostics,
                            style = MaterialTheme.typography.labelSmall,
                            color = scheme.onSurfaceVariant
                        )
                    }
                    if (sasEmojis.isNotBlank()) {
                        Text(
                            text = stringResource(R.string.call_verify_peer, sasEmojis),
                            style = MaterialTheme.typography.labelMedium,
                            color = scheme.secondary
                        )
                    }
                }
            }
            if (torParanoidMode) {
                // Honest limit: WebRTC media is direct UDP and does not go
                // through Tor, so peers see each other's IP address.
                StatusPill(
                    label = stringResource(R.string.call_tor_direct),
                    color = scheme.tertiary
                )
            }
            if (callState.isVideo && !hasCameraPermission) {
                Button(
                    onClick = {
                        permissionsLauncher.launch(
                            arrayOf(Manifest.permission.CAMERA, Manifest.permission.RECORD_AUDIO)
                        )
                    }
                ) {
                    Text(stringResource(R.string.call_grant_camera))
                }
            }
            if (!hasAudioPermission) {
                Text(
                    text = stringResource(R.string.call_mic_not_granted),
                    style = MaterialTheme.typography.labelMedium,
                    color = scheme.tertiary
                )
            }
        }

        // Controls dock.
        Surface(
            color = scheme.surfaceContainerHigh.copy(alpha = 0.95f),
            shape = RoundedCornerShape(28.dp),
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .navigationBarsPadding()
                .padding(16.dp)
                .fillMaxWidth()
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 12.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically
            ) {
                CallControl(
                    icon = if (callState.isMuted) Icons.Filled.MicOff else Icons.Filled.Mic,
                    label = stringResource(if (callState.isMuted) R.string.call_unmute else R.string.call_mute),
                    active = callState.isMuted,
                    onClick = onToggleMute
                )
                CallControl(
                    icon = if (callState.isSpeakerOn) Icons.Filled.VolumeUp else Icons.Filled.VolumeOff,
                    label = stringResource(R.string.call_speaker),
                    active = callState.isSpeakerOn,
                    onClick = onToggleSpeaker
                )
                CallControl(
                    icon = if (callState.isVideo) Icons.Filled.Videocam else Icons.Filled.VideocamOff,
                    label = stringResource(R.string.chat_video),
                    active = callState.isVideo,
                    onClick = onToggleVideo
                )
                CallControl(
                    icon = if (callState.isScreenShare) {
                        Icons.Filled.StopScreenShare
                    } else {
                        Icons.Filled.ScreenShare
                    },
                    label = stringResource(if (callState.isScreenShare) R.string.call_stop_share else R.string.call_share),
                    active = callState.isScreenShare,
                    onClick = {
                        if (callState.isScreenShare) {
                            onStopScreenShare()
                        } else {
                            val mpm = context.getSystemService(
                                Context.MEDIA_PROJECTION_SERVICE
                            ) as MediaProjectionManager
                            screenCaptureLauncher.launch(mpm.createScreenCaptureIntent())
                        }
                    }
                )
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Surface(
                        shape = CircleShape,
                        color = scheme.error,
                        modifier = Modifier.size(64.dp)
                    ) {
                        IconButton(
                            onClick = onEndCall,
                            modifier = Modifier
                                .fillMaxSize()
                                .testTag("end_call_button")
                        ) {
                            Icon(
                                Icons.Filled.CallEnd,
                                contentDescription = stringResource(R.string.call_end_desc),
                                tint = scheme.onError,
                                modifier = Modifier.size(28.dp)
                            )
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = stringResource(R.string.call_end),
                        style = MaterialTheme.typography.labelSmall,
                        color = scheme.error
                    )
                }
            }
        }
    }
}

/**
 * Renders a WebRTC [VideoTrack] into a [SurfaceViewRenderer]. The sink is
 * detached and the renderer released on dispose; the track itself is owned
 * by the engine and is never disposed here.
 */
@Composable
private fun VideoTrackRenderer(
    track: VideoTrack?,
    eglContext: EglBase.Context?,
    mirror: Boolean,
    modifier: Modifier = Modifier,
    zOrderMediaOverlay: Boolean = false
) {
    if (track == null || eglContext == null) {
        Box(modifier = modifier.background(Color.Black))
        return
    }
    val context = LocalContext.current
    // key(track, eglContext): a track or EGL change builds a fresh
    // renderer; the old one's single DisposableEffect removes its sink
    // BEFORE releasing it (never release-then-remove, never addSink to
    // a released renderer).
    key(track, eglContext) {
        val (renderer, initOk) = remember(eglContext) {
            var ok = false
            val view = SurfaceViewRenderer(context).apply {
                runCatching {
                    init(eglContext, null)
                    setEnableHardwareScaler(true)
                    setScalingType(RendererCommon.ScalingType.SCALE_ASPECT_FILL)
                    setZOrderMediaOverlay(zOrderMediaOverlay)
                    ok = true
                }
            }
            view to ok
        }
        AndroidView(
            factory = { renderer },
            update = { view -> view.setMirror(mirror) },
            modifier = modifier
        )
        DisposableEffect(track, renderer) {
            // Never addSink to a renderer whose init failed.
            if (initOk) runCatching { track.addSink(renderer) }
            onDispose {
                runCatching { track.removeSink(renderer) }
                runCatching { renderer.release() }
            }
        }
    }
}

@Composable
private fun CallControl(
    icon: ImageVector,
    label: String,
    active: Boolean,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Surface(
            shape = CircleShape,
            color = if (active) scheme.primaryContainer else scheme.surfaceContainerHighest,
            modifier = Modifier.size(52.dp)
        ) {
            IconButton(onClick = onClick, enabled = enabled) {
                Icon(
                    imageVector = icon,
                    contentDescription = label,
                    tint = when {
                        !enabled -> scheme.onSurfaceVariant.copy(alpha = 0.4f)
                        active -> scheme.onPrimaryContainer
                        else -> scheme.onSurface
                    }
                )
            }
        }
        Spacer(Modifier.height(4.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = if (enabled) scheme.onSurfaceVariant
            else scheme.onSurfaceVariant.copy(alpha = 0.4f)
        )
    }
}

@Composable
private fun AudioCallCenter(
    peerName: String,
    stateLabel: String,
    isScreenShare: Boolean,
    isConnected: Boolean,
    micAmplitude: Float,
    modifier: Modifier = Modifier
) {
    val scheme = MaterialTheme.colorScheme
    val transition = rememberInfiniteTransition(label = "audio_pulse")
    val idleScale by transition.animateFloat(
        initialValue = 0.96f,
        targetValue = 1.08f,
        animationSpec = infiniteRepeatable(tween(1100), RepeatMode.Reverse),
        label = "scale"
    )
    val dynamicScale = idleScale + micAmplitude.coerceIn(0f, 1f) * 0.35f
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Box(contentAlignment = Alignment.Center) {
            Box(
                modifier = Modifier
                    .size(148.dp)
                    .scale(dynamicScale)
                    .clip(CircleShape)
                    .background(scheme.primary.copy(alpha = 0.14f))
                    .border(1.5.dp, scheme.primary.copy(alpha = 0.55f), CircleShape)
            )
            NodeAvatar(title = peerName, accentHex = 0L, size = 104.dp)
        }
        Text(
            text = stringResource(
                when {
                    isScreenShare -> R.string.call_you_sharing
                    isConnected -> R.string.call_connected
                    stateLabel == "failed" -> R.string.call_could_not_connect
                    stateLabel == "disconnected" -> R.string.call_interrupted
                    else -> R.string.call_connecting
                }
            ),
            style = MaterialTheme.typography.bodyMedium,
            color = when {
                isConnected -> scheme.secondary
                stateLabel == "failed" -> scheme.error
                else -> scheme.tertiary
            }
        )
    }
}

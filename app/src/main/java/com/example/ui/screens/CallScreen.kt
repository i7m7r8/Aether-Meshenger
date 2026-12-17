package com.example.ui.screens

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioRecord
import android.media.MediaRecorder
import android.media.projection.MediaProjectionManager
import android.util.Size
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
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
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material.icons.filled.Cameraswitch
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.MicOff
import androidx.compose.material.icons.filled.ScreenShare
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
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.crypto.QuantumCryptoEngine
import com.example.ui.CallOverlayUiState
import com.example.ui.components.NodeAvatar
import com.example.ui.components.StatusPill
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianBg
import com.example.ui.theme.ObsidianSurfaceHigh
import com.example.ui.theme.QuantumCyan
import com.example.ui.theme.TorViolet
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import java.util.concurrent.Executors
import kotlin.math.sqrt

@Composable
fun CallScreen(
    callState: CallOverlayUiState,
    localNodeId: String,
    torParanoidMode: Boolean,
    onPermissionsReady: () -> Unit,
    onToggleMute: () -> Unit,
    onToggleSpeaker: () -> Unit,
    onToggleCamera: () -> Unit,
    onToggleVideo: () -> Unit,
    onScreenShareGranted: (Int, Intent) -> Unit,
    onEndCall: () -> Unit
) {
    BackHandler(onBack = onEndCall)

    val context = LocalContext.current
    var elapsedSec by remember { mutableLongStateOf(0L) }
    var liveResolution by remember { mutableStateOf(if (callState.target4kUhd) "3840x2160" else "1920x1080") }
    var liveFps by remember { mutableIntStateOf(0) }
    var micAmplitude by remember { mutableFloatStateOf(0f) }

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

    // Real AudioManager speakerphone routing
    DisposableEffect(callState.isSpeakerOn) {
        val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
        runCatching {
            am?.mode = AudioManager.MODE_IN_COMMUNICATION
            @Suppress("DEPRECATION")
            am?.isSpeakerphoneOn = callState.isSpeakerOn
        }
        onDispose {
            runCatching {
                am?.mode = AudioManager.MODE_NORMAL
                @Suppress("DEPRECATION")
                am?.isSpeakerphoneOn = false
            }
        }
    }

    // Real AudioRecord RMS meter when RECORD_AUDIO is granted and unmuted
    LaunchedEffect(hasAudioPermission, callState.isMuted) {
        if (hasAudioPermission && !callState.isMuted) {
            withContext(Dispatchers.IO) {
                runCatching {
                    val bufSize = AudioRecord.getMinBufferSize(
                        16000,
                        AudioFormat.CHANNEL_IN_MONO,
                        AudioFormat.ENCODING_PCM_16BIT
                    ).coerceAtLeast(1024)
                    @SuppressLint("MissingPermission")
                    val recorder = AudioRecord(
                        MediaRecorder.AudioSource.VOICE_COMMUNICATION,
                        16000,
                        AudioFormat.CHANNEL_IN_MONO,
                        AudioFormat.ENCODING_PCM_16BIT,
                        bufSize
                    )
                    if (recorder.state == AudioRecord.STATE_INITIALIZED) {
                        recorder.startRecording()
                        val buf = ShortArray(bufSize / 2)
                        while (isActive) {
                            val read = recorder.read(buf, 0, buf.size)
                            if (read > 0) {
                                var sum = 0.0
                                for (i in 0 until read) {
                                    sum += buf[i] * buf[i].toDouble()
                                }
                                val rms = sqrt(sum / read).toFloat()
                                micAmplitude = (rms / 6000f).coerceIn(0f, 1f)
                            }
                            delay(60)
                        }
                        runCatching { recorder.stop() }
                    }
                    runCatching { recorder.release() }
                }
            }
        } else {
            micAmplitude = 0f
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
        while (true) {
            delay(1000)
            elapsedSec++
        }
    }

    val sasEmojis = remember(localNodeId, callState.peerNodeId) {
        QuantumCryptoEngine.deriveSasEmojis(localNodeId, callState.peerNodeId).joinToString(" ")
    }

    val formattedTime = "%02d:%02d".format(elapsedSec / 60, elapsedSec % 60)

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(ObsidianBg)
    ) {
        if (callState.isVideo && hasCameraPermission) {
            Camera4kPreview(
                useFrontCamera = callState.isFrontCamera,
                target4k = callState.target4kUhd,
                onMetricsUpdate = { res, fps ->
                    liveResolution = res
                    liveFps = fps
                },
                modifier = Modifier.fillMaxSize()
            )
        } else {
            AudioCallPulseCenter(
                peerName = callState.peerName,
                isScreenShare = callState.isScreenShare,
                micAmplitude = micAmplitude,
                modifier = Modifier.align(Alignment.Center)
            )
        }

        // Top Telemetry Overlay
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
                        callState.isScreenShare -> "SCREEN SHARE LIVE • E2EE"
                        callState.isVideo -> "$liveResolution • ${liveFps}fps"
                        else -> "QUANTUM AUDIO • OPUS"
                    },
                    color = if (torParanoidMode) TorViolet else MeshEmerald
                )
                StatusPill(
                    label = formattedTime,
                    color = QuantumCyan
                )
            }
            Surface(
                color = ObsidianBg.copy(alpha = 0.72f),
                shape = RoundedCornerShape(14.dp)
            ) {
                Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                    Text(
                        text = callState.peerName,
                        style = MaterialTheme.typography.titleLarge,
                        color = Color.White
                    )
                    Text(
                        text = "SAS E2EE Verify: $sasEmojis • ML-KEM-768",
                        style = MaterialTheme.typography.labelMedium,
                        color = MeshEmerald
                    )
                }
            }

            if (callState.isVideo && !hasCameraPermission) {
                Button(
                    onClick = { permissionsLauncher.launch(arrayOf(Manifest.permission.CAMERA, Manifest.permission.RECORD_AUDIO)) }
                ) {
                    Text("Grant Camera Permission for 4K Video")
                }
            }
        }

        // Bottom Controls Dock
        Surface(
            color = ObsidianSurfaceHigh.copy(alpha = 0.92f),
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
                    .padding(horizontal = 12.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically
            ) {
                CallControlCircle(
                    icon = if (callState.isMuted) Icons.Filled.MicOff else Icons.Filled.Mic,
                    contentDescription = "Mute microphone",
                    active = callState.isMuted,
                    onClick = onToggleMute
                )
                CallControlCircle(
                    icon = if (callState.isVideo) Icons.Filled.Videocam else Icons.Filled.VideocamOff,
                    contentDescription = "Toggle 4K video",
                    active = callState.isVideo,
                    onClick = onToggleVideo
                )
                CallControlCircle(
                    icon = Icons.Filled.ScreenShare,
                    contentDescription = "Share screen",
                    active = callState.isScreenShare,
                    onClick = {
                        val mpm = context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
                        screenCaptureLauncher.launch(mpm.createScreenCaptureIntent())
                    }
                )
                if (callState.isVideo) {
                    CallControlCircle(
                        icon = Icons.Filled.Cameraswitch,
                        contentDescription = "Switch camera",
                        active = false,
                        onClick = onToggleCamera
                    )
                } else {
                    CallControlCircle(
                        icon = if (callState.isSpeakerOn) Icons.Filled.VolumeUp else Icons.Filled.VolumeOff,
                        contentDescription = "Toggle speaker",
                        active = callState.isSpeakerOn,
                        onClick = onToggleSpeaker
                    )
                }
                Surface(
                    shape = CircleShape,
                    color = CrimsonAlert,
                    modifier = Modifier.size(54.dp)
                ) {
                    IconButton(
                        onClick = onEndCall,
                        modifier = Modifier
                            .fillMaxSize()
                            .testTag("end_call_button")
                    ) {
                        Icon(
                            Icons.Filled.CallEnd,
                            contentDescription = "End call",
                            tint = Color.White
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun CallControlCircle(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    contentDescription: String,
    active: Boolean,
    onClick: () -> Unit
) {
    Surface(
        shape = CircleShape,
        color = if (active) QuantumCyan.copy(alpha = 0.25f) else ObsidianBg.copy(alpha = 0.7f),
        modifier = Modifier.size(48.dp)
    ) {
        IconButton(onClick = onClick) {
            Icon(
                imageVector = icon,
                contentDescription = contentDescription,
                tint = if (active) QuantumCyan else Color.White
            )
        }
    }
}

@Composable
private fun AudioCallPulseCenter(
    peerName: String,
    isScreenShare: Boolean,
    micAmplitude: Float,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "audio_pulse")
    val idleScale by transition.animateFloat(
        initialValue = 0.96f,
        targetValue = 1.08f,
        animationSpec = infiniteRepeatable(tween(1100), RepeatMode.Reverse),
        label = "scale"
    )
    val dynamicScale = idleScale + micAmplitude * 0.35f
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
                    .background(QuantumCyan.copy(alpha = 0.16f))
                    .border(1.5.dp, QuantumCyan.copy(alpha = 0.55f), CircleShape)
            )
            NodeAvatar(title = peerName, accentHex = 0xFF00E5FF, size = 104.dp)
        }
        Text(
            text = if (isScreenShare) "Encrypting Display Framebuffer..." else "Direct P2P Opus Voice Stream",
            style = MaterialTheme.typography.bodyMedium,
            color = MeshEmerald
        )
    }
}

@Composable
private fun Camera4kPreview(
    useFrontCamera: Boolean,
    target4k: Boolean,
    onMetricsUpdate: (String, Int) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val previewView = remember { PreviewView(context) }
    val analysisExecutor = remember { Executors.newSingleThreadExecutor() }

    DisposableEffect(useFrontCamera, target4k) {
        val future = ProcessCameraProvider.getInstance(context)
        val executor = ContextCompat.getMainExecutor(context)
        var frameCount = 0
        var windowStartMs = System.currentTimeMillis()

        future.addListener({
            runCatching {
                val provider = future.get()
                val resolutionStrategy = if (target4k) {
                    ResolutionStrategy(
                        Size(3840, 2160),
                        ResolutionStrategy.FALLBACK_RULE_CLOSEST_LOWER_THEN_HIGHER
                    )
                } else {
                    ResolutionStrategy(
                        Size(1920, 1080),
                        ResolutionStrategy.FALLBACK_RULE_CLOSEST_LOWER_THEN_HIGHER
                    )
                }
                val resSelector = ResolutionSelector.Builder()
                    .setResolutionStrategy(resolutionStrategy)
                    .build()

                val preview = Preview.Builder()
                    .setResolutionSelector(resSelector)
                    .build()
                    .also { it.surfaceProvider = previewView.surfaceProvider }

                val analysis = ImageAnalysis.Builder()
                    .setResolutionSelector(resSelector)
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                analysis.setAnalyzer(analysisExecutor) { image ->
                    frameCount++
                    val now = System.currentTimeMillis()
                    val delta = now - windowStartMs
                    if (delta >= 1000L) {
                        val fps = ((frameCount * 1000L) / delta).toInt()
                        val res = "${image.width}x${image.height}"
                        onMetricsUpdate(res, fps)
                        frameCount = 0
                        windowStartMs = now
                    }
                    image.close()
                }

                val selector = if (useFrontCamera) {
                    CameraSelector.DEFAULT_FRONT_CAMERA
                } else {
                    CameraSelector.DEFAULT_BACK_CAMERA
                }
                provider.unbindAll()
                provider.bindToLifecycle(lifecycleOwner, selector, preview, analysis)
            }
        }, executor)

        onDispose {
            runCatching { future.get().unbindAll() }
        }
    }

    DisposableEffect(Unit) {
        onDispose { runCatching { analysisExecutor.shutdown() } }
    }

    AndroidView(
        factory = { previewView },
        modifier = modifier
    )
}

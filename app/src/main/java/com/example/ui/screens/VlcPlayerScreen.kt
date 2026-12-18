package com.example.ui.screens

import android.net.Uri
import android.view.ViewGroup
import android.widget.FrameLayout
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.AspectRatio
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.Forward10
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Replay10
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.example.p2p.TorrentStreamStatus
import com.example.ui.VlcPlaybackRequest
import com.example.ui.components.StatusPill
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianBg
import com.example.ui.theme.ObsidianSurfaceHigh
import com.example.ui.theme.QuantumCyan
import org.videolan.libvlc.LibVLC
import org.videolan.libvlc.Media
import org.videolan.libvlc.MediaPlayer
import org.videolan.libvlc.util.VLCVideoLayout
import java.io.File

@Composable
fun VlcPlayerScreen(
    request: VlcPlaybackRequest,
    torrentStatus: TorrentStreamStatus? = null,
    onStartMultiChunkDownload: ((url: String, title: String, headers: Map<String, String>) -> Unit)?,
    onBack: () -> Unit
) {
    BackHandler(onBack = onBack)

    val context = LocalContext.current
    var isPlaying by remember { mutableStateOf(true) }
    var isBuffering by remember { mutableStateOf(true) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var currentTimeMs by remember { mutableLongStateOf(0L) }
    var totalDurationMs by remember { mutableLongStateOf(0L) }
    var sliderDragPos by remember { mutableFloatStateOf(-1f) }
    var aspectModeIndex by remember { mutableStateOf(0) }

    val aspectModes = remember {
        listOf(
            "Fit" to MediaPlayer.ScaleType.SURFACE_BEST_FIT,
            "Fill" to MediaPlayer.ScaleType.SURFACE_FILL,
            "16:9" to MediaPlayer.ScaleType.SURFACE_16_9,
            "4:3" to MediaPlayer.ScaleType.SURFACE_4_3
        )
    }

    val libVlc = remember {
        LibVLC(
            context,
            arrayListOf(
                "--network-caching=1500",
                "--http-reconnect",
                "--no-drop-late-frames",
                "--no-skip-frames"
            )
        )
    }
    val mediaPlayer = remember(libVlc) { MediaPlayer(libVlc) }
    val videoLayout = remember(context) {
        VLCVideoLayout(context).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }
    }

    DisposableEffect(request.urlOrPath) {
        errorMessage = null
        isBuffering = true
        mediaPlayer.attachViews(videoLayout, null, false, false)
        mediaPlayer.setEventListener { event ->
            when (event.type) {
                MediaPlayer.Event.Playing -> {
                    isPlaying = true
                    isBuffering = false
                }
                MediaPlayer.Event.Paused -> {
                    isPlaying = false
                }
                MediaPlayer.Event.Buffering -> {
                    isBuffering = event.buffering < 99f
                }
                MediaPlayer.Event.TimeChanged -> {
                    currentTimeMs = event.timeChanged
                }
                MediaPlayer.Event.LengthChanged -> {
                    totalDurationMs = event.lengthChanged
                }
                MediaPlayer.Event.EndReached -> {
                    isPlaying = false
                    isBuffering = false
                }
                MediaPlayer.Event.EncounteredError -> {
                    isBuffering = false
                    errorMessage = "LibVLC could not decode or connect to this media source."
                }
            }
        }

        val mediaUri = if (request.urlOrPath.startsWith("/")) {
            Uri.fromFile(File(request.urlOrPath))
        } else {
            Uri.parse(request.urlOrPath)
        }
        val media = Media(libVlc, mediaUri).apply {
            setHWDecoderEnabled(true, false)
            request.headers.entries.forEach { (k, v) ->
                if (k.equals("User-Agent", ignoreCase = true)) {
                    addOption(":http-user-agent=$v")
                } else if (k.equals("Referer", ignoreCase = true)) {
                    addOption(":http-referrer=$v")
                }
            }
        }
        mediaPlayer.media = media
        media.release()
        mediaPlayer.play()

        onDispose {
            runCatching {
                mediaPlayer.setEventListener(null)
                mediaPlayer.stop()
                mediaPlayer.detachViews()
            }
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            runCatching {
                mediaPlayer.release()
                libVlc.release()
            }
        }
    }

    val isLocalTorrentBridge = request.urlOrPath.startsWith("http://127.0.0.1", true)
    val isRemoteHttp = !isLocalTorrentBridge && (
        request.urlOrPath.startsWith("http://", true) ||
            request.urlOrPath.startsWith("https://", true)
        )

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black)
    ) {
        AndroidView(
            factory = { videoLayout },
            modifier = Modifier.fillMaxSize()
        )

        if (isBuffering && errorMessage == null) {
            Column(
                modifier = Modifier.align(Alignment.Center),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                CircularProgressIndicator(color = QuantumCyan)
                if (isLocalTorrentBridge && torrentStatus != null) {
                    Surface(
                        color = ObsidianBg.copy(alpha = 0.78f),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Text(
                            text = "${torrentStatus.message} (${torrentStatus.peerCount} peers)",
                            style = MaterialTheme.typography.labelMedium,
                            color = QuantumCyan,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                        )
                    }
                }
            }
        }

        errorMessage?.let { err ->
            Surface(
                color = ObsidianBg.copy(alpha = 0.88f),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .align(Alignment.Center)
                    .padding(24.dp)
            ) {
                Text(
                    text = err,
                    color = CrimsonAlert,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(16.dp)
                )
            }
        }

        // Top Bar
        Surface(
            color = ObsidianBg.copy(alpha = 0.72f),
            modifier = Modifier
                .fillMaxWidth()
                .align(Alignment.TopCenter)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .statusBarsPadding()
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(
                    onClick = onBack,
                    modifier = Modifier.testTag("vlc_back_button")
                ) {
                    Icon(
                        Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Close VLC player",
                        tint = Color.White
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = request.title,
                        style = MaterialTheme.typography.titleMedium,
                        color = Color.White,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = if (isLocalTorrentBridge && torrentStatus != null) {
                            "LibVLC • BitTorrent P2P (${torrentStatus.peerCount} peers)"
                        } else {
                            "Bundled LibVLC 3.6 Engine"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = MeshEmerald
                    )
                }
                StatusPill(
                    label = aspectModes[aspectModeIndex].first,
                    color = QuantumCyan
                )
                IconButton(
                    onClick = {
                        aspectModeIndex = (aspectModeIndex + 1) % aspectModes.size
                        mediaPlayer.videoScale = aspectModes[aspectModeIndex].second
                    }
                ) {
                    Icon(Icons.Filled.AspectRatio, contentDescription = "Cycle video aspect ratio", tint = Color.White)
                }
                if (isRemoteHttp && onStartMultiChunkDownload != null) {
                    IconButton(
                        onClick = {
                            onStartMultiChunkDownload(request.urlOrPath, request.title, request.headers)
                        },
                        modifier = Modifier.testTag("vlc_multichunk_download_button")
                    ) {
                        Icon(
                            Icons.Filled.CloudDownload,
                            contentDescription = "Download with Multi-Chunk",
                            tint = QuantumCyan
                        )
                    }
                }
            }
        }

        // Bottom Transport Controls
        Surface(
            color = ObsidianSurfaceHigh.copy(alpha = 0.86f),
            shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
            modifier = Modifier
                .fillMaxWidth()
                .align(Alignment.BottomCenter)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                val safeDuration = totalDurationMs.coerceAtLeast(1L)
                val displayedFraction = if (sliderDragPos >= 0f) {
                    sliderDragPos
                } else {
                    (currentTimeMs.toFloat() / safeDuration.toFloat()).coerceIn(0f, 1f)
                }

                Slider(
                    value = displayedFraction,
                    onValueChange = { sliderDragPos = it },
                    onValueChangeFinished = {
                        if (totalDurationMs > 0L) {
                            mediaPlayer.time = (sliderDragPos * totalDurationMs).toLong()
                        }
                        sliderDragPos = -1f
                    },
                    colors = SliderDefaults.colors(
                        thumbColor = QuantumCyan,
                        activeTrackColor = QuantumCyan
                    )
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "${formatDuration(currentTimeMs)} / ${formatDuration(totalDurationMs)}",
                        style = MaterialTheme.typography.labelMedium,
                        color = Color.White
                    )

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        IconButton(
                            onClick = {
                                val target = (mediaPlayer.time - 10_000L).coerceAtLeast(0L)
                                mediaPlayer.time = target
                            }
                        ) {
                            Icon(Icons.Filled.Replay10, contentDescription = "Rewind 10 seconds", tint = Color.White)
                        }
                        IconButton(
                            onClick = {
                                if (mediaPlayer.isPlaying) {
                                    mediaPlayer.pause()
                                    isPlaying = false
                                } else {
                                    mediaPlayer.play()
                                    isPlaying = true
                                }
                            },
                            modifier = Modifier.testTag("vlc_play_pause_button")
                        ) {
                            Icon(
                                if (isPlaying) Icons.Filled.Pause else Icons.Filled.PlayArrow,
                                contentDescription = if (isPlaying) "Pause" else "Play",
                                tint = QuantumCyan,
                                modifier = Modifier.size(32.dp)
                            )
                        }
                        IconButton(
                            onClick = {
                                val target = (mediaPlayer.time + 10_000L)
                                    .let { t -> if (totalDurationMs > 0L) t.coerceAtMost(totalDurationMs) else t }
                                mediaPlayer.time = target
                            }
                        ) {
                            Icon(Icons.Filled.Forward10, contentDescription = "Forward 10 seconds", tint = Color.White)
                        }
                    }

                    Spacer(Modifier.width(48.dp))
                }
            }
        }
    }
}

private fun formatDuration(ms: Long): String {
    if (ms <= 0L) return "00:00"
    val totalSec = ms / 1000L
    val hours = totalSec / 3600L
    val mins = (totalSec % 3600L) / 60L
    val secs = totalSec % 60L
    return if (hours > 0L) {
        "%d:%02d:%02d".format(hours, mins, secs)
    } else {
        "%02d:%02d".format(mins, secs)
    }
}

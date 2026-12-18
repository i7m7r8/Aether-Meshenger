package com.example.ui.screens

import androidx.activity.compose.BackHandler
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.repository.IncomingCallInvite
import com.example.ui.components.NodeAvatar
import com.example.ui.components.StatusPill
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianBg
import com.example.ui.theme.ObsidianSurfaceHigh
import com.example.ui.theme.QuantumCyan

/**
 * Incoming call screen: answer with audio, answer with video, or decline.
 *
 * @param sasEmojis short authentication string computed by the caller from
 *   the peers' public keys; shown only when non-blank. It is deliberately
 *   not derived here from node ids, which would prove nothing.
 */
@Composable
fun IncomingCallScreen(
    invite: IncomingCallInvite,
    localNodeId: String,
    sasEmojis: String = "",
    onAcceptAudio: () -> Unit,
    onAcceptVideo: () -> Unit,
    onDecline: () -> Unit
) {
    BackHandler(onBack = onDecline)

    val pulseTransition = rememberInfiniteTransition(label = "incoming_ring_pulse")
    val ringScale by pulseTransition.animateFloat(
        initialValue = 0.94f,
        targetValue = 1.15f,
        animationSpec = infiniteRepeatable(tween(950), RepeatMode.Reverse),
        label = "ring_scale"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(ObsidianBg)
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.SpaceBetween
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            StatusPill(
                label = if (invite.isVideo) "Incoming video call" else "Incoming voice call",
                color = QuantumCyan
            )
            if (sasEmojis.isNotBlank()) {
                Surface(
                    color = ObsidianSurfaceHigh,
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Text(
                        text = "Verify with your peer: $sasEmojis",
                        style = MaterialTheme.typography.labelMedium,
                        color = MeshEmerald,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
                    )
                }
            }
        }

        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Box(contentAlignment = Alignment.Center) {
                Box(
                    modifier = Modifier
                        .size(164.dp)
                        .scale(ringScale)
                        .clip(CircleShape)
                        .background(MeshEmerald.copy(alpha = 0.14f))
                        .border(2.dp, MeshEmerald.copy(alpha = 0.55f), CircleShape)
                )
                NodeAvatar(title = invite.peerName, accentHex = 0xFF00FFA3, size = 112.dp)
            }
            Text(
                text = invite.peerName,
                style = MaterialTheme.typography.headlineMedium,
                color = Color.White
            )
            Text(
                text = "Peer Node: ${invite.peerNodeId.take(14)}...",
                style = MaterialTheme.typography.bodySmall,
                color = QuantumCyan
            )
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 20.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Surface(
                    shape = CircleShape,
                    color = CrimsonAlert,
                    modifier = Modifier.size(64.dp)
                ) {
                    IconButton(
                        onClick = onDecline,
                        modifier = Modifier
                            .fillMaxSize()
                            .testTag("incoming_decline_button")
                    ) {
                        Icon(Icons.Filled.CallEnd, contentDescription = "Decline call", tint = Color.White)
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text("Decline", style = MaterialTheme.typography.labelMedium, color = CrimsonAlert)
            }

            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Surface(
                    shape = CircleShape,
                    color = MeshEmerald,
                    modifier = Modifier.size(64.dp)
                ) {
                    IconButton(
                        onClick = onAcceptAudio,
                        modifier = Modifier
                            .fillMaxSize()
                            .testTag("incoming_accept_audio_button")
                    ) {
                        Icon(Icons.Filled.Call, contentDescription = "Answer audio call", tint = Color.Black)
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text("Audio", style = MaterialTheme.typography.labelMedium, color = MeshEmerald)
            }

            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Surface(
                    shape = CircleShape,
                    color = QuantumCyan,
                    modifier = Modifier.size(64.dp)
                ) {
                    IconButton(
                        onClick = onAcceptVideo,
                        modifier = Modifier
                            .fillMaxSize()
                            .testTag("incoming_accept_video_button")
                    ) {
                        Icon(Icons.Filled.Videocam, contentDescription = "Answer video call", tint = Color.Black)
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text("Video", style = MaterialTheme.typography.labelMedium, color = QuantumCyan)
            }
        }
    }
}

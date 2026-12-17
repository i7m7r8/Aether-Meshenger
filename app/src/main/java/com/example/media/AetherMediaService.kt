package com.example.media

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.example.R
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

data class ActiveMediaSessionState(
    val isInCall: Boolean = false,
    val isVideoCall: Boolean = false,
    val isScreenSharing: Boolean = false,
    val peerName: String = "",
    val callStartedAtMs: Long = 0L
)

/**
 * Foreground Service managing 4K Video/Audio calls and MediaProjection Screen Sharing.
 */
class AetherMediaService : Service() {

    private var mediaProjection: MediaProjection? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureNotificationChannel()
        when (intent?.action) {
            ACTION_STOP_ALL -> {
                stopMediaProjection()
                _sessionState.value = ActiveMediaSessionState()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START_SCREEN_SHARE -> {
                val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, Activity.RESULT_CANCELED)
                @Suppress("DEPRECATION")
                val dataIntent: Intent? = intent.getParcelableExtra(EXTRA_RESULT_DATA)
                val peerName = intent.getStringExtra(EXTRA_PEER_NAME) ?: "Mesh Peer"
                val notification = buildNotification("Quantum Screen Share Active • $peerName")
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    startForeground(
                        NOTIFICATION_ID,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
                    )
                } else {
                    startForeground(NOTIFICATION_ID, notification)
                }
                if (resultCode == Activity.RESULT_OK && dataIntent != null) {
                    val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
                    mediaProjection = mpm.getMediaProjection(resultCode, dataIntent)
                }
                _sessionState.update {
                    it.copy(
                        isInCall = true,
                        isScreenSharing = true,
                        peerName = peerName,
                        callStartedAtMs = if (it.callStartedAtMs == 0L) System.currentTimeMillis() else it.callStartedAtMs
                    )
                }
            }
            ACTION_START_CALL -> {
                val isVideo = intent.getBooleanExtra(EXTRA_IS_VIDEO, true)
                val peerName = intent.getStringExtra(EXTRA_PEER_NAME) ?: "Mesh Peer"
                val title = if (isVideo) "4K E2EE Video Call • $peerName" else "Quantum Audio Call • $peerName"
                val notification = buildNotification(title)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val type = if (isVideo) {
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
                    } else {
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
                    }
                    startForeground(NOTIFICATION_ID, notification, type)
                } else {
                    startForeground(NOTIFICATION_ID, notification)
                }
                _sessionState.update {
                    it.copy(
                        isInCall = true,
                        isVideoCall = isVideo,
                        peerName = peerName,
                        callStartedAtMs = if (it.callStartedAtMs == 0L) System.currentTimeMillis() else it.callStartedAtMs
                    )
                }
            }
        }
        return START_NOT_STICKY
    }

    private fun stopMediaProjection() {
        runCatching { mediaProjection?.stop() }
        mediaProjection = null
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                "AetherMesh Calls & Screen Share",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(getString(R.string.call_service_name))
            .setContentText(text)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        stopMediaProjection()
        _sessionState.value = ActiveMediaSessionState()
        super.onDestroy()
    }

    companion object {
        private const val CHANNEL_ID = "aether_media_channel"
        private const val NOTIFICATION_ID = 4202
        const val ACTION_START_CALL = "com.example.media.START_CALL"
        const val ACTION_START_SCREEN_SHARE = "com.example.media.START_SCREEN_SHARE"
        const val ACTION_STOP_ALL = "com.example.media.STOP_ALL"
        const val EXTRA_IS_VIDEO = "extra_is_video"
        const val EXTRA_PEER_NAME = "extra_peer_name"
        const val EXTRA_RESULT_CODE = "extra_result_code"
        const val EXTRA_RESULT_DATA = "extra_result_data"

        private val _sessionState = MutableStateFlow(ActiveMediaSessionState())
        val sessionState: StateFlow<ActiveMediaSessionState> = _sessionState.asStateFlow()
    }
}

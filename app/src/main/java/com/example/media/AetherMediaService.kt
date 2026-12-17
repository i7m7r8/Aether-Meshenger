package com.example.media

import android.Manifest
import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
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
 * Strictly guards foregroundServiceType against granted runtime permissions on Android 14+.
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
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                        resultCode == Activity.RESULT_OK &&
                        dataIntent != null
                    ) {
                        startForeground(
                            NOTIFICATION_ID,
                            notification,
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
                        )
                        val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
                        mediaProjection = mpm.getMediaProjection(resultCode, dataIntent)
                        _sessionState.update {
                            it.copy(
                                isInCall = true,
                                isScreenSharing = true,
                                peerName = peerName,
                                callStartedAtMs = if (it.callStartedAtMs == 0L) System.currentTimeMillis() else it.callStartedAtMs
                            )
                        }
                    } else {
                        stopSelf()
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "Screen share foreground start failed: ${e.message}")
                    stopSelf()
                }
            }
            ACTION_START_CALL -> {
                val isVideo = intent.getBooleanExtra(EXTRA_IS_VIDEO, true)
                val peerName = intent.getStringExtra(EXTRA_PEER_NAME) ?: "Mesh Peer"
                val title = if (isVideo) "4K E2EE Video Call • $peerName" else "Quantum Audio Call • $peerName"
                val notification = buildNotification(title)

                val hasCam = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
                val hasMic = ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        var fgsType = 0
                        if (isVideo && hasCam) fgsType = fgsType or ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA
                        if (hasMic) fgsType = fgsType or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
                        if (fgsType == 0) {
                            stopSelf()
                            return START_NOT_STICKY
                        }
                        startForeground(NOTIFICATION_ID, notification, fgsType)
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
                } catch (e: Exception) {
                    Log.w(TAG, "Call foreground start failed: ${e.message}")
                    stopSelf()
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
            .setSmallIcon(R.drawable.ic_stat_aether)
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
        private const val TAG = "AetherMediaService"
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

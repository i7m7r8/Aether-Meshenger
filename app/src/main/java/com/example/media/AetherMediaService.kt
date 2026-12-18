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
 * Foreground service that keeps an active call (camera/microphone) and screen
 * share (mediaProjection) alive while the app is backgrounded.
 *
 * The service never calls getMediaProjection itself. On Android 14+ the
 * consent result is single-use, and [WebRtcCallEngine]'s ScreenCapturerAndroid
 * is the sole consumer of that token; this service only provides the
 * mediaProjection foreground-service type, which must already be running
 * before the engine starts capture. Required order for screen share:
 * user grants consent -> start this service with [ACTION_START_SCREEN_SHARE]
 * -> engine.startScreenShare(resultCode, data).
 *
 * Foreground-service types are always the union of what the current session
 * needs (camera + microphone + mediaProjection as applicable), recomputed on
 * every start command, so starting screen share mid-call never drops the
 * camera/microphone types and stopping it never drops the call types.
 * Types are only claimed when the matching runtime permission is granted,
 * which Android 14+ requires for camera/microphone FGS types.
 */
class AetherMediaService : Service() {

    // Session shape as last requested; drives the combined FGS type mask and
    // the notification text. sessionState mirrors this for observers.
    private var inCall = false
    private var isVideoCall = false
    private var screenSharing = false
    private var peerName = "Mesh Peer"
    private var callStartedAtMs = 0L

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Whole command guarded with Throwable: channel/notification
        // build failures must not crash, and stopSelf must never run
        // unpromoted (promoteThenStop owns that invariant).
        try {
            return onStartCommandGuarded(intent, flags, startId)
        } catch (t: Throwable) {
            Log.e(TAG, "onStartCommand failed", t)
            runCatching { promoteThenStop() }
            return START_NOT_STICKY
        }
    }

    private fun onStartCommandGuarded(intent: Intent?, flags: Int, startId: Int): Int {
        ensureNotificationChannel()
        when (intent?.action) {
            ACTION_STOP_ALL -> {
                resetSession()
                promoteThenStop()
                return START_NOT_STICKY
            }
            ACTION_START_CALL -> {
                inCall = true
                isVideoCall = intent.getBooleanExtra(EXTRA_IS_VIDEO, true)
                peerName = intent.getStringExtra(EXTRA_PEER_NAME) ?: peerName
                if (callStartedAtMs == 0L) callStartedAtMs = System.currentTimeMillis()
                promoteToForeground()
                publishSessionState()
            }
            ACTION_START_SCREEN_SHARE -> {
                // If the caller passes the consent result code, a cancelled
                // consent must not mark the session as sharing. The result
                // data intent is deliberately NOT consumed here (single-use
                // token, owned by WebRtcCallEngine).
                val resultCode = if (intent.hasExtra(EXTRA_RESULT_CODE)) {
                    intent.getIntExtra(EXTRA_RESULT_CODE, Activity.RESULT_CANCELED)
                } else {
                    Activity.RESULT_OK
                }
                if (resultCode != Activity.RESULT_OK) {
                    Log.w(TAG, "Screen share start ignored: consent not granted")
                    if (!inCall && !screenSharing) {
                        // Started via startForegroundService: must still call
                        // startForeground promptly or the system crashes us.
                        promoteThenStop()
                    }
                    return START_NOT_STICKY
                }
                screenSharing = true
                inCall = true
                peerName = intent.getStringExtra(EXTRA_PEER_NAME) ?: peerName
                if (callStartedAtMs == 0L) callStartedAtMs = System.currentTimeMillis()
                val promotedMask = promoteToForeground()
                publishSessionState()
                // Only NOW may the caller consume the single-use
                // MediaProjection consent token: capture must not start
                // until the mediaProjection FGS type is actually held.
                val ready = promotedMask and
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION != 0
                notifyScreenSharePromoted(ready)
            }
            ACTION_STOP_SCREEN_SHARE -> {
                screenSharing = false
                if (inCall) {
                    // Re-promote with the remaining call types only.
                    promoteToForeground()
                    publishSessionState()
                } else {
                    resetSession()
                    promoteThenStop()
                }
            }
            else -> {
                // Unknown/null action (e.g. system restart): if we were
                // started as a foreground service we must promote or stop.
                if (inCall || screenSharing) {
                    promoteToForeground()
                    publishSessionState()
                } else {
                    promoteThenStop()
                }
            }
        }
        return START_NOT_STICKY
    }

    /**
     * Promote-then-stop: stopSelf() without a successful startForeground()
     * after startForegroundService() is exactly what triggers
     * ForegroundServiceDidNotStartInTimeException (process kill). If even
     * the phoneCall-only fallback fails we stay alive (a later start
     * command can still promote) rather than guaranteeing the kill.
     */
    private fun promoteThenStop() {
        if (promoteToForeground() != 0) {
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            stopSelf()
        } else {
            Log.e(TAG, "Promotion failed; not calling stopSelf (would guarantee FGS kill)")
        }
    }

    /**
     * Calls startForeground with phoneCall as the ALWAYS-present base
     * type (MANAGE_OWN_CALLS + FOREGROUND_SERVICE_PHONE_CALL), unioned
     * with microphone/camera/mediaProjection as the session needs and
     * permissions allow. The mask is never 0 and the two-arg overload
     * (which on API 34+ claims every manifest type, prerequisites rarely
     * all met) is never used on API 29+. Returns the mask actually
     * promoted with, or 0 if every attempt failed (caller must then NOT
     * stopSelf — see [promoteThenStop]).
     */
    private fun promoteToForeground(): Int {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return if (runCatching { startForeground(NOTIFICATION_ID, notification) }.isSuccess) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_PHONE_CALL
            } else 0
        }
        val phoneCall = ServiceInfo.FOREGROUND_SERVICE_TYPE_PHONE_CALL
        var mask = phoneCall
        if (screenSharing) {
            mask = mask or ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            if (inCall && isVideoCall && hasPermission(Manifest.permission.CAMERA)) {
                mask = mask or ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA
            }
            if (inCall && hasPermission(Manifest.permission.RECORD_AUDIO)) {
                mask = mask or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
            }
        }
        // Ladder: full mask, then drop camera/mic (permission revoked
        // mid-flight), then phoneCall (+mediaProjection if sharing),
        // finally phoneCall only. Never 0, never two-arg.
        val attempts = listOf(
            mask,
            mask and ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA.inv() and
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE.inv(),
            if (screenSharing) {
                phoneCall or ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
            } else phoneCall,
            phoneCall
        ).distinct()
        for (typeMask in attempts) {
            try {
                startForeground(NOTIFICATION_ID, notification, typeMask)
                return typeMask
            } catch (t: Throwable) {
                Log.w(TAG, "startForeground typeMask=$typeMask failed: ${t.message}")
            }
        }
        Log.e(TAG, "Could not promote to foreground with any mask (incl. phoneCall-only)")
        return 0
    }

    @Suppress("NewApi")
    override fun onTimeout(startId: Int, fgsType: Int) {
        // Android 15+ FGS time budget: stop cleanly before force-stop.
        Log.w(TAG, "FGS timeout (startId=$startId type=$fgsType); stopping media service")
        resetSession()
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private fun hasPermission(permission: String): Boolean =
        ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED

    private fun publishSessionState() {
        _sessionState.value = ActiveMediaSessionState(
            isInCall = inCall,
            isVideoCall = isVideoCall,
            isScreenSharing = screenSharing,
            peerName = peerName,
            callStartedAtMs = callStartedAtMs
        )
    }

    private fun resetSession() {
        inCall = false
        isVideoCall = false
        screenSharing = false
        callStartedAtMs = 0L
        _sessionState.value = ActiveMediaSessionState()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    "Calls & Screen Share",
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "Ongoing call and screen share"
                    setSound(null, null)
                }
                nm.createNotificationChannel(channel)
            }
        }
    }

    private fun buildNotification(): Notification {
        val text = when {
            screenSharing -> "Sharing your screen • $peerName"
            isVideoCall -> "Video call • $peerName"
            else -> "Voice call • $peerName"
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_aether)
            .setContentTitle(getString(R.string.call_service_name))
            .setContentText(text)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }

    override fun onDestroy() {
        onScreenSharePromoted = null
        resetSession()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "AetherMediaService"
        private const val CHANNEL_ID = "aether_media_channel"
        private const val NOTIFICATION_ID = 4202
        const val ACTION_START_CALL = "com.example.media.START_CALL"
        const val ACTION_START_SCREEN_SHARE = "com.example.media.START_SCREEN_SHARE"
        const val ACTION_STOP_SCREEN_SHARE = "com.example.media.STOP_SCREEN_SHARE"
        const val ACTION_STOP_ALL = "com.example.media.STOP_ALL"
        const val EXTRA_IS_VIDEO = "extra_is_video"
        const val EXTRA_PEER_NAME = "extra_peer_name"
        const val EXTRA_RESULT_CODE = "extra_result_code"

        /**
         * Kept for API compatibility. The service no longer reads the consent
         * result data: the token is single-use on Android 14+ and belongs to
         * [WebRtcCallEngine.startScreenShare].
         */
        const val EXTRA_RESULT_DATA = "extra_result_data"

        /**
         * One-shot screen-share promotion callback, set by the caller
         * BEFORE startForegroundService(ACTION_START_SCREEN_SHARE) and
         * invoked (then cleared) once promotion is confirmed or has
         * failed. The caller must not consume the MediaProjection
         * consent token until this fires with true.
         */
        @Volatile
        var onScreenSharePromoted: ((Boolean) -> Unit)? = null

        private fun notifyScreenSharePromoted(ready: Boolean) {
            val cb = onScreenSharePromoted
            onScreenSharePromoted = null
            if (cb != null) runCatching { cb(ready) }
        }

        private val _sessionState = MutableStateFlow(ActiveMediaSessionState())
        val sessionState: StateFlow<ActiveMediaSessionState> = _sessionState.asStateFlow()

        /**
         * Called by [WebRtcCallEngine] when screen capture actually starts,
         * and from its MediaProjection.Callback when the system/user stops
         * the projection, so [sessionState] reflects reality even if the UI
         * layer forgets to send [ACTION_STOP_SCREEN_SHARE]. Note this only
         * updates the state flow; the caller should still send
         * [ACTION_STOP_SCREEN_SHARE] so the FGS type mask drops
         * mediaProjection while keeping the call types.
         */
        internal fun updateScreenSharing(active: Boolean) {
            _sessionState.update { it.copy(isScreenSharing = active) }
        }
    }
}

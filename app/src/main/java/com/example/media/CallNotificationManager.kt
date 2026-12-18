package com.example.media

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.Ringtone
import android.media.RingtoneManager
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.Person
import androidx.core.content.ContextCompat
import com.example.MainActivity
import com.example.R

object CallNotificationManager {

    private const val TAG = "CallNotificationMgr"
    const val CHANNEL_INCOMING_CALLS = "aether_incoming_calls_v2"
    const val CHANNEL_OUTGOING_CALLS = "aether_outgoing_calls_v2"
    const val NOTIFICATION_ID_INCOMING = 4301
    const val NOTIFICATION_ID_OUTGOING = 4302

    const val EXTRA_CALL_ACTION = "extra_call_action"
    const val EXTRA_PEER_NODE_ID = "extra_call_peer_node_id"
    const val EXTRA_PEER_NAME = "extra_call_peer_name"
    const val EXTRA_IS_VIDEO = "extra_call_is_video"

    const val ACTION_SHOW_INCOMING = "SHOW_INCOMING"
    const val ACTION_ANSWER = "ANSWER"
    const val ACTION_DECLINE = "DECLINE"
    const val ACTION_HANGUP = "HANGUP"

    @Volatile
    private var activeRingtone: Ringtone? = null

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        if (nm.getNotificationChannel(CHANNEL_INCOMING_CALLS) == null) {
            val ringtoneUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
            val audioAttrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build()
            val incomingChannel = NotificationChannel(
                CHANNEL_INCOMING_CALLS,
                "Incoming P2P Calls",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "High-priority alerts for incoming encrypted P2P audio & 4K video calls"
                setSound(ringtoneUri, audioAttrs)
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 600, 300, 600)
                lockscreenVisibility = android.app.Notification.VISIBILITY_PUBLIC
            }
            nm.createNotificationChannel(incomingChannel)
        }

        if (nm.getNotificationChannel(CHANNEL_OUTGOING_CALLS) == null) {
            val outgoingChannel = NotificationChannel(
                CHANNEL_OUTGOING_CALLS,
                "Ongoing & Outgoing Calls",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(outgoingChannel)
        }
    }

    fun showIncomingCall(
        context: Context,
        peerNodeId: String,
        peerName: String,
        isVideo: Boolean
    ) {
        ensureChannels(context)
        startRingtone(context)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            Log.w(TAG, "POST_NOTIFICATIONS not granted; ringtone played & in-app UI handles call")
            return
        }

        val caller = Person.Builder()
            .setName(peerName)
            .setImportant(true)
            .build()

        val contentIntent = PendingIntent.getActivity(
            context,
            431,
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra(EXTRA_CALL_ACTION, ACTION_SHOW_INCOMING)
                putExtra(EXTRA_PEER_NODE_ID, peerNodeId)
                putExtra(EXTRA_PEER_NAME, peerName)
                putExtra(EXTRA_IS_VIDEO, isVideo)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val answerIntent = PendingIntent.getActivity(
            context,
            432,
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra(EXTRA_CALL_ACTION, ACTION_ANSWER)
                putExtra(EXTRA_PEER_NODE_ID, peerNodeId)
                putExtra(EXTRA_PEER_NAME, peerName)
                putExtra(EXTRA_IS_VIDEO, isVideo)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val declineIntent = PendingIntent.getBroadcast(
            context,
            433,
            Intent(context, CallActionReceiver::class.java).apply {
                action = ACTION_DECLINE
                putExtra(EXTRA_PEER_NODE_ID, peerNodeId)
                putExtra(EXTRA_PEER_NAME, peerName)
                putExtra(EXTRA_IS_VIDEO, isVideo)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val callLabel = if (isVideo) "Incoming 4K Encrypted Video Call" else "Incoming Quantum Voice Call"
        val notification = NotificationCompat.Builder(context, CHANNEL_INCOMING_CALLS)
            .setSmallIcon(R.drawable.ic_stat_aether)
            .setContentTitle(peerName)
            .setContentText(callLabel)
            .setContentIntent(contentIntent)
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setOngoing(true)
            .setAutoCancel(false)
            .addPerson(caller)
            .setStyle(
                NotificationCompat.CallStyle.forIncomingCall(
                    caller,
                    declineIntent,
                    answerIntent
                ).setIsVideo(isVideo)
            )
            .build()

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        runCatching { nm.notify(NOTIFICATION_ID_INCOMING, notification) }
            .onFailure { Log.w(TAG, "Failed to post incoming call notification: ${it.message}") }
    }

    fun showOutgoingCall(
        context: Context,
        peerNodeId: String,
        peerName: String,
        isVideo: Boolean
    ) {
        ensureChannels(context)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }

        val callee = Person.Builder()
            .setName(peerName)
            .setImportant(true)
            .build()

        val contentIntent = PendingIntent.getActivity(
            context,
            434,
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val hangupIntent = PendingIntent.getBroadcast(
            context,
            435,
            Intent(context, CallActionReceiver::class.java).apply {
                action = ACTION_HANGUP
                putExtra(EXTRA_PEER_NODE_ID, peerNodeId)
                putExtra(EXTRA_PEER_NAME, peerName)
                putExtra(EXTRA_IS_VIDEO, isVideo)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification = NotificationCompat.Builder(context, CHANNEL_OUTGOING_CALLS)
            .setSmallIcon(R.drawable.ic_stat_aether)
            .setContentTitle(peerName)
            .setContentText(if (isVideo) "4K Quantum Video Call • P2P" else "Quantum Voice Call • P2P")
            .setContentIntent(contentIntent)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setOngoing(true)
            .addPerson(callee)
            .setStyle(
                NotificationCompat.CallStyle.forOngoingCall(callee, hangupIntent)
                    .setIsVideo(isVideo)
            )
            .build()

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        runCatching { nm.notify(NOTIFICATION_ID_OUTGOING, notification) }
    }

    fun dismissAll(context: Context) {
        stopRingtone()
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        runCatching {
            nm.cancel(NOTIFICATION_ID_INCOMING)
            nm.cancel(NOTIFICATION_ID_OUTGOING)
        }
    }

    fun startRingtone(context: Context) {
        stopRingtone()
        runCatching {
            val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
            val rt = RingtoneManager.getRingtone(context.applicationContext, uri)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                rt?.isLooping = true
            }
            rt?.play()
            activeRingtone = rt
        }
    }

    fun stopRingtone() {
        runCatching { activeRingtone?.stop() }
        activeRingtone = null
    }
}

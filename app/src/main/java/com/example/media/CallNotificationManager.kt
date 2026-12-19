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
    const val CHANNEL_INCOMING_CALLS = "aether_incoming_calls_v3"
    const val CHANNEL_OUTGOING_CALLS = "aether_outgoing_calls_v2"
    const val CHANNEL_CONTACT_REQUESTS = "aether_contact_requests_v1"
    const val CHANNEL_MESSAGES = "aether_messages_v1"

    const val NOTIFICATION_ID_INCOMING = 4301
    const val NOTIFICATION_ID_OUTGOING = 4302
    private const val CONTACT_REQ_NOTIFY_BASE = 4500
    private const val MESSAGE_NOTIFY_BASE = 5000

    const val EXTRA_CALL_ACTION = "extra_call_action"
    const val EXTRA_PEER_NODE_ID = "extra_call_peer_node_id"
    const val EXTRA_PEER_NAME = "extra_call_peer_name"
    const val EXTRA_IS_VIDEO = "extra_call_is_video"
    const val EXTRA_OPEN_CHAT_ID = "extra_open_chat_id"
    const val EXTRA_OPEN_CONTACT_REQUESTS = "extra_open_contact_requests"
    const val EXTRA_REQUEST_ID = "extra_contact_request_id"

    const val ACTION_SHOW_INCOMING = "SHOW_INCOMING"
    const val ACTION_ANSWER = "ANSWER"
    const val ACTION_DECLINE = "DECLINE"
    const val ACTION_HANGUP = "HANGUP"
    const val ACTION_ACCEPT_CONTACT = "com.example.media.ACCEPT_CONTACT"
    const val ACTION_DECLINE_CONTACT = "com.example.media.DECLINE_CONTACT"

    @Volatile
    private var activeRingtone: Ringtone? = null

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        // The v2 incoming-call channel had a channel sound AND showIncomingCall
        // played a manual ringtone, so calls rang twice. Channels are
        // immutable, so v3 is silent and the manual (looping, stoppable)
        // ringtone is the only sound. Delete the old channel so it does not
        // linger in system settings.
        runCatching { nm.deleteNotificationChannel("aether_incoming_calls_v2") }
        if (nm.getNotificationChannel(CHANNEL_INCOMING_CALLS) == null) {
            val incomingChannel = NotificationChannel(
                CHANNEL_INCOMING_CALLS,
                "Incoming Calls",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Alerts for incoming audio and video calls"
                setSound(null, null)
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 600, 300, 600)
                lockscreenVisibility = android.app.Notification.VISIBILITY_PRIVATE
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

        if (nm.getNotificationChannel(CHANNEL_CONTACT_REQUESTS) == null) {
            val notifSound = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
            val audioAttrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build()
            val contactChannel = NotificationChannel(
                CHANNEL_CONTACT_REQUESTS,
                "P2P Contact Requests",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Alerts for incoming peer contact requests"
                setSound(notifSound, audioAttrs)
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 220, 120, 220)
                lockscreenVisibility = android.app.Notification.VISIBILITY_PRIVATE
            }
            nm.createNotificationChannel(contactChannel)
        }

        if (nm.getNotificationChannel(CHANNEL_MESSAGES) == null) {
            val notifSound = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
            val audioAttrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_NOTIFICATION_COMMUNICATION_INSTANT)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build()
            val msgChannel = NotificationChannel(
                CHANNEL_MESSAGES,
                "Encrypted P2P Messages",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Alerts for incoming messages, voice notes, photos, and videos"
                setSound(notifSound, audioAttrs)
                enableVibration(true)
                lockscreenVisibility = android.app.Notification.VISIBILITY_PRIVATE
            }
            nm.createNotificationChannel(msgChannel)
        }
    }

    /**
     * v1.1.8: permission alone is not enough — the user can disable all
     * notifications or this channel in system settings, and notify()
     * then silently drops. Report that honestly (false) so callers show
     * the in-app banner instead of believing an alert was posted.
     */
    fun notificationsUsable(context: Context, channelId: String): Boolean {
        if (!hasPostNotificationsPermission(context)) return false
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (!nm.areNotificationsEnabled()) return false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = nm.getNotificationChannel(channelId)
            if (channel != null && channel.importance == NotificationManager.IMPORTANCE_NONE) {
                return false
            }
        }
        return true
    }

    private fun hasPostNotificationsPermission(context: Context): Boolean {
        return Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
    }

    /** Returns false when the notification could not be shown
     *  (permission missing / notify failure) so callers can record a
     *  diagnostic instead of silently losing the request alert. */
    fun showContactRequestNotification(
        context: Context,
        requestId: String,
        peerNodeId: String,
        peerName: String,
        bio: String
    ): Boolean {
        ensureChannels(context)
        if (!notificationsUsable(context, CHANNEL_CONTACT_REQUESTS)) {
            Log.w(TAG, "Notifications disabled/channel off; contact request alert suppressed")
            return false
        }

        val notifyId = CONTACT_REQ_NOTIFY_BASE + (peerNodeId.hashCode() and 0x0FFF)
        val openSheetIntent = PendingIntent.getActivity(
            context,
            notifyId,
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra(EXTRA_OPEN_CONTACT_REQUESTS, true)
                putExtra(EXTRA_PEER_NODE_ID, peerNodeId)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val acceptIntent = PendingIntent.getBroadcast(
            context,
            notifyId + 10_000,
            Intent(context, CallActionReceiver::class.java).apply {
                action = ACTION_ACCEPT_CONTACT
                putExtra(EXTRA_REQUEST_ID, requestId)
                putExtra(EXTRA_PEER_NODE_ID, peerNodeId)
                putExtra(EXTRA_PEER_NAME, peerName)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val declineIntent = PendingIntent.getBroadcast(
            context,
            notifyId + 20_000,
            Intent(context, CallActionReceiver::class.java).apply {
                action = ACTION_DECLINE_CONTACT
                putExtra(EXTRA_REQUEST_ID, requestId)
                putExtra(EXTRA_PEER_NODE_ID, peerNodeId)
                putExtra(EXTRA_PEER_NAME, peerName)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val body = if (bio.isNotBlank()) {
            "Node ${peerNodeId.take(10)} • $bio"
        } else {
            "Wants to connect (${peerNodeId.take(10)})"
        }

        val notification = NotificationCompat.Builder(context, CHANNEL_CONTACT_REQUESTS)
            .setSmallIcon(R.drawable.ic_stat_aether)
            .setContentTitle("New Contact Request • $peerName")
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setContentIntent(openSheetIntent)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_SOCIAL)
            .setDefaults(NotificationCompat.DEFAULT_ALL)
            .setAutoCancel(true)
            .addAction(0, "Accept", acceptIntent)
            .addAction(0, "Decline", declineIntent)
            .build()

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        return runCatching { nm.notify(notifyId, notification); true }
            .onFailure { Log.w(TAG, "Failed to post contact request notification: ${it.message}") }
            .getOrDefault(false)
    }

    fun dismissContactRequestNotification(context: Context, peerNodeId: String) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val notifyId = CONTACT_REQ_NOTIFY_BASE + (peerNodeId.hashCode() and 0x0FFF)
        runCatching { nm.cancel(notifyId) }
    }

    fun showMessageNotification(
        context: Context,
        chatId: String,
        senderName: String,
        messagePreview: String
    ): Boolean {
        ensureChannels(context)
        if (!notificationsUsable(context, CHANNEL_MESSAGES)) return false

        val notifyId = MESSAGE_NOTIFY_BASE + (chatId.hashCode() and 0x0FFF)
        val openChatIntent = PendingIntent.getActivity(
            context,
            notifyId,
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra(EXTRA_OPEN_CHAT_ID, chatId)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val person = Person.Builder()
            .setName(senderName)
            .build()

        val notification = NotificationCompat.Builder(context, CHANNEL_MESSAGES)
            .setSmallIcon(R.drawable.ic_stat_aether)
            .setContentTitle(senderName)
            .setContentText(messagePreview)
            .setStyle(
                NotificationCompat.MessagingStyle(person)
                    .addMessage(messagePreview, System.currentTimeMillis(), person)
            )
            .setContentIntent(openChatIntent)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setAutoCancel(true)
            .build()

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        return runCatching { nm.notify(notifyId, notification); true }
            .onFailure { Log.w(TAG, "Failed to post message notification: ${it.message}") }
            .getOrDefault(false)
    }

    fun dismissChatNotification(context: Context, chatId: String) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val notifyId = MESSAGE_NOTIFY_BASE + (chatId.hashCode() and 0x0FFF)
        runCatching { nm.cancel(notifyId) }
    }

    fun showIncomingCall(
        context: Context,
        peerNodeId: String,
        peerName: String,
        isVideo: Boolean
    ) {
        ensureChannels(context)
        startRingtone(context)

        if (!hasPostNotificationsPermission(context)) {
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

        val callLabel = if (isVideo) "Incoming video call" else "Incoming voice call"
        val notification = NotificationCompat.Builder(context, CHANNEL_INCOMING_CALLS)
            .setSmallIcon(R.drawable.ic_stat_aether)
            .setContentTitle(peerName)
            .setContentText(callLabel)
            .setContentIntent(contentIntent)
            // Rings through on the lock screen like a real call. On Android
            // 14+ this needs the USE_FULL_SCREEN_INTENT permission (and the
            // user-granted full-screen notification access for non-calling
            // apps); without it the system downgrades to a heads-up alert.
            .setFullScreenIntent(contentIntent, true)
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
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
        runCatching { showOutgoingCallInternal(context, peerNodeId, peerName, isVideo) }
            .onFailure { Log.w(TAG, "Outgoing call notification failed: ${it.message}") }
    }

    private fun showOutgoingCallInternal(
        context: Context,
        peerNodeId: String,
        peerName: String,
        isVideo: Boolean
    ) {
        ensureChannels(context)
        if (!hasPostNotificationsPermission(context)) return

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
            .setContentText(if (isVideo) "Video call" else "Voice call")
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

package com.example.media

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import com.example.AetherMeshApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Process-wide hooks so notification actions can reach the live call engine,
 * which lives in the ViewModel layer and cannot be referenced from this
 * receiver directly. The integrator registers [onHangupRequested] when a call
 * starts (it must dispose the WebRtcCallEngine and reset call UI state) and
 * clears it when the call ends. Invoked on the main thread from
 * [CallActionReceiver.onReceive] for both decline and hangup.
 */
object CallActionHooks {
    @Volatile
    var onHangupRequested: (() -> Unit)? = null
}

class CallActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        val peerNodeId = intent.getStringExtra(CallNotificationManager.EXTRA_PEER_NODE_ID)
        val requestId = intent.getStringExtra(CallNotificationManager.EXTRA_REQUEST_ID)
        val isVideo = intent.getBooleanExtra(CallNotificationManager.EXTRA_IS_VIDEO, false)
        val app = context.applicationContext as? AetherMeshApp

        when (action) {
            CallNotificationManager.ACTION_DECLINE,
            CallNotificationManager.ACTION_HANGUP -> {
                // Stop the actual media engine first; dismissing the
                // notification alone would leave camera/mic/peer connection
                // running with no UI.
                runCatching { CallActionHooks.onHangupRequested?.invoke() }
                    .onFailure { Log.w(TAG, "onHangupRequested failed: ${it.message}") }
                CallNotificationManager.dismissAll(context)
                app?.repository?.clearIncomingCallState()
                app?.stopService(Intent(app, AetherMediaService::class.java))
                if (app != null && !peerNodeId.isNullOrBlank()) {
                    val pending = goAsync()
                    CoroutineScope(Dispatchers.IO).launch {
                        runCatching {
                            app.repository.sendCallSignal(peerNodeId, isVideo = isVideo, isEnd = true)
                        }
                        pending.finish()
                    }
                }
            }
            CallNotificationManager.ACTION_ACCEPT_CONTACT -> {
                if (!peerNodeId.isNullOrBlank()) {
                    CallNotificationManager.dismissContactRequestNotification(context, peerNodeId)
                }
                if (app != null && !peerNodeId.isNullOrBlank()) {
                    val pending = goAsync()
                    CoroutineScope(Dispatchers.IO).launch {
                        runCatching {
                            if (!requestId.isNullOrBlank()) {
                                app.repository.acceptContactRequest(requestId)
                            } else {
                                app.repository.acceptContactRequestByPeer(peerNodeId)
                            }
                        }
                        pending.finish()
                    }
                }
            }
            CallNotificationManager.ACTION_DECLINE_CONTACT -> {
                if (!peerNodeId.isNullOrBlank()) {
                    CallNotificationManager.dismissContactRequestNotification(context, peerNodeId)
                }
                if (app != null && !peerNodeId.isNullOrBlank()) {
                    val pending = goAsync()
                    CoroutineScope(Dispatchers.IO).launch {
                        runCatching {
                            if (!requestId.isNullOrBlank()) {
                                app.repository.declineContactRequest(requestId)
                            } else {
                                app.repository.declineContactRequestByPeer(peerNodeId)
                            }
                        }
                        pending.finish()
                    }
                }
            }
        }
    }

    private companion object {
        const val TAG = "CallActionReceiver"
    }
}

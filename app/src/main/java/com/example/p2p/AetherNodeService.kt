package com.example.p2p

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import com.example.R

/**
 * Background specialUse Foreground Service keeping the serverless P2P node and Torrent Swarm seeder active.
 */
class AetherNodeService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    /**
     * Android 15+ dataSync FGS time budget exhausted: the system calls
     * this before killing us. Stop foreground + self cleanly instead of
     * being force-stopped (which also blocks FGS restart from background).
     * Signature exists since API 35; on older releases it is simply
     * never invoked.
     */
    @Suppress("NewApi")
    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.w(TAG, "FGS timeout (startId=$startId type=$fgsType); stopping node service")
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureChannel()
        val notification = buildNotification()
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                // specialUse: dataSync has a 6h/day cap (Android 15+)
                // that killed the node; a serverless mesh node is the
                // documented special-use case.
                startForeground(
                    NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Unable to elevate AetherNodeService to foreground: ${e.message}")
            stopSelf()
            return START_NOT_STICKY
        }
        // v1.1.8 ROOT FIX: this used to call repository.onAppForeground(),
        // which unconditionally startForegroundService()s THIS service —
        // a self-restart loop (NSD teardown/re-register, STUN/DHT/LAN
        // broadcast flood) that starved the very contact frames it was
        // meant to deliver. The service now only ensures the node is
        // started (idempotent, never starts a service).
        runCatching {
            val app = application as? com.example.AetherMeshApp
            app?.repository?.ensureNodeStarted()
        }.onFailure { Log.w(TAG, "node bootstrap ensure failed: ${it.message}") }
        return START_STICKY
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                "AetherMesh P2P Node",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_aether)
            .setContentTitle(getString(R.string.p2p_service_name))
            .setContentText("Serverless DHT, Tor & Quantum Mesh active")
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val TAG = "AetherNodeService"
        private const val CHANNEL_ID = "aether_node_channel"
        private const val NOTIFICATION_ID = 4201
    }
}

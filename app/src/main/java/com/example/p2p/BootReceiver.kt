package com.example.p2p

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build

/**
 * After reboot there is no server to wake the node: DHT presence, offline-queue
 * retry and incoming calls all depend on this process running. Starting the
 * receiver instantiates Application (repository + P2P engine); the foreground
 * service start is best-effort because Android restricts FGS starts from boot
 * for some types.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val svc = Intent(context, AetherNodeService::class.java)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(svc)
            } else {
                context.startService(svc)
            }
        }
    }
}

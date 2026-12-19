package org.aether;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.IOException;

/**
 * Mesh VPN platform glue (slice 9): Android {@link VpnService}
 * that establishes the TUN interface the Rust core
 * ({@code crates/aether-media/src/vpn.rs}) routes packets over.
 *
 * Honest scope: this is a peer mesh, not an internet-exit VPN.
 * The TUN routes only 100.64.0.0/10 (peer virtual IPs); all
 * other traffic bypasses the TUN entirely. Exit-node forwarding
 * is a per-peer opt-in in the Rust core and is never enabled
 * here silently.
 *
 * Start flow: Rust/UI must first call
 * {@code VpnService.prepare(context)}; if it returns an intent,
 * launch it for user consent, then start this service with
 * extras {@code virtual_ip} (String, e.g. "100.64.1.2").
 * The established TUN fd is exposed via {@link #tunFd()} for the
 * Rust packet loop (read packet -> route_outbound -> P2P
 * datagram; incoming datagram -> receive -> write packet).
 * Rust reads the fd via JNI (`mesh_vpn_tun_fd`) and runs the
 * packet loop (`mesh_vpn_app::MeshVpnLoop`); starting this
 * service alone, without that loop, moves no traffic.
 *
 * The app itself is excluded via
 * {@code addDisallowedApplication} so its own P2P sockets never
 * loop into the TUN (integration bug #1).
 */
public class MeshVpnService extends VpnService {
    private static final String TAG = "AetherMeshVpn";
    /** TUN MTU; must match TUN_MTU in the Rust core. */
    public static final int TUN_MTU = 1280;

    private static volatile ParcelFileDescriptor tun;

    /** Raw TUN fd for the Rust packet loop, or -1 if not up. */
    public static int tunFd() {
        ParcelFileDescriptor t = tun;
        return t == null ? -1 : t.getFd();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String virtualIp = intent == null
                ? null : intent.getStringExtra("virtual_ip");
        if (virtualIp == null || virtualIp.isEmpty()) {
            Log.e(TAG, "missing virtual_ip extra; not starting");
            stopSelf();
            return START_NOT_STICKY;
        }
        closeTun();
        try {
            Builder builder = new Builder()
                    .setSession("Aether Mesh")
                    .setMtu(TUN_MTU)
                    .addAddress(virtualIp, 32)
                    .addRoute("100.64.0.0", 10)
                    .setBlocking(true);
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException e) {
                // Own package always exists; if this ever throws,
                // starting without the exclusion would loop our
                // P2P sockets into the TUN, so refuse to start.
                Log.e(TAG, "cannot exclude own app; not starting", e);
                stopSelf();
                return START_NOT_STICKY;
            }
            tun = builder.establish();
            if (tun == null) {
                Log.e(TAG, "establish() returned null (consent revoked?)");
                stopSelf();
                return START_NOT_STICKY;
            }
        } catch (IllegalArgumentException | SecurityException e) {
            Log.e(TAG, "failed to establish TUN", e);
            stopSelf();
            return START_NOT_STICKY;
        }
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        closeTun();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        closeTun();
        super.onDestroy();
    }

    private static void closeTun() {
        ParcelFileDescriptor t = tun;
        tun = null;
        if (t != null) {
            try {
                t.close();
            } catch (IOException ignored) {
                // Already closed by the system on revoke.
            }
        }
    }
}

package org.aether;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Mesh VPN platform glue (slice 9): Android {@link VpnService}
 * that establishes the TUN interface the Rust core
 * ({@code crates/aether-media/src/vpn.rs}) routes packets over.
 *
 * This class is only the minimal Android platform glue
 * required to obtain a TUN fd from the OS; all packet
 * routing, exit forwarding, UDP NAT and userspace TCP relay
 * run in pure Rust ({@code aether-media::vpn},
 * {@code exit_forwarder} and {@code tunnel}).
 *
 * Scope: always routes 100.64.0.0/10 (peer virtual IPs).
 * When the {@code exit_enabled} extra is true (the default-on
 * "use exit node" mesh VPN setting), it also installs the
 * full-tunnel IPv4 default route and DNS server, and captures
 * IPv6 into the TUN with a default route so IPv6 is dropped
 * fail-closed by the IPv4-only Rust core instead of leaking.
 * The Rust core only forwards non-mesh packets when a selected
 * accepted-contact exit peer authorises them.
 *
 * Start flow (Settings -> Network -> Start Mesh VPN, wired
 * in {@code mesh_vpn_app::wire}): Rust first calls
 * {@code VpnService.prepare(context)}; if it returns an intent,
 * it launches it for user consent, polls until granted, then
 * starts this service with extras {@code virtual_ip}
 * (String, e.g. "100.64.1.2") and {@code exit_enabled}
 * (boolean). Before starting, Rust stops
 * any previous instance and waits for {@link #tunFd()} to
 * read -1, so the fd it then polls for is the new TUN, never
 * a stale fd from the previous run (whose number the OS may
 * already have reused for an unrelated file). Stop stops the
 * Rust loop and this service.
 * The established TUN fd is exposed via {@link #tunFd()} for the
 * Rust packet loop (read packet -> route_outbound -> P2P
 * datagram; incoming datagram -> receive -> write packet).
 * Rust reads the fd via JNI (`mesh_vpn_tun_fd`), duplicates
 * it, and runs the packet loop (`mesh_vpn_app::MeshVpnLoop`);
 * starting this service alone, without that loop, moves no
 * traffic.
 *
 * The app itself is excluded via
 * {@code addDisallowedApplication} so its own P2P sockets never
 * loop into the TUN (integration bug #1).
 */
public class MeshVpnService extends VpnService {
    private static final String TAG = "AetherMeshVpn";
    /** TUN MTU; must match VPN_MTU in the Rust core. */
    public static final int TUN_MTU = 1280;

    /**
     * Guards every read/write of {@link #tun}: onStartCommand,
     * onRevoke and onDestroy run on different threads, and a
     * torn read could hand Rust an fd that is being closed
     * (and whose number is then reused) in the same instant.
     */
    private static final Object TUN_LOCK = new Object();
    private static ParcelFileDescriptor tun;
    /**
     * Bumped on every establish and every close, so a caller
     * that can read it can tell "the TUN I polled" from "a
     * TUN established after a revoke/restart" even when the
     * fd number is reused.
     */
    private static final AtomicLong TUN_GENERATION = new AtomicLong(0);

    /** Raw TUN fd for the Rust packet loop, or -1 if not up. */
    public static int tunFd() {
        synchronized (TUN_LOCK) {
            ParcelFileDescriptor t = tun;
            if (t == null || !t.getFileDescriptor().valid()) {
                return -1;
            }
            return t.getFd();
        }
    }

    /** Establish/close generation of the current TUN. */
    public static long tunGeneration() {
        return TUN_GENERATION.get();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String virtualIp = intent == null
                ? null : intent.getStringExtra("virtual_ip");
        boolean exitEnabled = intent != null
                && intent.getBooleanExtra("exit_enabled", false);
        if (virtualIp == null || virtualIp.isEmpty()) {
            Log.e(TAG, "missing virtual_ip extra; not starting");
            stopSelf();
            return START_NOT_STICKY;
        }
        synchronized (TUN_LOCK) {
            closeTunLocked();
            try {
                Builder builder = new Builder()
                        .setSession("Aether Mesh")
                        .setMtu(TUN_MTU)
                        .addAddress(virtualIp, 32)
                        .addRoute("100.64.0.0", 10)
                        // The Rust loop polls with a bounded
                        // timeout and must never block in read
                        // or write; it also sets O_NONBLOCK on
                        // its duplicate, but declaring it here
                        // keeps the fd non-blocking from the
                        // first instant, before Rust dups it.
                        .setBlocking(false);
                if (exitEnabled) {
                    // Full-tunnel IPv4 + DNS; IPv6 is captured
                    // into the TUN (and dropped by the IPv4-only
                    // Rust core) so it cannot bypass the VPN.
                    builder.addRoute("0.0.0.0", 0)
                            .addDnsServer("1.1.1.1")
                            .addAddress("fd00:a37e:0:1::1", 128)
                            .addRoute("::", 0);
                }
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
                TUN_GENERATION.incrementAndGet();
            } catch (IllegalArgumentException | SecurityException e) {
                Log.e(TAG, "failed to establish TUN", e);
                stopSelf();
                return START_NOT_STICKY;
            }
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
        synchronized (TUN_LOCK) {
            closeTunLocked();
        }
    }

    /** Caller must hold {@link #TUN_LOCK}. */
    private static void closeTunLocked() {
        ParcelFileDescriptor t = tun;
        tun = null;
        if (t != null) {
            TUN_GENERATION.incrementAndGet();
            try {
                t.close();
            } catch (IOException ignored) {
                // Already closed by the system on revoke.
            }
        }
    }
}

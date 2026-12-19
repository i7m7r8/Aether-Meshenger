package org.aether;

import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Build;
import android.util.Log;

import java.util.ArrayList;
import java.util.List;

/**
 * UnifiedPush connector, Android spec AND_3.1.0.
 *
 * <p>Static helpers called from Rust ({@code crates/aether-app/src/push.rs})
 * over JNI. All distributor interaction goes through plain broadcasts —
 * no library, no extra dependency:
 *
 * <ul>
 *   <li>Discovery: {@link PackageManager#queryBroadcastReceivers} for the
 *       {@code org.unifiedpush.android.distributor.REGISTER} intent lists
 *       installed distributors.
 *   <li>Registration: a {@code REGISTER} broadcast to the chosen
 *       distributor (explicit package), extra {@code token} (a fresh
 *       UUIDv4 per registration, generated in Rust). The broadcast
 *       carries an extra {@code pi} — an immutable
 *       {@link PendingIntent} for a broadcast to the dummy app
 *       {@code org.unifiedpush.dummy_app} — so the distributor can
 *       learn our package. No VAPID key is sent: aether has no P-256
 *       key, and distributors that require one answer
 *       {@code VAPID_REQUIRED}.
 *   <li>ACK: {@code NEW_ENDPOINT} / {@code MESSAGE} broadcasts that
 *       carry an {@code id} extra must be acknowledged with a
 *       {@code MESSAGE_ACK} broadcast (extras {@code token}, {@code id})
 *       within 30 s, or the distributor may drop the endpoint.
 * </ul>
 *
 * <p>The distributor package and connection token are kept in the
 * {@code aether_push} shared preferences, so {@link PushReceiver} can
 * verify incoming broadcasts (the spec: a connector ignores any
 * request whose token it does not know) and address ACKs to the right
 * distributor without Rust being involved.
 */
public class PushConnector {
    private static final String TAG = "aether-push";

    public static final String ACTION_REGISTER =
            "org.unifiedpush.android.distributor.REGISTER";
    public static final String ACTION_UNREGISTER =
            "org.unifiedpush.android.distributor.UNREGISTER";
    public static final String ACTION_MESSAGE_ACK =
            "org.unifiedpush.android.distributor.MESSAGE_ACK";

    public static final String EXTRA_TOKEN = "token";
    public static final String EXTRA_ENDPOINT = "endpoint";
    public static final String EXTRA_ID = "id";
    public static final String EXTRA_MESSAGE = "message";
    public static final String EXTRA_REASON = "reason";
    public static final String EXTRA_BYTES_MESSAGE = "bytesMessage";
    public static final String EXTRA_USE_DISTRIBUTOR = "useDistributor";

    /** Dummy application package for the pre-34 registration PendingIntent. */
    public static final String DUMMY_APP_PACKAGE = "org.unifiedpush.dummy_app";

    private static final String PREFS_NAME = "aether_push";
    private static final String PREF_DISTRIBUTOR = "distributor_package";
    private static final String PREF_TOKEN = "connection_token";

    /** Short description sent with the registration (spec limit: 100 bytes). */
    private static final String REGISTRATION_DESCRIPTION = "aether";

    private PushConnector() {}

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    /** The stored distributor package, or null when not registered. */
    public static String storedDistributor(Context context) {
        return prefs(context).getString(PREF_DISTRIBUTOR, null);
    }

    /** The stored connection token, or null when not registered. */
    public static String storedToken(Context context) {
        return prefs(context).getString(PREF_TOKEN, null);
    }

    /**
     * Installed distributors: package names of apps exposing a receiver
     * for the REGISTER action, excluding this app itself.
     */
    public static String[] discoverDistributors(Context context) {
        Intent query = new Intent(ACTION_REGISTER);
        List<ResolveInfo> receivers;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            receivers = context.getPackageManager().queryBroadcastReceivers(
                    query, PackageManager.ResolveInfoFlags.of(0));
        } else {
            receivers = context.getPackageManager().queryBroadcastReceivers(query, 0);
        }
        List<String> packages = new ArrayList<>();
        String own = context.getPackageName();
        for (ResolveInfo info : receivers) {
            if (info.activityInfo == null) {
                continue;
            }
            String pkg = info.activityInfo.packageName;
            if (pkg != null && !pkg.equals(own) && !packages.contains(pkg)) {
                packages.add(pkg);
            }
        }
        return packages.toArray(new String[0]);
    }

    /**
     * Register with {@code distributorPackage} under {@code token}.
     * Stores both, so the receiver can verify later broadcasts and
     * address ACKs. Returns false when the broadcast could not be sent.
     */
    public static boolean register(
            Context context, String distributorPackage, String token) {
        if (distributorPackage == null || token == null) {
            return false;
        }
        prefs(context).edit()
                .putString(PREF_DISTRIBUTOR, distributorPackage)
                .putString(PREF_TOKEN, token)
                .apply();
        Intent intent = new Intent(ACTION_REGISTER);
        intent.setPackage(distributorPackage);
        intent.putExtra(EXTRA_TOKEN, token);
        intent.putExtra(EXTRA_MESSAGE, REGISTRATION_DESCRIPTION);
        try {
            sendToDistributor(context, intent);
            return true;
        } catch (Exception e) {
            Log.w(TAG, "UnifiedPush REGISTER failed", e);
            return false;
        }
    }

    /**
     * Unregister from {@code distributorPackage} under {@code token},
     * and forget the stored registration. The spec says the connector
     * removes the token even before the distributor acknowledges.
     */
    public static boolean unregister(
            Context context, String distributorPackage, String token) {
        if (distributorPackage == null || token == null) {
            return false;
        }
        prefs(context).edit().clear().apply();
        Intent intent = new Intent(ACTION_UNREGISTER);
        intent.setPackage(distributorPackage);
        intent.putExtra(EXTRA_TOKEN, token);
        try {
            sendToDistributor(context, intent);
            return true;
        } catch (Exception e) {
            Log.w(TAG, "UnifiedPush UNREGISTER failed", e);
            return false;
        }
    }

    /**
     * Acknowledge a NEW_ENDPOINT / MESSAGE that carried an {@code id}
     * extra: a MESSAGE_ACK broadcast to the stored distributor.
     */
    public static void sendAck(Context context, String token, String id) {
        String distributor = storedDistributor(context);
        if (distributor == null || token == null || id == null) {
            return;
        }
        Intent intent = new Intent(ACTION_MESSAGE_ACK);
        intent.setPackage(distributor);
        intent.putExtra(EXTRA_TOKEN, token);
        intent.putExtra(EXTRA_ID, id);
        try {
            sendToDistributor(context, intent);
        } catch (Exception e) {
            Log.w(TAG, "UnifiedPush MESSAGE_ACK failed", e);
        }
    }

    /**
     * Send a broadcast to a distributor. The requesting application's
     * identity is shared via the dummy-app PendingIntent extra {@code pi}
     * on every API level: {@code BroadcastOptions.setShareIdentity} needs
     * API 35; the APK now compiles against android-37.2, but the
     * pi-extra path is kept so pre-35 distributors keep working and
     * behaviour is identical on every API level. Pre-34 distributors
     * already expect the {@code pi} extra; 34+ distributors accept it
     * the same way.
     */
    private static void sendToDistributor(Context context, Intent intent) {
        intent.putExtra("pi", dummyPendingIntent(context));
        context.sendBroadcast(intent);
    }

    /**
     * An immutable PendingIntent for a broadcast to the dummy app
     * {@code org.unifiedpush.dummy_app}. Pre-34 distributors use it
     * to learn the requesting application's package name.
     */
    private static PendingIntent dummyPendingIntent(Context context) {
        Intent dummy = new Intent(
                "org.unifiedpush.android.connector.MESSAGE")
                .setPackage(DUMMY_APP_PACKAGE);
        return PendingIntent.getBroadcast(
                context, 0, dummy, PendingIntent.FLAG_IMMUTABLE);
    }
}

package org.aether;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.util.Log;

/**
 * GMS (Google Play services) WebPush registration, with no
 * Firebase SDK, no Firebase project, and no user setup.
 *
 * <p>This is the raw C2DM registration protocol Play services
 * still answers (the same mechanism the official Mastodon
 * Android app uses for push without the Firebase SDK): send
 * {@code com.google.android.c2dm.intent.REGISTER} to
 * {@code com.google.android.gms} with {@code sender} = our
 * VAPID public key (base64url, generated in Rust — see
 * {@code crates/aether-push/src/gms.rs}) and {@code subtype} =
 * {@code wp:<uuid>}. Play services replies with a
 * {@code com.google.android.c2dm.intent.REGISTRATION} broadcast
 * to {@link GmsPushReceiver} carrying {@code registration_id};
 * the WebPush endpoint is then
 * {@code https://fcm.googleapis.com/fcm/send/<token>}, and a
 * peer's RFC 8030 POST to it is delivered by Play services to
 * {@link GmsPushReceiver} even when this process is dead.
 *
 * <p>Static helpers called from Rust
 * ({@code crates/aether-app/src/push.rs}) over JNI.
 */
public class GmsPushConnector {
    private static final String TAG = "aether-push";

    public static final String GMS_PACKAGE = "com.google.android.gms";
    public static final String ACTION_REGISTER =
            "com.google.android.c2dm.intent.REGISTER";
    public static final String ACTION_UNREGISTER =
            "com.google.android.c2dm.intent.UNREGISTER";

    private GmsPushConnector() {}

    /** True when Play services is installed and enabled. */
    public static boolean isGmsAvailable(Context context) {
        try {
            return context.getPackageManager()
                    .getApplicationInfo(GMS_PACKAGE, 0).enabled;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    /**
     * Ask Play services to register this app for WebPush under
     * the VAPID public key. The answer arrives asynchronously
     * at {@link GmsPushReceiver}. Returns false when GMS is
     * absent or the intent could not be sent (the caller then
     * falls back to UnifiedPush / the embedded endpoint).
     */
    public static boolean register(
            Context context, String vapidPublicKey, String subtype) {
        return sendRegistrationIntent(
                context, ACTION_REGISTER, vapidPublicKey, subtype);
    }

    /** Drop the GMS WebPush registration (notifications off). */
    public static boolean unregister(
            Context context, String vapidPublicKey, String subtype) {
        return sendRegistrationIntent(
                context, ACTION_UNREGISTER, vapidPublicKey, subtype);
    }

    private static boolean sendRegistrationIntent(
            Context context, String action, String vapidPublicKey, String subtype) {
        if (vapidPublicKey == null || subtype == null || !isGmsAvailable(context)) {
            return false;
        }
        Intent intent = new Intent(action);
        intent.setPackage(GMS_PACKAGE);
        intent.putExtra("scope", "GCM");
        // WebPush registration: the VAPID public key is the
        // sender identity Play services binds the token to; the
        // wp:<uuid> subtype names this subscription.
        intent.putExtra("sender", vapidPublicKey);
        intent.putExtra("subscription", vapidPublicKey);
        intent.putExtra("X-subscription", vapidPublicKey);
        intent.putExtra("subtype", subtype);
        intent.putExtra("X-subtype", subtype);
        // Identity PendingIntent: GMS reads the creator package
        // to know which app is registering. The intent itself
        // is never sent.
        PendingIntent identity = PendingIntent.getBroadcast(
                context,
                0,
                new Intent().setPackage(context.getPackageName()),
                PendingIntent.FLAG_IMMUTABLE);
        intent.putExtra("app", identity);
        try {
            context.startService(intent);
            return true;
        } catch (RuntimeException e) {
            // SecurityException / IllegalStateException (background
            // service start refused on some builds): registration
            // retries on next launch; never crash for push.
            Log.w(TAG, "GMS registration intent refused", e);
            return false;
        }
    }
}

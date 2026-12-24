package org.aether;

import android.content.Context;
import android.content.res.AssetManager;
import android.util.Log;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Properties;

/**
 * Route A config-conditional Firebase FCM stub.
 *
 * <p>Why a stub, honestly: an FCM registration token is minted
 * only by the Firebase Messaging SDK
 * ({@code com.google.firebase:firebase-messaging} AAR), and
 * cargo-apk2 has no classpath/AAR support, so the SDK cannot
 * be packaged by this build. This class therefore does NOT
 * extend {@code FirebaseMessagingService} (that class does
 * not exist here) and never fabricates a token.
 *
 * <p>States:
 * <ul>
 *   <li>{@code assets/firebase.properties} absent (the
 *       shipped state — no google-services.json values were
 *       supplied): {@link #tryManualInit} returns
 *       {@code "not-configured"} and does nothing.</li>
 *   <li>Config present but SDK absent from the APK:
 *       returns {@code "configured-no-sdk"}. The fix is a CI
 *       dex-injection step (see docs/push-route-a.md), not
 *       code in this class.</li>
 *   <li>Config present AND SDK dex-injected: manual-init
 *       Firebase via reflection (no compile-time dependency),
 *       request the token, and deliver it to Rust through
 *       {@link #nativeOnFcmToken}, which stores it via
 *       {@code PushManager::set_fcm_token}. Returns
 *       {@code "init-started"}.</li>
 * </ul>
 *
 * <p>Even with a token, a peer cannot wake this device over
 * Firebase FCM without the recipient project's
 * service-account credential, which a serverless app does
 * not share. GMS WebPush (GmsPushReceiver) remains the
 * Google wake path; this stub exists so a future
 * project + dex-injection lands without another wiring
 * round, and so Settings can say "not configured" truthfully
 * instead of implying a pending registration.
 */
public class FirebasePushService {
    private static final String TAG = "aether-push";
    private static final String ASSET_NAME = "firebase.properties";

    private FirebasePushService() {}

    /** Rust callback: a real SDK-minted token. */
    public static native void nativeOnFcmToken(String projectId, String token);

    /** Rust callback: why no token exists (status code). */
    public static native void nativeOnFcmError(String error);

    /**
     * Load {@code assets/firebase.properties}, or null when
     * absent/incomplete. Required keys mirror
     * google-services.json: {@code project_id},
     * {@code app_id}, {@code api_key}, {@code sender_id}.
     * The api_key is a client identifier, not a secret; the
     * service-account key must NEVER be placed here.
     */
    static Properties loadConfig(Context context) {
        if (context == null) {
            return null;
        }
        AssetManager assets = context.getAssets();
        try (InputStream in = assets.open(ASSET_NAME)) {
            Properties props = new Properties();
            props.load(in);
            String[] required = {"project_id", "app_id", "api_key", "sender_id"};
            for (String key : required) {
                String value = props.getProperty(key);
                if (value == null || value.trim().isEmpty()
                        || value.contains("REPLACE")) {
                    return null;
                }
            }
            return props;
        } catch (IOException e) {
            // Absent asset is the expected shipped state.
            return null;
        }
    }

    /** Whether a complete firebase.properties is packaged. */
    public static boolean isConfigured(Context context) {
        return loadConfig(context) != null;
    }

    /**
     * Manual-init Firebase if (and only if) config + SDK are
     * both present. Returns a status code for Settings/log:
     * {@code not-configured}, {@code configured-no-sdk},
     * {@code init-started}, or {@code init-failed}.
     */
    public static String tryManualInit(Context context) {
        Properties config = loadConfig(context);
        if (config == null) {
            return "not-configured";
        }
        final String projectId = config.getProperty("project_id").trim();
        try {
            Class<?> optionsBuilderClass =
                    Class.forName("com.google.firebase.FirebaseOptions$Builder");
            Object builder = optionsBuilderClass.getDeclaredConstructor().newInstance();
            call(builder, "setApiKey", config.getProperty("api_key").trim());
            call(builder, "setApplicationId", config.getProperty("app_id").trim());
            call(builder, "setProjectId", projectId);
            call(builder, "setGcmSenderId", config.getProperty("sender_id").trim());
            Object options = optionsBuilderClass.getMethod("build").invoke(builder);

            Class<?> firebaseAppClass = Class.forName("com.google.firebase.FirebaseApp");
            // initializeApp throws if already initialised with
            // the default name; treat that as success.
            try {
                firebaseAppClass
                        .getMethod("initializeApp", Context.class, options.getClass())
                        .invoke(null, context.getApplicationContext(), options);
            } catch (ReflectiveOperationException already) {
                Log.i(TAG, "Firebase already initialised");
            }

            Class<?> messagingClass =
                    Class.forName("com.google.firebase.messaging.FirebaseMessaging");
            Object messaging =
                    messagingClass.getMethod("getInstance").invoke(null);
            Object task = messagingClass.getMethod("getToken").invoke(messaging);
            attachTokenListener(task, projectId);
            return "init-started";
        } catch (ClassNotFoundException e) {
            // Config packaged, SDK not dex-injected yet.
            Log.w(TAG, "firebase.properties present but Firebase SDK absent from APK");
            return "configured-no-sdk";
        } catch (ReflectiveOperationException | RuntimeException e) {
            Log.w(TAG, "Firebase manual init failed", e);
            return "init-failed";
        }
    }

    private static void call(Object target, String method, String arg)
            throws ReflectiveOperationException {
        target.getClass().getMethod(method, String.class).invoke(target, arg);
    }

    /**
     * {@code task.addOnCompleteListener(OnCompleteListener)}
     * via a dynamic proxy, so no Play-services tasks class is
     * needed at compile time. On success the token goes to
     * Rust; on failure the error code does. If the native
     * side is not registered yet (cold start race), the
     * supervisor's next round re-runs tryManualInit and the
     * SDK returns the cached token.
     */
    private static void attachTokenListener(Object task, final String projectId)
            throws ReflectiveOperationException {
        Class<?> listenerClass =
                Class.forName("com.google.android.gms.tasks.OnCompleteListener");
        InvocationHandler handler = new InvocationHandler() {
            @Override
            public Object invoke(Object proxy, Method method, Object[] args) {
                if (!"onComplete".equals(method.getName()) || args == null
                        || args.length != 1) {
                    return null;
                }
                Object completed = args[0];
                try {
                    boolean success = (Boolean) completed.getClass()
                            .getMethod("isSuccessful").invoke(completed);
                    if (success) {
                        Object token = completed.getClass()
                                .getMethod("getResult").invoke(completed);
                        if (token instanceof String
                                && !((String) token).isEmpty()) {
                            nativeOnFcmToken(projectId, (String) token);
                            return null;
                        }
                    }
                    nativeOnFcmError("token-request-failed");
                } catch (ReflectiveOperationException | RuntimeException
                        | LinkageError e) {
                    Log.w(TAG, "FCM token delivery to Rust failed", e);
                }
                return null;
            }
        };
        Object listener = Proxy.newProxyInstance(
                FirebasePushService.class.getClassLoader(),
                new Class<?>[] {listenerClass}, handler);
        task.getClass()
                .getMethod("addOnCompleteListener", listenerClass)
                .invoke(task, listener);
    }
}

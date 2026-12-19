package org.aether;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;

/**
 * Transparent activity that shows the system biometric prompt
 * for the Signal-style screen lock (see src/app_lock.rs).
 *
 * Started from Rust ({@code request_biometric_unlock} in
 * crates/aether-app/src/android.rs) via the static
 * {@link #request(Activity, String, String)}. The result is
 * left in a static for Rust to poll ({@link #pollResult()}):
 * 0 = pending/none, 1 = authenticated, 2 = error or user
 * cancelled, 3 = unavailable on this device. Polling matches
 * the NativeActivity shape: there is no onActivityResult
 * forwarding to Rust, and the lock screen already ticks.
 *
 * The prompt allows the device credential (PIN/pattern/
 * password) as fallback, exactly like Signal's screen lock;
 * the app PIN remains required whenever biometrics are off,
 * unavailable, or the lockout clock is running. Nothing here
 * stores or sees the app PIN.
 */
public class BiometricUnlockActivity extends Activity {
    public static final int RESULT_PENDING = 0;
    public static final int RESULT_SUCCESS = 1;
    public static final int RESULT_ERROR = 2;
    public static final int RESULT_UNAVAILABLE = 3;

    private static volatile int result = RESULT_PENDING;
    private CancellationSignal cancellation;

    /**
     * Whether this device can authenticate right now: API 28+
     * (BiometricPrompt), hardware present, something enrolled
     * (biometric or device credential). Honest false otherwise
     * — the UI then offers the app PIN only.
     */
    // canAuthenticate() (no-arg) is deprecated but is the
    // only spelling on API 28-29; API 30+ uses the
    // authenticators form above it.
    @SuppressWarnings("deprecation")
    public static boolean canAuthenticate(Context context) {
        if (Build.VERSION.SDK_INT < 28) {
            return false;
        }
        try {
            BiometricManager manager =
                    (BiometricManager) context.getSystemService(Context.BIOMETRIC_SERVICE);
            if (manager == null) {
                return false;
            }
            if (Build.VERSION.SDK_INT >= 30) {
                return manager.canAuthenticate(
                                BiometricManager.Authenticators.BIOMETRIC_STRONG
                                        | BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                        == BiometricManager.BIOMETRIC_SUCCESS;
            }
            return manager.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Show the prompt. Call from any thread. */
    public static void request(Activity activity, String title, String subtitle) {
        result = RESULT_PENDING;
        Intent intent = new Intent(activity, BiometricUnlockActivity.class);
        intent.putExtra("title", title);
        intent.putExtra("subtitle", subtitle);
        activity.startActivity(intent);
    }

    /** Terminal result once, then back to pending. */
    public static int pollResult() {
        int value = result;
        if (value != RESULT_PENDING) {
            result = RESULT_PENDING;
        }
        return value;
    }

    // setDeviceCredentialAllowed is deprecated but is the
    // only spelling on API 28-29; API 30+ uses
    // setAllowedAuthenticators.
    @SuppressWarnings("deprecation")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (!canAuthenticate(this)) {
            result = RESULT_UNAVAILABLE;
            finish();
            return;
        }
        String title = getIntent().getStringExtra("title");
        String subtitle = getIntent().getStringExtra("subtitle");
        BiometricPrompt.Builder builder = new BiometricPrompt.Builder(this)
                .setTitle(title == null ? "AetherMesh" : title)
                .setSubtitle(subtitle == null ? "" : subtitle)
                .setConfirmationRequired(false);
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG
                            | BiometricManager.Authenticators.DEVICE_CREDENTIAL);
        } else {
            // API 28-29 spelling of the same fallback.
            builder.setDeviceCredentialAllowed(true);
        }
        cancellation = new CancellationSignal();
        builder.build().authenticate(
                cancellation,
                getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(
                            BiometricPrompt.AuthenticationResult authResult) {
                        result = RESULT_SUCCESS;
                        finish();
                    }

                    @Override
                    public void onAuthenticationError(int errorCode, CharSequence errString) {
                        // Includes user cancel / negative path:
                        // the app PIN pad is the fallback.
                        result = RESULT_ERROR;
                        finish();
                    }
                    // onAuthenticationFailed: one bad read; the
                    // system prompt stays up and counts its own
                    // attempts, so nothing to do here.
                });
    }

    @Override
    protected void onDestroy() {
        if (cancellation != null) {
            cancellation.cancel();
            cancellation = null;
        }
        super.onDestroy();
    }
}

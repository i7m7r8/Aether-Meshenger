package org.aether;

import android.app.Activity;
import android.os.Build;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsAnimation;
import java.util.List;

/**
 * Keeps the chat composer (and every other bottom-anchored
 * control) above the soft keyboard on Android 15+.
 *
 * <p>Why this exists: the activity declares
 * {@code android:windowSoftInputMode="adjustResize"}, and on
 * Android 14 and below that alone shrinks the window so the
 * Slint content rect ends above the keyboard. But this app
 * targets SDK 37, so on Android 15+ the platform enforces
 * edge-to-edge: the window is laid out full-height behind the
 * system bars <em>and</em> the keyboard, {@code adjustResize}
 * no longer shrinks it, and the app must apply the IME inset
 * itself. Without this helper the composer stays at the very
 * bottom of the screen, hidden behind the keyboard while
 * typing (device screenshot 2026-12-20).
 *
 * <p>What it does: installs an
 * {@link View.OnApplyWindowInsetsListener} (plus a
 * {@link WindowInsetsAnimation.Callback} so the content tracks
 * the keyboard while it slides, not only after it lands) on
 * the decor view. Each dispatch pads the bottom of the
 * content view ({@code android.R.id.content}, which holds the
 * NativeActivity surface) by the IME inset, so the surface —
 * and therefore the whole Slint layout, composer included —
 * shrinks to the area above the keyboard and grows back when
 * it closes. Only the bottom padding is touched; the top is
 * left alone because the Slint theme already reserves a fixed
 * status-bar inset.
 *
 * <p>Two deliberate details:
 *
 * <ul>
 *   <li>Gated to API 35+ (Android 15). Below that,
 *       {@code adjustResize} already shrinks the window, and
 *       padding by the IME inset as well would double-count
 *       the keyboard height and float the composer far above
 *       it.</li>
 *   <li>The Slint theme reserves a fixed 28dp bottom safe
 *       inset inside the layout (gesture pill / nav bar). When
 *       the keyboard is up that reserve is already part of the
 *       IME inset, so it is subtracted here; otherwise the
 *       composer would hover 28dp above the keyboard.</li>
 * </ul>
 *
 * Installed from Rust ({@code install_ime_insets} in
 * crates/aether-app/src/android.rs) on the UI thread, before
 * the first keyboard session. Idempotent per decor view, so
 * the unlock screen and the post-unlock init can both call
 * it. Nothing here sees typed text.
 */
public final class ImeInsetsHelper {
    /** Slint theme bottom safe reserve, in dp (theme.slint). */
    private static final float SLINT_SAFE_BOTTOM_DP = 28f;

    private static View installedDecor;

    private ImeInsetsHelper() {}

    /**
     * Install the IME-inset padding on the activity's content
     * view. Must run on the UI thread. Returns false on any
     * failure (the keyboard then covers the composer as
     * before; nothing else breaks). On API &lt; 35 this is a
     * no-op success: adjustResize handles it there.
     */
    public static boolean install(Activity activity) {
        try {
            if (Build.VERSION.SDK_INT < 35) {
                return true;
            }
            View decor = activity.getWindow().getDecorView();
            if (decor == installedDecor) {
                return true;
            }
            View content = decor.findViewById(android.R.id.content);
            final View target = content != null ? content : decor;
            final int baseLeft = target.getPaddingLeft();
            final int baseTop = target.getPaddingTop();
            final int baseRight = target.getPaddingRight();
            final int baseBottom = target.getPaddingBottom();
            final float density =
                    activity.getResources().getDisplayMetrics().density;
            final int slintReserve = Math.round(SLINT_SAFE_BOTTOM_DP * density);

            decor.setOnApplyWindowInsetsListener((view, insets) -> {
                int imeBottom =
                        insets.getInsets(WindowInsets.Type.ime()).bottom;
                applyBottomPadding(
                        target, baseLeft, baseTop, baseRight, baseBottom,
                        imeBottom, slintReserve);
                // Do not consume: other listeners (accessibility
                // bridge, incognito anchor) may still need them.
                return insets;
            });
            decor.setWindowInsetsAnimationCallback(
                    new WindowInsetsAnimation.Callback(
                            WindowInsetsAnimation.Callback.DISPATCH_MODE_CONTINUE_ON_SUBTREE) {
                        @Override
                        public WindowInsets onProgress(
                                WindowInsets insets,
                                List<WindowInsetsAnimation> runningAnimations) {
                            int imeBottom = insets
                                    .getInsets(WindowInsets.Type.ime())
                                    .bottom;
                            applyBottomPadding(
                                    target, baseLeft, baseTop, baseRight,
                                    baseBottom, imeBottom, slintReserve);
                            return insets;
                        }
                    });
            installedDecor = decor;
            decor.requestApplyInsets();
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static void applyBottomPadding(
            View target,
            int baseLeft,
            int baseTop,
            int baseRight,
            int baseBottom,
            int imeBottom,
            int slintReserve) {
        int extra = imeBottom > 0
                ? Math.max(0, imeBottom - slintReserve)
                : 0;
        int bottom = baseBottom + extra;
        if (target.getPaddingBottom() != bottom
                || target.getPaddingLeft() != baseLeft
                || target.getPaddingTop() != baseTop
                || target.getPaddingRight() != baseRight) {
            target.setPadding(baseLeft, baseTop, baseRight, bottom);
        }
    }
}

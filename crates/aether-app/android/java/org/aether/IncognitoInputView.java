package org.aether;

import android.app.Activity;
import android.content.Context;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputMethodManager;
import android.widget.FrameLayout;

/**
 * Signal-style incognito keyboard support.
 *
 * The app runs on {@code android.app.NativeActivity}, which has
 * no built-in input-method support: soft keyboards deliver raw
 * key events through the window input channel and the
 * {@link EditorInfo} they see is the framework default, so
 * there is nowhere to set
 * {@link EditorInfo#IME_FLAG_NO_PERSONALIZED_LEARNING} - the
 * flag Signal's "Incognito keyboard" toggle sets so the
 * keyboard does not learn from what is typed (Gboard shows its
 * incognito icon; keyboards that ignore the flag keep
 * learning, which no app can prevent).
 *
 * This 1x1 invisible focusable view is the missing piece: when
 * the toggle is on it sits in the decor view holding focus, so
 * the input method asks <em>it</em> for an input connection
 * and receives an {@link EditorInfo} carrying the
 * no-personalized-learning flag.
 *
 * Two deliberate choices keep typing exactly as it was:
 *
 * <ul>
 *   <li>{@code inputType} stays {@link InputType#TYPE_NULL}:
 *       the keyboard keeps sending raw key events through the
 *       window input channel to the native side, the same path
 *       typing uses with the toggle off. A real text input
 *       type would switch the keyboard to
 *       {@code commitText} on an {@link InputConnection} whose
 *       text could not reach the native UI without a new
 *       text-injection path.</li>
 *   <li>{@link #onCreateInputConnection} returns {@code null}
 *       for the same reason: a non-null connection invites the
 *       keyboard to deliver delete/enter through
 *       {@code sendKeyEvent} on the Java dispatch path, which
 *       NativeActivity never forwards to the native input
 *       queue. The filled {@link EditorInfo} is still handed
 *       to the input method.</li>
 * </ul>
 *
 * Installed and removed from Rust
 * ({@code set_incognito_keyboard} in
 * crates/aether-app/src/android.rs) on the UI thread. Nothing
 * here sees, stores, or forwards typed text.
 */
public final class IncognitoInputView extends View {
    private static IncognitoInputView installed;

    private IncognitoInputView(Context context) {
        super(context);
        setFocusable(true);
        setFocusableInTouchMode(true);
        // Invisible and out of the accessibility tree: this is
        // an input-method anchor, not UI.
        setAlpha(0f);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
    }

    @Override
    public boolean onCheckIsTextEditor() {
        // Without this the input method never asks for an
        // input connection and never sees our EditorInfo.
        return true;
    }

    @Override
    public InputConnection onCreateInputConnection(EditorInfo outAttrs) {
        outAttrs.inputType = InputType.TYPE_NULL;
        outAttrs.imeOptions |= EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING;
        // Null on purpose: see the class doc. The EditorInfo
        // above is what carries the incognito request.
        return null;
    }

    /**
     * Install or remove the anchor view in the activity's
     * decor view and restart input so the next keyboard
     * session re-reads the {@link EditorInfo}. Must run on
     * the UI thread. Returns false on any failure; the
     * setting still persists and is re-applied at launch.
     */
    public static boolean setEnabled(Activity activity, boolean enabled) {
        try {
            View decor = activity.getWindow().getDecorView();
            if (!(decor instanceof ViewGroup)) {
                return false;
            }
            ViewGroup root = (ViewGroup) decor;
            if (enabled) {
                if (installed == null || installed.getParent() != root) {
                    if (installed != null && installed.getParent() instanceof ViewGroup) {
                        ((ViewGroup) installed.getParent()).removeView(installed);
                    }
                    installed = new IncognitoInputView(activity);
                    root.addView(installed, new FrameLayout.LayoutParams(1, 1));
                }
                installed.requestFocus();
            } else if (installed != null) {
                installed.clearFocus();
                if (installed.getParent() instanceof ViewGroup) {
                    ((ViewGroup) installed.getParent()).removeView(installed);
                }
                installed = null;
            }
            // Make the input method re-read EditorInfo on the
            // next keyboard session instead of reusing the
            // previous session's flags.
            InputMethodManager imm =
                    (InputMethodManager) activity.getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null) {
                imm.restartInput(decor);
            }
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }
}

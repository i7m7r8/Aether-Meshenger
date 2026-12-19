package org.aether;

import android.app.Activity;
import android.content.Context;
import android.graphics.Rect;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityManager;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityNodeProvider;
import android.widget.FrameLayout;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * TalkBack bridge for the Slint UI.
 *
 * Slint 1.19.1's Android backend renders the whole UI into one
 * native surface and ships no accessibility code at all, so
 * TalkBack sees a single unlabelled surface even though every
 * control carries {@code accessible-*} properties in the .slint
 * files. This view is the missing half: a transparent,
 * touch-transparent overlay in the decor view whose
 * {@link AccessibilityNodeProvider} exposes a virtual view
 * hierarchy built from a snapshot Rust pushes over JNI
 * ({@link #update(String)}: one JSON object per accessible
 * element — bounds in physical pixels, class name, label, state
 * and supported actions, collected from Slint's own accessible
 * tree by {@code talkback_bridge_app.rs}).
 *
 * Actions TalkBack performs on a virtual node (click, scroll
 * forward/backward for sliders, set text) are forwarded to Rust
 * through {@link #nativeAction(int, int, String)}, which only
 * queues them; the Slint event-loop thread drains the queue and
 * invokes the element's accessible action there. Nothing here
 * reads message content beyond the labels Rust already put in
 * the accessible tree for exactly this purpose, and the snapshot
 * lives only in memory.
 *
 * The overlay must never steal touches: it is not clickable, not
 * focusable, and {@link #onTouchEvent} returns false, so touches
 * fall through to the Slint surface below. It is also not alpha-0
 * or GONE — an invisible host view's virtual hierarchy is skipped
 * by accessibility services; a transparent background is enough.
 */
// Deprecated obtain()/addAction(int)/setChecked forms are the
// minSdk-26-compatible spellings; their replacements need API 30+.
@SuppressWarnings("deprecation")
public final class TalkBackBridgeView extends View {
    // Action codes shared with talkback_bridge_app.rs. Keep in sync.
    static final int ACTION_DEFAULT = 1;
    static final int ACTION_INCREMENT = 2;
    static final int ACTION_DECREMENT = 3;
    static final int ACTION_EXPAND = 4;
    static final int ACTION_SET_VALUE = 5;

    private static TalkBackBridgeView installed;

    /** One virtual node, as pushed from Rust. */
    private static final class Node {
        int id;
        final Rect bounds = new Rect();
        String className = "android.view.View";
        String label = "";
        String value = "";
        boolean clickable;
        boolean checkable;
        boolean checked;
        boolean selected;
        boolean enabled = true;
        boolean password;
        boolean editable;
        int actions;
        float rangeMin;
        float rangeMax;
        float rangeCurrent;
        boolean hasRange;
    }

    private final List<Node> nodes = new ArrayList<>();
    private int accessibilityFocusedId = View.NO_ID;

    private TalkBackBridgeView(Context context) {
        super(context);
        setBackgroundColor(0x00000000);
        setClickable(false);
        setFocusable(false);
        setFocusableInTouchMode(false);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_YES);
        setContentDescription("AetherMesh");
    }

    @Override
    public boolean onTouchEvent(android.view.MotionEvent event) {
        // Never consume: the Slint surface below owns all touches.
        return false;
    }

    /**
     * Install the overlay in the activity's decor view (once).
     * Must run on the UI thread. Returns false on any failure; the
     * app then behaves exactly as before (no TalkBack tree).
     */
    public static boolean install(Activity activity) {
        try {
            View decor = activity.getWindow().getDecorView();
            if (!(decor instanceof ViewGroup)) {
                return false;
            }
            ViewGroup root = (ViewGroup) decor;
            if (installed != null && installed.getParent() == root) {
                return true;
            }
            if (installed != null && installed.getParent() instanceof ViewGroup) {
                ((ViewGroup) installed.getParent()).removeView(installed);
            }
            installed = new TalkBackBridgeView(activity);
            hideSiblingsFromAccessibility(root);
            root.addView(installed,
                    new FrameLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.MATCH_PARENT));
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * The native Slint surface and its input anchor are not UI
     * TalkBack can use — left visible they appear as an extra
     * unlabelled stop beside the virtual hierarchy. Hide every
     * sibling subtree; this overlay is the window's only
     * accessibility content. Re-applied on update because the
     * Slint backend may add its input view after install.
     */
    private static void hideSiblingsFromAccessibility(ViewGroup root) {
        for (int i = 0; i < root.getChildCount(); i++) {
            View child = root.getChildAt(i);
            if (child != installed) {
                child.setImportantForAccessibility(
                        IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
            }
        }
    }

    /** Whether any accessibility service (TalkBack) is enabled. */
    public static boolean isAccessibilityEnabled(Activity activity) {
        try {
            AccessibilityManager manager = (AccessibilityManager)
                    activity.getSystemService(Context.ACCESSIBILITY_SERVICE);
            return manager != null && manager.isEnabled();
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Replace the virtual hierarchy with a fresh snapshot from
     * Rust. {@code json} is an array of node objects; an empty
     * array clears the tree. Live-region announcements ride along
     * as {@code announce} entries with {@code assertive} set when
     * the region is assertive. Must run on the UI thread.
     */
    public static void update(String json) {
        TalkBackBridgeView view = installed;
        if (view == null) {
            return;
        }
        try {
            JSONArray array = new JSONArray(json);
            List<Node> fresh = new ArrayList<>();
            List<String> announcements = new ArrayList<>();
            List<Boolean> assertiveFlags = new ArrayList<>();
            for (int i = 0; i < array.length(); i++) {
                JSONObject obj = array.getJSONObject(i);
                String announce = obj.optString("announce", "");
                if (!announce.isEmpty()) {
                    announcements.add(announce);
                    assertiveFlags.add(obj.optBoolean("assertive", false));
                    continue;
                }
                Node node = new Node();
                node.id = obj.getInt("id");
                node.bounds.set(obj.getInt("l"), obj.getInt("t"),
                        obj.getInt("r"), obj.getInt("b"));
                node.className = obj.optString("cls", "android.view.View");
                node.label = obj.optString("label", "");
                node.value = obj.optString("value", "");
                node.clickable = obj.optBoolean("click", false);
                node.checkable = obj.optBoolean("checkable", false);
                node.checked = obj.optBoolean("checked", false);
                node.selected = obj.optBoolean("selected", false);
                node.enabled = obj.optBoolean("enabled", true);
                node.password = obj.optBoolean("password", false);
                node.editable = obj.optBoolean("editable", false);
                node.actions = obj.optInt("actions", 0);
                if (obj.has("rangeMin")) {
                    node.hasRange = true;
                    node.rangeMin = (float) obj.optDouble("rangeMin", 0);
                    node.rangeMax = (float) obj.optDouble("rangeMax", 0);
                    node.rangeCurrent = (float) obj.optDouble("rangeCurrent", 0);
                }
                fresh.add(node);
            }
            if (view.getParent() instanceof ViewGroup) {
                hideSiblingsFromAccessibility((ViewGroup) view.getParent());
            }
            view.nodes.clear();
            view.nodes.addAll(fresh);
            // Drop virtual focus if its node vanished, so TalkBack
            // is not left pointing at a recycled id.
            if (view.accessibilityFocusedId != View.NO_ID
                    && view.findNode(view.accessibilityFocusedId) == null) {
                view.accessibilityFocusedId = View.NO_ID;
            }
            view.sendAccessibilityEvent(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED);
            for (int i = 0; i < announcements.size(); i++) {
                view.announce(announcements.get(i), assertiveFlags.get(i));
            }
        } catch (Exception e) {
            // A malformed snapshot must never crash the UI thread;
            // the previous tree stays until the next good push.
        }
    }

    private void announce(String text, boolean assertive) {
        AccessibilityEvent event = AccessibilityEvent.obtain(
                assertive
                        ? AccessibilityEvent.TYPE_ANNOUNCEMENT
                        : AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED);
        event.getText().add(text);
        event.setContentDescription(text);
        // Live-region semantics: polite regions queue behind
        // speech, assertive ones interrupt. The event type above
        // is the closest framework mapping available to a view.
        sendAccessibilityEventUnchecked(event);
    }

    private Node findNode(int virtualId) {
        for (Node node : nodes) {
            if (node.id == virtualId) {
                return node;
            }
        }
        return null;
    }

    @Override
    public AccessibilityNodeProvider getAccessibilityNodeProvider() {
        return new AccessibilityNodeProvider() {
            @Override
            public AccessibilityNodeInfo createAccessibilityNodeInfo(int virtualViewId) {
                if (virtualViewId == View.NO_ID) {
                    AccessibilityNodeInfo info =
                            AccessibilityNodeInfo.obtain(TalkBackBridgeView.this);
                    onInitializeAccessibilityNodeInfo(info);
                    for (Node node : nodes) {
                        info.addChild(TalkBackBridgeView.this, node.id);
                    }
                    return info;
                }
                Node node = findNode(virtualViewId);
                if (node == null) {
                    return null;
                }
                AccessibilityNodeInfo info = AccessibilityNodeInfo.obtain(
                        TalkBackBridgeView.this, virtualViewId);
                info.setPackageName(getContext().getPackageName());
                info.setClassName(node.className);
                info.setContentDescription(node.label);
                if (!node.value.isEmpty()) {
                    info.setText(node.value);
                }
                info.setEnabled(node.enabled);
                info.setClickable(node.clickable);
                info.setCheckable(node.checkable);
                info.setChecked(node.checked);
                info.setSelected(node.selected);
                info.setPassword(node.password);
                info.setEditable(node.editable);
                info.setFocusable(true);
                info.setVisibleToUser(true);
                info.setAccessibilityFocused(node.id == accessibilityFocusedId);
                if (node.hasRange) {
                    info.setRangeInfo(AccessibilityNodeInfo.RangeInfo.obtain(
                            AccessibilityNodeInfo.RangeInfo.RANGE_TYPE_FLOAT,
                            node.rangeMin, node.rangeMax, node.rangeCurrent));
                }
                if ((node.actions & ACTION_DEFAULT) != 0) {
                    info.addAction(AccessibilityNodeInfo.ACTION_CLICK);
                }
                if ((node.actions & ACTION_INCREMENT) != 0) {
                    info.addAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD);
                }
                if ((node.actions & ACTION_DECREMENT) != 0) {
                    info.addAction(AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD);
                }
                if ((node.actions & ACTION_EXPAND) != 0) {
                    info.addAction(AccessibilityNodeInfo.ACTION_EXPAND);
                }
                if ((node.actions & ACTION_SET_VALUE) != 0) {
                    info.addAction(AccessibilityNodeInfo.ACTION_SET_TEXT);
                }
                info.addAction(AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS);
                info.addAction(AccessibilityNodeInfo.ACTION_CLEAR_ACCESSIBILITY_FOCUS);
                Rect parentBounds = new Rect(node.bounds);
                info.setBoundsInParent(parentBounds);
                int[] location = new int[2];
                getLocationOnScreen(location);
                Rect screenBounds = new Rect(parentBounds);
                screenBounds.offset(location[0], location[1]);
                info.setBoundsInScreen(screenBounds);
                info.setParent(TalkBackBridgeView.this);
                return info;
            }

            @Override
            public boolean performAction(int virtualViewId, int action, Bundle arguments) {
                if (virtualViewId == View.NO_ID) {
                    return performAccessibilityAction(action, arguments);
                }
                Node node = findNode(virtualViewId);
                if (node == null) {
                    return false;
                }
                switch (action) {
                    case AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS:
                        accessibilityFocusedId = virtualViewId;
                        sendEventForVirtual(node,
                                AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUSED);
                        return true;
                    case AccessibilityNodeInfo.ACTION_CLEAR_ACCESSIBILITY_FOCUS:
                        if (accessibilityFocusedId == virtualViewId) {
                            accessibilityFocusedId = View.NO_ID;
                        }
                        sendEventForVirtual(node,
                                AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUS_CLEARED);
                        return true;
                    case AccessibilityNodeInfo.ACTION_CLICK:
                        if ((node.actions & ACTION_DEFAULT) == 0) {
                            return false;
                        }
                        nativeAction(node.id, ACTION_DEFAULT, null);
                        sendEventForVirtual(node, AccessibilityEvent.TYPE_VIEW_CLICKED);
                        return true;
                    case AccessibilityNodeInfo.ACTION_SCROLL_FORWARD:
                        if ((node.actions & ACTION_INCREMENT) == 0) {
                            return false;
                        }
                        nativeAction(node.id, ACTION_INCREMENT, null);
                        return true;
                    case AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD:
                        if ((node.actions & ACTION_DECREMENT) == 0) {
                            return false;
                        }
                        nativeAction(node.id, ACTION_DECREMENT, null);
                        return true;
                    case AccessibilityNodeInfo.ACTION_EXPAND:
                        if ((node.actions & ACTION_EXPAND) == 0) {
                            return false;
                        }
                        nativeAction(node.id, ACTION_EXPAND, null);
                        return true;
                    case AccessibilityNodeInfo.ACTION_SET_TEXT:
                        if ((node.actions & ACTION_SET_VALUE) == 0 || arguments == null) {
                            return false;
                        }
                        CharSequence text = arguments.getCharSequence(
                                AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE);
                        nativeAction(node.id, ACTION_SET_VALUE,
                                text == null ? "" : text.toString());
                        return true;
                    default:
                        return false;
                }
            }

            @Override
            public AccessibilityNodeInfo findFocus(int focus) {
                if (focus == AccessibilityNodeInfo.FOCUS_ACCESSIBILITY
                        && accessibilityFocusedId != View.NO_ID
                        && findNode(accessibilityFocusedId) != null) {
                    return createAccessibilityNodeInfo(accessibilityFocusedId);
                }
                return super.findFocus(focus);
            }
        };
    }

    private void sendEventForVirtual(Node node, int eventType) {
        AccessibilityEvent event = AccessibilityEvent.obtain(eventType);
        event.setPackageName(getContext().getPackageName());
        event.setClassName(node.className);
        event.setContentDescription(node.label);
        event.setSource(this, node.id);
        sendAccessibilityEventUnchecked(event);
    }

    /**
     * Queue an action for the Slint event-loop thread. Implemented
     * in Rust ({@code talkback_bridge_app.rs}); node ids are only
     * meaningful against the most recent snapshot.
     */
    private static native void nativeAction(int nodeId, int action, String argument);
}

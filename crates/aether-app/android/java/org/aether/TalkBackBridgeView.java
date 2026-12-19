package org.aether;

import android.app.Activity;
import android.content.Context;
import android.graphics.Rect;
import android.os.Build;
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
 * The snapshot is a hierarchy, not a flat list: scroll and
 * collection containers are non-focusable parent nodes and
 * the rows inside them are their children. A collection
 * container carries {@code CollectionInfo} (row/column
 * count, -1 when the UI did not declare one — never the
 * visible row count of a virtualised list) and a row that
 * declared its position carries {@code CollectionItemInfo},
 * so TalkBack can announce "in list" and "item N of M"
 * where the position is actually known.
 *
 * Actions TalkBack performs on a virtual node (click,
 * long-click and its labelled custom action on chat/message
 * rows, scroll forward/backward for sliders and for the
 * Flickable/ListView enclosing a row, set text) are forwarded
 * to Rust
 * through {@code nativeAction}, which only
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
// Deprecated obtain()/setChecked(boolean) forms survive only
// inside the narrowly-suppressed pre-API-30/36 fallback helpers
// at the bottom of this file; modern spellings run elsewhere.
public final class TalkBackBridgeView extends View {
    // Action bits shared with talkback_bridge_app.rs. Keep in
    // sync: these are bit flags in the node's actions mask and
    // the code forwarded over JNI, so values must match the
    // Rust constants exactly.
    static final int ACTION_DEFAULT = 1;
    static final int ACTION_INCREMENT = 2;
    static final int ACTION_DECREMENT = 4;
    static final int ACTION_EXPAND = 8;
    static final int ACTION_SET_VALUE = 16;
    static final int ACTION_FOCUS = 32;
    static final int ACTION_SET_SELECTION = 64;
    static final int ACTION_MOVE_GRANULARITY = 128;
    // Scroll the node's enclosing Flickable/ListView one page.
    // Distinct from INCREMENT/DECREMENT (a slider's scroll
    // action); a node never carries both.
    static final int ACTION_SCROLL_FORWARD = 256;
    static final int ACTION_SCROLL_BACKWARD = 512;
    // The node's touch long-press (chat-row / message sheet),
    // offered as ACTION_LONG_CLICK plus a labelled custom
    // action so it appears by name ("Chat options" /
    // "Message options", localised in the snapshot) in
    // TalkBack's local context menu.
    static final int ACTION_LONG_PRESS = 1024;

    // Custom accessibility action id for the long-press entry.
    // Must not collide with the framework ACTION_* ids (small
    // sequential values); apps normally use an R.id, this
    // hand-written view has none, so a fixed namespaced value.
    static final int CUSTOM_ACTION_LONG_PRESS = 0x41540001;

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
        String hint = "";
        boolean focused;
        int selStart = -1;
        int selEnd = -1;
        int actions;
        String longPressLabel = "";
        boolean scrollable;
        boolean scrollHorizontal;
        float rangeMin;
        float rangeMax;
        float rangeCurrent;
        boolean hasRange;
        // Hierarchy/collection (talkback_bridge_app.rs):
        // parent 0 is the host view; container nodes are
        // non-focusable parents, collection containers carry
        // row/column counts (-1 unknown), and a row with a
        // declared position carries row/column indices.
        int parent;
        boolean focusable = true;
        boolean collection;
        int rowCount = -1;
        int columnCount = -1;
        boolean hierarchical;
        int rowIndex = -1;
        int columnIndex = -1;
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
                node.hint = obj.optString("hint", "");
                node.focused = obj.optBoolean("focused", false);
                node.selStart = obj.optInt("selStart", -1);
                node.selEnd = obj.optInt("selEnd", -1);
                node.actions = obj.optInt("actions", 0);
                node.longPressLabel = obj.optString("longPressLabel", "");
                node.scrollable = obj.optBoolean("scrollable", false);
                node.scrollHorizontal = obj.optBoolean("scrollHorizontal", false);
                if (obj.has("rangeMin")) {
                    node.hasRange = true;
                    node.rangeMin = (float) obj.optDouble("rangeMin", 0);
                    node.rangeMax = (float) obj.optDouble("rangeMax", 0);
                    node.rangeCurrent = (float) obj.optDouble("rangeCurrent", 0);
                }
                node.parent = obj.optInt("parent", 0);
                node.focusable = obj.optBoolean("focusable", true);
                node.collection = obj.optBoolean("collection", false);
                node.rowCount = obj.optInt("rowCount", -1);
                node.columnCount = obj.optInt("columnCount", -1);
                node.hierarchical = obj.optBoolean("hierarchical", false);
                node.rowIndex = obj.optInt("rowIndex", -1);
                node.columnIndex = obj.optInt("columnIndex", -1);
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
        AccessibilityEvent event = newEvent(
                assertive
                        ? announcementEventType()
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
                    AccessibilityNodeInfo info = newNodeInfo(TalkBackBridgeView.this);
                    onInitializeAccessibilityNodeInfo(info);
                    // Only top-level nodes are host children;
                    // container children hang under their
                    // container, in snapshot order.
                    for (Node node : nodes) {
                        if (node.parent == 0 || findNode(node.parent) == null) {
                            info.addChild(TalkBackBridgeView.this, node.id);
                        }
                    }
                    return info;
                }
                Node node = findNode(virtualViewId);
                if (node == null) {
                    return null;
                }
                AccessibilityNodeInfo info = newNodeInfo(
                        TalkBackBridgeView.this, virtualViewId);
                info.setPackageName(getContext().getPackageName());
                info.setClassName(node.className);
                info.setContentDescription(node.label);
                if (!node.value.isEmpty()) {
                    info.setText(node.value);
                }
                info.setEnabled(node.enabled);
                info.setClickable(node.clickable);
                info.setLongClickable(
                        (node.actions & ACTION_LONG_PRESS) != 0);
                info.setCheckable(node.checkable);
                setCheckedState(info, node.checked);
                info.setSelected(node.selected);
                info.setPassword(node.password);
                info.setEditable(node.editable);
                if (node.editable) {
                    // Input type drives TalkBack's keyboard and
                    // echo behaviour; password fields must never
                    // echo typed characters.
                    info.setInputType(node.password
                            ? android.text.InputType.TYPE_CLASS_TEXT
                                    | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
                            : android.text.InputType.TYPE_CLASS_TEXT
                                    | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE);
                    if (!node.hint.isEmpty()) {
                        info.setHintText(node.hint);
                        info.setShowingHintText(node.value.isEmpty());
                    }
                    if (node.selStart >= 0 && node.selEnd >= 0) {
                        info.setTextSelection(node.selStart, node.selEnd);
                    }
                }
                info.setFocused(node.focused);
                // Container nodes are hierarchy/collection
                // parents, not stops: not focusable, and on
                // API 28+ explicitly not screen-reader
                // focusable, so swipe lands on their rows.
                info.setFocusable(node.focusable);
                if (Build.VERSION.SDK_INT >= 28) {
                    info.setScreenReaderFocusable(node.focusable);
                }
                if (node.collection) {
                    // Row/column counts are -1 when the UI did
                    // not declare them (unknown), never the
                    // visible row count of a virtualised list.
                    info.setCollectionInfo(newCollectionInfo(
                            node.rowCount, node.columnCount,
                            node.hierarchical));
                }
                if (node.rowIndex >= 0 && node.columnIndex >= 0) {
                    info.setCollectionItemInfo(newCollectionItemInfo(
                            node.rowIndex, node.columnIndex, node.selected));
                }
                for (Node child : nodes) {
                    if (child.parent == node.id) {
                        info.addChild(TalkBackBridgeView.this, child.id);
                    }
                }
                // The node sits inside a Flickable/ListView:
                // TalkBack's two-finger scroll acts on the
                // focused node, so the scrollable flag and the
                // scroll actions below live on the row itself,
                // not only on a container sibling.
                info.setScrollable(node.scrollable);
                info.setVisibleToUser(true);
                info.setAccessibilityFocused(node.id == accessibilityFocusedId);
                if (node.hasRange) {
                    info.setRangeInfo(newRangeInfo(
                            node.rangeMin, node.rangeMax, node.rangeCurrent));
                }
                if ((node.actions & ACTION_DEFAULT) != 0) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_CLICK);
                }
                if ((node.actions & ACTION_LONG_PRESS) != 0) {
                    // Standard long-click (double-tap-and-hold)
                    // plus the same action by name in the local
                    // context menu, labelled in the UI language
                    // by the snapshot. Rust guarantees a
                    // non-empty label whenever the bit is set;
                    // the guard keeps a malformed snapshot from
                    // adding an unlabelled menu entry.
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_LONG_CLICK);
                    if (!node.longPressLabel.isEmpty()) {
                        info.addAction(
                                new AccessibilityNodeInfo.AccessibilityAction(
                                        CUSTOM_ACTION_LONG_PRESS,
                                        node.longPressLabel));
                    }
                }
                if ((node.actions & ACTION_INCREMENT) != 0) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SCROLL_FORWARD);
                }
                if ((node.actions & ACTION_DECREMENT) != 0) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SCROLL_BACKWARD);
                }
                if ((node.actions & ACTION_SCROLL_FORWARD) != 0) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SCROLL_FORWARD);
                    // Directional spelling (API 29+) for services
                    // that prefer it.
                    if (Build.VERSION.SDK_INT >= 29) {
                        info.addAction(node.scrollHorizontal
                                ? AccessibilityNodeInfo.AccessibilityAction
                                        .ACTION_SCROLL_RIGHT
                                : AccessibilityNodeInfo.AccessibilityAction
                                        .ACTION_SCROLL_DOWN);
                    }
                }
                if ((node.actions & ACTION_SCROLL_BACKWARD) != 0) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SCROLL_BACKWARD);
                    if (Build.VERSION.SDK_INT >= 29) {
                        info.addAction(node.scrollHorizontal
                                ? AccessibilityNodeInfo.AccessibilityAction
                                        .ACTION_SCROLL_LEFT
                                : AccessibilityNodeInfo.AccessibilityAction
                                        .ACTION_SCROLL_UP);
                    }
                }
                if ((node.actions & ACTION_EXPAND) != 0) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_EXPAND);
                }
                if ((node.actions & ACTION_SET_VALUE) != 0) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SET_TEXT);
                }
                if ((node.actions & ACTION_FOCUS) != 0) {
                    // Double-tap (click, added above via the
                    // clickable flag) and the explicit focus
                    // action both land the cursor in the field
                    // and raise the keyboard.
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_FOCUS);
                }
                if ((node.actions & ACTION_SET_SELECTION) != 0) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SET_SELECTION);
                }
                if ((node.actions & ACTION_MOVE_GRANULARITY) != 0) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_NEXT_AT_MOVEMENT_GRANULARITY);
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_PREVIOUS_AT_MOVEMENT_GRANULARITY);
                }
                if (node.focusable) {
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_ACCESSIBILITY_FOCUS);
                    info.addAction(AccessibilityNodeInfo.AccessibilityAction
                            .ACTION_CLEAR_ACCESSIBILITY_FOCUS);
                }
                Rect parentBounds = new Rect(node.bounds);
                setBoundsInParentCompat(info, parentBounds);
                int[] location = new int[2];
                getLocationOnScreen(location);
                Rect screenBounds = new Rect(parentBounds);
                screenBounds.offset(location[0], location[1]);
                info.setBoundsInScreen(screenBounds);
                if (node.parent != 0 && findNode(node.parent) != null) {
                    info.setParent(TalkBackBridgeView.this, node.parent);
                } else {
                    info.setParent(TalkBackBridgeView.this);
                }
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
                // Directional scroll actions (API 29+) are the
                // forward/backward actions along the container's
                // axis; normalise before dispatch.
                if (Build.VERSION.SDK_INT >= 29) {
                    if (action == AccessibilityNodeInfo.AccessibilityAction
                                    .ACTION_SCROLL_DOWN.getId()
                            || action == AccessibilityNodeInfo.AccessibilityAction
                                    .ACTION_SCROLL_RIGHT.getId()) {
                        action = AccessibilityNodeInfo.ACTION_SCROLL_FORWARD;
                    } else if (action == AccessibilityNodeInfo.AccessibilityAction
                                    .ACTION_SCROLL_UP.getId()
                            || action == AccessibilityNodeInfo.AccessibilityAction
                                    .ACTION_SCROLL_LEFT.getId()) {
                        action = AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD;
                    }
                }
                switch (action) {
                    case AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS:
                        if (!node.focusable) {
                            return false;
                        }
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
                        if (node.editable) {
                            // Double-tap on a field: focus it and
                            // raise the keyboard, like a touch tap.
                            return focusNode(node);
                        }
                        if ((node.actions & ACTION_DEFAULT) == 0) {
                            return false;
                        }
                        nativeAction(node.id, ACTION_DEFAULT, null, -1, -1, 0, false);
                        sendEventForVirtual(node, AccessibilityEvent.TYPE_VIEW_CLICKED);
                        return true;
                    case AccessibilityNodeInfo.ACTION_FOCUS:
                        return focusNode(node);
                    case AccessibilityNodeInfo.ACTION_LONG_CLICK:
                    case CUSTOM_ACTION_LONG_PRESS:
                        // Both spellings are the row's touch
                        // long-press: open its action sheet.
                        if ((node.actions & ACTION_LONG_PRESS) == 0) {
                            return false;
                        }
                        nativeAction(node.id, ACTION_LONG_PRESS, null, -1, -1, 0, false);
                        sendEventForVirtual(node,
                                AccessibilityEvent.TYPE_VIEW_LONG_CLICKED);
                        return true;
                    case AccessibilityNodeInfo.ACTION_SCROLL_FORWARD:
                        // A slider's scroll action increments it;
                        // any other node's scrolls its container.
                        // A node never carries both bits.
                        if ((node.actions & ACTION_INCREMENT) != 0) {
                            nativeAction(node.id, ACTION_INCREMENT, null, -1, -1, 0, false);
                            return true;
                        }
                        if ((node.actions & ACTION_SCROLL_FORWARD) == 0) {
                            return false;
                        }
                        nativeAction(node.id, ACTION_SCROLL_FORWARD, null, -1, -1, 0, false);
                        sendEventForVirtual(node, AccessibilityEvent.TYPE_VIEW_SCROLLED);
                        return true;
                    case AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD:
                        if ((node.actions & ACTION_DECREMENT) != 0) {
                            nativeAction(node.id, ACTION_DECREMENT, null, -1, -1, 0, false);
                            return true;
                        }
                        if ((node.actions & ACTION_SCROLL_BACKWARD) == 0) {
                            return false;
                        }
                        nativeAction(node.id, ACTION_SCROLL_BACKWARD, null, -1, -1, 0, false);
                        sendEventForVirtual(node, AccessibilityEvent.TYPE_VIEW_SCROLLED);
                        return true;
                    case AccessibilityNodeInfo.ACTION_EXPAND:
                        if ((node.actions & ACTION_EXPAND) == 0) {
                            return false;
                        }
                        nativeAction(node.id, ACTION_EXPAND, null, -1, -1, 0, false);
                        return true;
                    case AccessibilityNodeInfo.ACTION_SET_TEXT:
                        if ((node.actions & ACTION_SET_VALUE) == 0 || arguments == null) {
                            return false;
                        }
                        CharSequence text = arguments.getCharSequence(
                                AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE);
                        nativeAction(node.id, ACTION_SET_VALUE,
                                text == null ? "" : text.toString(), -1, -1, 0, false);
                        return true;
                    case AccessibilityNodeInfo.ACTION_SET_SELECTION: {
                        if ((node.actions & ACTION_SET_SELECTION) == 0 || arguments == null) {
                            return false;
                        }
                        int start = arguments.getInt(
                                AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, -1);
                        int end = arguments.getInt(
                                AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, -1);
                        if (start < 0 || end < 0) {
                            return false;
                        }
                        applySelectionLocally(node, start, end);
                        nativeAction(node.id, ACTION_SET_SELECTION, null,
                                start, end, 0, false);
                        return true;
                    }
                    case AccessibilityNodeInfo.ACTION_NEXT_AT_MOVEMENT_GRANULARITY:
                    case AccessibilityNodeInfo.ACTION_PREVIOUS_AT_MOVEMENT_GRANULARITY: {
                        if ((node.actions & ACTION_MOVE_GRANULARITY) == 0
                                || arguments == null) {
                            return false;
                        }
                        int granularity = arguments.getInt(
                                AccessibilityNodeInfo
                                        .ACTION_ARGUMENT_MOVEMENT_GRANULARITY_INT, 0);
                        boolean extend = arguments.getBoolean(
                                AccessibilityNodeInfo
                                        .ACTION_ARGUMENT_EXTEND_SELECTION_BOOLEAN, false);
                        boolean forward = action
                                == AccessibilityNodeInfo
                                        .ACTION_NEXT_AT_MOVEMENT_GRANULARITY;
                        if (granularity == 0) {
                            return false;
                        }
                        // Optimistic local move so TalkBack can
                        // speak the character/word moved over
                        // from the selection-changed event now;
                        // Rust applies the same move in Slint
                        // and the next snapshot confirms it.
                        int cursor = node.selEnd >= 0 ? node.selEnd : node.value.length();
                        int anchor = node.selStart >= 0 ? node.selStart : cursor;
                        int moved = moveCursor(node.value, cursor, granularity, forward);
                        applySelectionLocally(node, extend ? anchor : moved, moved);
                        nativeAction(node.id, ACTION_MOVE_GRANULARITY, null,
                                -1, -1, forward ? granularity : -granularity, extend);
                        return true;
                    }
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

    /** Give a text field input focus through the Rust bridge. */
    private boolean focusNode(Node node) {
        if (!node.editable || (node.actions & ACTION_FOCUS) == 0) {
            return false;
        }
        for (Node other : nodes) {
            other.focused = other == node;
        }
        nativeAction(node.id, ACTION_FOCUS, null, -1, -1, 0, false);
        sendEventForVirtual(node, AccessibilityEvent.TYPE_VIEW_FOCUSED);
        return true;
    }

    /**
     * Record a selection locally and tell TalkBack, so it can
     * speak the newly selected / moved-over text immediately.
     * Rust remains authoritative; its next snapshot overwrites
     * these offsets.
     */
    private void applySelectionLocally(Node node, int start, int end) {
        int from = node.selEnd;
        node.selStart = Math.max(0, Math.min(start, node.value.length()));
        node.selEnd = Math.max(0, Math.min(end, node.value.length()));
        AccessibilityEvent event = newEvent(
                AccessibilityEvent.TYPE_VIEW_TEXT_SELECTION_CHANGED);
        event.setPackageName(getContext().getPackageName());
        event.setClassName(node.className);
        event.setContentDescription(node.label);
        event.setSource(this, node.id);
        event.getText().add(node.value);
        event.setFromIndex(from);
        event.setToIndex(node.selEnd);
        event.setItemCount(node.value.length());
        sendAccessibilityEventUnchecked(event);
    }

    /**
     * Cursor movement mirroring {@code move_cursor} in Rust, in
     * UTF-16 offsets. Character steps skip combining marks,
     * ZWJ sequences, variation selectors and skin tones so a
     * Bengali conjunct or family emoji moves as one.
     */
    static int moveCursor(String text, int cursor, int granularity, boolean forward) {
        int length = text.length();
        cursor = Math.max(0, Math.min(cursor, length));
        switch (granularity) {
            case AccessibilityNodeInfo.MOVEMENT_GRANULARITY_CHARACTER:
                return forward
                        ? nextGrapheme(text, cursor)
                        : prevGrapheme(text, cursor);
            case AccessibilityNodeInfo.MOVEMENT_GRANULARITY_WORD:
                if (forward) {
                    int i = cursor;
                    while (i < length && !isWordChar(text.codePointAt(i))) {
                        i += Character.charCount(text.codePointAt(i));
                    }
                    while (i < length && isWordChar(text.codePointAt(i))) {
                        i += Character.charCount(text.codePointAt(i));
                    }
                    return i;
                }
                int i = cursor;
                while (i > 0 && !isWordChar(text.codePointBefore(i))) {
                    i -= Character.charCount(text.codePointBefore(i));
                }
                while (i > 0 && isWordChar(text.codePointBefore(i))) {
                    i -= Character.charCount(text.codePointBefore(i));
                }
                return i;
            case AccessibilityNodeInfo.MOVEMENT_GRANULARITY_LINE: {
                if (forward) {
                    int at = text.indexOf('\n', cursor);
                    return at < 0 ? length : at;
                }
                int at = text.lastIndexOf('\n', cursor - 1);
                return at < 0 ? 0 : at + 1;
            }
            case AccessibilityNodeInfo.MOVEMENT_GRANULARITY_PARAGRAPH: {
                if (forward) {
                    int at = text.indexOf("\n\n", cursor);
                    return at < 0 ? length : at;
                }
                int at = text.lastIndexOf("\n\n", cursor - 2);
                return at < 0 ? 0 : at + 2;
            }
            default:
                return forward ? length : 0;
        }
    }

    /** Virama/hasant code points that form Indic conjuncts. */
    private static boolean isVirama(int codePoint) {
        switch (codePoint) {
            case 0x094D: // Devanagari
            case 0x09CD: // Bengali hasant
            case 0x0A4D: // Gurmukhi
            case 0x0ACD: // Gujarati
            case 0x0B4D: // Oriya
            case 0x0BCD: // Tamil
            case 0x0C4D: // Telugu
            case 0x0CCD: // Kannada
            case 0x0D4D: // Malayalam
            case 0x0DCA: // Sinhala
            case 0x17D1: // Khmer
            case 0x17D3:
            case 0x1B45: // Balinese
            case 0xA98B: // Javanese
            case 0xA9C0:
            case 0xAAF6: // Meetei Mayek
                return true;
            default:
                return false;
        }
    }

    private static boolean isWordChar(int codePoint) {
        return Character.isLetterOrDigit(codePoint) || codePoint == '_'
                || isExtend(codePoint);
    }

    private static boolean isExtend(int codePoint) {
        int type = Character.getType(codePoint);
        return type == Character.NON_SPACING_MARK
                || type == Character.COMBINING_SPACING_MARK
                || type == Character.ENCLOSING_MARK
                || codePoint == 0x200C || codePoint == 0x200D
                || (codePoint >= 0xFE00 && codePoint <= 0xFE0F)
                || (codePoint >= 0x1F3FB && codePoint <= 0x1F3FF)
                || (codePoint >= 0xE0100 && codePoint <= 0xE01EF);
    }

    private static int nextGrapheme(String text, int offset) {
        int length = text.length();
        if (offset >= length) {
            return length;
        }
        int i = offset + Character.charCount(text.codePointAt(offset));
        // Regional indicators pair into one flag.
        int first = text.codePointAt(offset);
        if (first >= 0x1F1E6 && first <= 0x1F1FF && i < length) {
            int second = text.codePointAt(i);
            if (second >= 0x1F1E6 && second <= 0x1F1FF) {
                i += Character.charCount(second);
            }
        }
        while (i < length) {
            int codePoint = text.codePointAt(i);
            if (!isExtend(codePoint)) {
                break;
            }
            i += Character.charCount(codePoint);
            if (codePoint == 0x200D && i < length) {
                i += Character.charCount(text.codePointAt(i));
            }
            // Indic conjunct (UAX #29 GB9c): a virama/hasant
            // joins the following consonant into the cluster,
            // e.g. Bengali ক্ষ = ক + ্ + ষ is one character.
            if (isVirama(codePoint) && i < length
                    && Character.isLetter(text.codePointAt(i))) {
                i += Character.charCount(text.codePointAt(i));
            }
        }
        return i;
    }

    private static int prevGrapheme(String text, int offset) {
        int i = Math.min(offset, text.length());
        if (i <= 0) {
            return 0;
        }
        while (true) {
            while (i > 0) {
                int codePoint = text.codePointBefore(i);
                if (isExtend(codePoint) && codePoint != 0x200D) {
                    i -= Character.charCount(codePoint);
                } else {
                    break;
                }
            }
            if (i <= 0) {
                return 0;
            }
            int base = text.codePointBefore(i);
            i -= Character.charCount(base);
            if (i > 0 && text.codePointBefore(i) == 0x200D) {
                i -= 1;
                continue;
            }
            // Indic conjunct: a virama before this consonant
            // joins the consonant before it into the cluster.
            if (i > 0 && isVirama(text.codePointBefore(i))) {
                i -= Character.charCount(text.codePointBefore(i));
                continue;
            }
            if (base >= 0x1F1E6 && base <= 0x1F1FF && i > 0) {
                int before = text.codePointBefore(i);
                if (before >= 0x1F1E6 && before <= 0x1F1FF) {
                    i -= Character.charCount(before);
                }
            }
            return i;
        }
    }

    private void sendEventForVirtual(Node node, int eventType) {
        AccessibilityEvent event = newEvent(eventType);
        event.setPackageName(getContext().getPackageName());
        event.setClassName(node.className);
        event.setContentDescription(node.label);
        event.setSource(this, node.id);
        sendAccessibilityEventUnchecked(event);
    }


    // --- Deprecated-API fallbacks (minSdk 26) -------------------
    // Constructors replaced obtain() in API 30; the pooled forms
    // below run only on API 26-29, where they are the only
    // spelling. Suppression is scoped to these helpers so any
    // new deprecated call elsewhere still warns.

    @SuppressWarnings("deprecation")
    private static AccessibilityEvent newEvent(int eventType) {
        return Build.VERSION.SDK_INT >= 30
                ? new AccessibilityEvent(eventType)
                : AccessibilityEvent.obtain(eventType);
    }

    // TYPE_ANNOUNCEMENT has no direct replacement for an
    // assertive live-region announcement from a virtual view;
    // keep the constant, scoped here.
    @SuppressWarnings("deprecation")
    private static int announcementEventType() {
        return AccessibilityEvent.TYPE_ANNOUNCEMENT;
    }

    @SuppressWarnings("deprecation")
    private static AccessibilityNodeInfo newNodeInfo(View host) {
        return Build.VERSION.SDK_INT >= 30
                ? new AccessibilityNodeInfo(host)
                : AccessibilityNodeInfo.obtain(host);
    }

    @SuppressWarnings("deprecation")
    private static AccessibilityNodeInfo newNodeInfo(View host, int virtualId) {
        return Build.VERSION.SDK_INT >= 30
                ? new AccessibilityNodeInfo(host, virtualId)
                : AccessibilityNodeInfo.obtain(host, virtualId);
    }

    @SuppressWarnings("deprecation")
    private static AccessibilityNodeInfo.CollectionInfo newCollectionInfo(
            int rowCount, int columnCount, boolean hierarchical) {
        int selectionMode =
                AccessibilityNodeInfo.CollectionInfo.SELECTION_MODE_NONE;
        return Build.VERSION.SDK_INT >= 30
                ? new AccessibilityNodeInfo.CollectionInfo(
                        rowCount, columnCount, hierarchical, selectionMode)
                : AccessibilityNodeInfo.CollectionInfo.obtain(
                        rowCount, columnCount, hierarchical, selectionMode);
    }

    @SuppressWarnings("deprecation")
    private static AccessibilityNodeInfo.CollectionItemInfo newCollectionItemInfo(
            int rowIndex, int columnIndex, boolean selected) {
        return Build.VERSION.SDK_INT >= 30
                ? new AccessibilityNodeInfo.CollectionItemInfo(
                        rowIndex, 1, columnIndex, 1, false, selected)
                : AccessibilityNodeInfo.CollectionItemInfo.obtain(
                        rowIndex, 1, columnIndex, 1, false, selected);
    }

    @SuppressWarnings("deprecation")
    private static AccessibilityNodeInfo.RangeInfo newRangeInfo(
            float min, float max, float current) {
        int type = AccessibilityNodeInfo.RangeInfo.RANGE_TYPE_FLOAT;
        return Build.VERSION.SDK_INT >= 30
                ? new AccessibilityNodeInfo.RangeInfo(type, min, max, current)
                : AccessibilityNodeInfo.RangeInfo.obtain(type, min, max, current);
    }

    // setChecked(int) with CHECKED_STATE_* arrived in API 36;
    // the boolean form is the only spelling below that.
    @SuppressWarnings("deprecation")
    private static void setCheckedState(AccessibilityNodeInfo info, boolean checked) {
        if (Build.VERSION.SDK_INT >= 36) {
            info.setChecked(checked
                    ? AccessibilityNodeInfo.CHECKED_STATE_TRUE
                    : AccessibilityNodeInfo.CHECKED_STATE_FALSE);
        } else {
            info.setChecked(checked);
        }
    }

    // No replacement: parent-relative bounds are what services
    // use to order virtual children geometrically; screen bounds
    // are set alongside at the call site.
    @SuppressWarnings("deprecation")
    private static void setBoundsInParentCompat(
            AccessibilityNodeInfo info, Rect bounds) {
        info.setBoundsInParent(bounds);
    }

    /**
     * Queue an action for the Slint event-loop thread. Implemented
     * in Rust ({@code talkback_bridge_app.rs}); node ids are only
     * meaningful against the most recent snapshot.
     */
    private static native void nativeAction(int nodeId, int action, String argument,
            int selectionStart, int selectionEnd, int granularity, boolean extendSelection);
}

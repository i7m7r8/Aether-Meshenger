//! Android TalkBack bridge (feasibility implementation).
//!
//! Slint 1.19.1's Android backend
//! (`i-slint-backend-android-activity`) contains no accessibility
//! code: the whole UI renders into one native surface and every
//! `accessible-*` property in `ui/*.slint` is inert on Android
//! (desktop exposes the same tree through AccessKit). This module
//! is the missing bridge, in three parts:
//!
//! 1. **Snapshot** ([`collect_snapshot`]): walk Slint's accessible
//!    tree through the public `ElementHandle` API
//!    (`i-slint-backend-testing`, pinned to the same 1.19.1 as
//!    Slint itself; only its element-traversal half is used, never
//!    its testing backend) and flatten every visible accessible
//!    element into a [`BridgeNode`] — physical-pixel bounds, an
//!    Android class name mapped from the Slint role, label, value,
//!    checked/selected/enabled state, range info and the actions
//!    the element supports. Traversal needs Slint debug info in
//!    the generated code, so `build.rs` enables it for Android
//!    targets only.
//! 2. **Java virtual hierarchy**
//!    (`android/java/org/aether/TalkBackBridgeView.java`): a
//!    transparent, touch-transparent overlay in the decor view
//!    whose `AccessibilityNodeProvider` serves the snapshot as
//!    virtual views. TalkBack swipe order is snapshot order,
//!    which is Slint tree order (visual order in this UI).
//! 3. **Actions back**: TalkBack click / scroll (slider
//!    increment/decrement) / expand / set-text land in a queue
//!    through a JNI native method and are drained on the Slint
//!    event-loop thread by a timer, which invokes the element's
//!    own `accessible-action-*` callback. Java never calls into
//!    Slint directly.
//!
//! Text fields: TalkBack double-tap (click) and the input-focus
//! action dispatch a real pointer press/release at the field
//! centre, so Slint takes focus and raises the IME exactly as a
//! touch tap does; the cursor is then placed at the tracked
//! selection (end of text on first focus). Set-selection and
//! movement-granularity (character/word/line/paragraph/page,
//! with extend-selection) actions drive the field through
//! Slint's `accessible-action-set-selection-offsets` callback,
//! converting Android's UTF-16 offsets to Slint's UTF-8 byte
//! offsets. `ElementHandle` exposes no cursor getter, so the
//! bridge tracks selection itself from the actions it applies
//! (see [`TextFieldState`]); typing through the IME is followed
//! by the append heuristic in [`overlay_text_state`].
//!
//! Scroll containers: `Flickable` elements (including the one
//! inside every std-widgets `ListView`/`ScrollView`) are
//! detected during the walk, and every node whose centre lies
//! inside one is marked scrollable and offered scroll
//! forward/backward actions routed to the innermost such
//! container. TalkBack's two-finger scroll and its scroll
//! menu items act on the focused node, so the action must
//! live on the row, not only on a container sibling in this
//! flat hierarchy. A scroll action dispatches a wheel event
//! of 80% of the container's page size at its centre, which
//! the `Flickable` itself clamps at its limits.
//!
//! Honest limits of this slice (see
//! `docs/audit/talkback-bridge.md`): the hierarchy is flat (no
//! container nesting), polling is 300 ms while an accessibility
//! service is enabled (no repaint hook exists in the Android
//! backend), and scroll actions are always offered in both
//! directions (`ElementHandle` exposes no content size or
//! offset, so at a limit the scroll is a no-op rather than the
//! action disappearing). Password fields are marked
//! `accessible-id: "aether-password"` in the UI; their value is
//! never put in the snapshot, so their cursor/selection cannot
//! be tracked or moved by granularity — focus and set-text
//! still work.

use std::collections::HashMap;
use std::sync::Mutex;

use i_slint_backend_testing::{AccessibleLiveness, AccessibleRole, ElementHandle, ElementRoot};
use serde::Serialize;
use slint::ComponentHandle;

/// Action bit: the element's `accessible-action-default`.
pub const ACTION_DEFAULT: u32 = 1;
/// Action bit: the element's `accessible-action-increment`.
pub const ACTION_INCREMENT: u32 = 2;
/// Action bit: the element's `accessible-action-decrement`.
pub const ACTION_DECREMENT: u32 = 4;
/// Action bit: the element's `accessible-action-expand`.
pub const ACTION_EXPAND: u32 = 8;
/// Action bit: set the element's accessible value (text fields).
pub const ACTION_SET_VALUE: u32 = 16;
/// Action bit: take input focus (text fields). TalkBack
/// double-tap on an editable node maps here too.
pub const ACTION_FOCUS: u32 = 32;
/// Action bit: set the text selection (UTF-16 offsets in the
/// queued action's selection fields).
pub const ACTION_SET_SELECTION: u32 = 64;
/// Action bit: move the cursor by a movement granularity
/// (signed granularity in the queued action: positive is
/// forward, negative backward; magnitude is a `GRANULARITY_*`).
pub const ACTION_MOVE_GRANULARITY: u32 = 128;
/// Action bit: scroll the node's enclosing scroll container
/// one page forward (down, or right for a horizontal strip).
/// Distinct from [`ACTION_INCREMENT`], which is a slider's
/// scroll action; a node never carries both.
pub const ACTION_SCROLL_FORWARD: u32 = 256;
/// Action bit: scroll the node's enclosing scroll container
/// one page backward (up, or left for a horizontal strip).
pub const ACTION_SCROLL_BACKWARD: u32 = 512;

/// Android `MOVEMENT_GRANULARITY_CHARACTER`.
pub const GRANULARITY_CHARACTER: i32 = 1;
/// Android `MOVEMENT_GRANULARITY_WORD`.
pub const GRANULARITY_WORD: i32 = 2;
/// Android `MOVEMENT_GRANULARITY_LINE`.
pub const GRANULARITY_LINE: i32 = 4;
/// Android `MOVEMENT_GRANULARITY_PARAGRAPH`.
pub const GRANULARITY_PARAGRAPH: i32 = 8;
/// Android `MOVEMENT_GRANULARITY_PAGE`.
pub const GRANULARITY_PAGE: i32 = 16;

/// `accessible-id` the UI puts on password `TextInput`s. The
/// bridge masks those nodes and never snapshots their value:
/// `ElementHandle` exposes no input type, so the marker is the
/// only reliable signal.
pub const PASSWORD_ACCESSIBLE_ID: &str = "aether-password";

/// One accessible element, flattened for the Java virtual
/// hierarchy. Bounds are physical pixels relative to the window
/// content origin. Serialised to JSON for
/// `TalkBackBridgeView.update(String)`; field names are the wire
/// format and must stay in sync with the Java side.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BridgeNode {
    /// Virtual view id, unique within one snapshot.
    pub id: i32,
    /// Left bound, physical pixels.
    pub l: i32,
    /// Top bound, physical pixels.
    pub t: i32,
    /// Right bound, physical pixels.
    pub r: i32,
    /// Bottom bound, physical pixels.
    pub b: i32,
    /// Android class name TalkBack uses for role announcement.
    pub cls: &'static str,
    /// Accessible label (EN or BN, as the UI localised it).
    pub label: String,
    /// Accessible value (entered text, slider %, status text).
    /// Empty for password fields, always.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub value: String,
    /// Whether TalkBack should offer activation.
    #[serde(skip_serializing_if = "is_false")]
    pub click: bool,
    /// Whether the node is checkable (checkbox/switch/radio).
    #[serde(skip_serializing_if = "is_false")]
    pub checkable: bool,
    /// Checked state when checkable.
    #[serde(skip_serializing_if = "is_false")]
    pub checked: bool,
    /// Selected state (tabs, list items).
    #[serde(skip_serializing_if = "is_false")]
    pub selected: bool,
    /// Enabled state; disabled nodes are announced as such.
    pub enabled: bool,
    /// Password field: TalkBack masks and does not echo.
    #[serde(skip_serializing_if = "is_false")]
    pub password: bool,
    /// Editable text field.
    #[serde(skip_serializing_if = "is_false")]
    pub editable: bool,
    /// Placeholder/hint text (`accessible-placeholder-text`),
    /// shown by TalkBack while the field is empty.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hint: String,
    /// The field currently holds input focus (bridge-tracked;
    /// see [`TextFieldState`]).
    #[serde(skip_serializing_if = "is_false")]
    pub focused: bool,
    /// Selection start in UTF-16 code units (Android's offset
    /// space), when the bridge knows it. Never set for
    /// password fields.
    #[serde(rename = "selStart", skip_serializing_if = "Option::is_none")]
    pub sel_start: Option<i32>,
    /// Selection end in UTF-16 code units.
    #[serde(rename = "selEnd", skip_serializing_if = "Option::is_none")]
    pub sel_end: Option<i32>,
    /// Supported `ACTION_*` bits.
    pub actions: u32,
    /// The node sits inside a scroll container: Java sets
    /// `setScrollable(true)` so TalkBack's two-finger scroll
    /// finds the scroll actions on the focused node.
    #[serde(skip_serializing_if = "is_false")]
    pub scrollable: bool,
    /// The enclosing container scrolls horizontally (folder
    /// tabs, stories row) rather than vertically.
    #[serde(rename = "scrollHorizontal", skip_serializing_if = "is_false")]
    pub scroll_horizontal: bool,
    /// Range minimum (sliders/progress), when the element
    /// declares one.
    #[serde(rename = "rangeMin", skip_serializing_if = "Option::is_none")]
    pub range_min: Option<f32>,
    /// Range maximum.
    #[serde(rename = "rangeMax", skip_serializing_if = "Option::is_none")]
    pub range_max: Option<f32>,
    /// Range current value, parsed from the accessible value.
    #[serde(rename = "rangeCurrent", skip_serializing_if = "Option::is_none")]
    pub range_current: Option<f32>,
}

const fn is_false(value: &bool) -> bool {
    !*value
}

/// A live-region element seen in a snapshot. The bridge announces
/// the label when it changes (polite) or immediately (assertive),
/// matching the `accessible-live-region` the UI declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveRegion {
    /// Stable-ish key: the element's accessible id when it has
    /// one, else its position among live regions. Position keys
    /// can alias across screens, which at worst re-announces.
    pub key: String,
    /// Current text of the region.
    pub text: String,
    /// Assertive regions interrupt; polite ones queue.
    pub assertive: bool,
}

/// One collected snapshot: nodes for Java, the element handles
/// actions resolve against (same order, `handles[id - 1]`), and
/// the live regions to diff against the previous snapshot.
pub struct CollectedSnapshot {
    /// Flattened accessible elements in tree (swipe) order.
    pub nodes: Vec<BridgeNode>,
    /// Element handles parallel to `nodes`.
    pub handles: Vec<ElementHandle>,
    /// Scroll-container handle parallel to `nodes`: the
    /// innermost `Flickable` enclosing the node, when the node
    /// carries scroll actions.
    pub scroll_handles: Vec<Option<ElementHandle>>,
    /// Live regions present in this snapshot.
    pub live: Vec<LiveRegion>,
}

/// A scroll container seen during the walk: physical-pixel
/// bounds (clipped to the window) and its element handle.
/// Containers are not snapshot nodes themselves — an unlabelled
/// container would be a blank TalkBack stop — their scroll
/// actions ride on the nodes inside them instead.
struct ScrollContainer {
    l: i32,
    t: i32,
    r: i32,
    b: i32,
    handle: ElementHandle,
}

impl ScrollContainer {
    /// A wide, short strip (folder tabs, stories row, emoji
    /// categories) scrolls horizontally; everything else in
    /// this UI is a vertical page or list. `ElementHandle`
    /// exposes no content size, so the axis is inferred from
    /// the container's shape.
    fn horizontal(&self) -> bool {
        let width = self.r - self.l;
        let height = self.b - self.t;
        width >= height.saturating_mul(2)
    }
}

/// Index of the scroll container a node centre belongs to:
/// the last container in tree order containing the centre.
/// Tree order is depth-first, so a nested container (a
/// horizontal strip inside a vertical page, a sheet's list
/// over the page behind it) is visited after the container
/// enclosing it and wins over it.
#[must_use]
pub fn scroll_target_for(
    centre_x: i32,
    centre_y: i32,
    containers: &[(i32, i32, i32, i32)],
) -> Option<usize> {
    containers
        .iter()
        .rposition(|&(l, t, r, b)| centre_x >= l && centre_x < r && centre_y >= t && centre_y < b)
}

/// Wheel delta for one TalkBack scroll page: 80% of the
/// container's extent along its axis, so a page of rows
/// overlaps the previous one and no row is skipped unseen.
/// Slint wheel deltas move the content with the delta, so
/// scrolling forward (revealing content below/right) is a
/// negative delta.
#[must_use]
pub fn scroll_delta(horizontal: bool, forward: bool, width: f32, height: f32) -> (f32, f32) {
    let page = if horizontal { width } else { height } * 0.8;
    let signed = if forward { -page } else { page };
    if horizontal {
        (signed, 0.0)
    } else {
        (0.0, signed)
    }
}

/// Android class name for a Slint role. TalkBack derives the
/// spoken role ("button", "switch", "tab", …) from the class
/// name, so this mapping is what the user hears.
#[must_use]
pub fn android_class_name(role: AccessibleRole) -> &'static str {
    match role {
        AccessibleRole::Button => "android.widget.Button",
        AccessibleRole::Checkbox => "android.widget.CheckBox",
        AccessibleRole::Switch => "android.widget.Switch",
        AccessibleRole::RadioButton => "android.widget.RadioButton",
        AccessibleRole::TextInput | AccessibleRole::Spinbox => "android.widget.EditText",
        AccessibleRole::Slider => "android.widget.SeekBar",
        AccessibleRole::ProgressIndicator => "android.widget.ProgressBar",
        AccessibleRole::Image => "android.widget.ImageView",
        AccessibleRole::Text => "android.widget.TextView",
        AccessibleRole::List | AccessibleRole::Tree | AccessibleRole::Table => {
            "android.widget.ListView"
        }
        // Combobox, Tab, TabList, TabPanel, ListItem, Groupbox,
        // RadioGroup, landmarks and anything future: a plain view
        // with a label; selected/checked state still rides along.
        _ => "android.view.View",
    }
}

/// Whether a role is activated by TalkBack double-tap. Text and
/// images are read-only stops; containers are not stops at all
/// unless labelled (filtered in [`collect_snapshot`]).
#[must_use]
pub fn role_is_activatable(role: AccessibleRole) -> bool {
    matches!(
        role,
        AccessibleRole::Button
            | AccessibleRole::Checkbox
            | AccessibleRole::Switch
            | AccessibleRole::RadioButton
            | AccessibleRole::Tab
            | AccessibleRole::ListItem
            | AccessibleRole::Combobox
    )
}

/// Physical-pixel bounds for an element, or `None` when the
/// element has no area on screen (collapsed, off-window, or
/// zero-size): TalkBack cannot focus what has no rect, and a
/// zero rect would swallow explore-by-touch at the origin.
#[must_use]
pub fn physical_bounds(
    logical_x: f32,
    logical_y: f32,
    logical_width: f32,
    logical_height: f32,
    scale_factor: f32,
    window_width: f32,
    window_height: f32,
) -> Option<(i32, i32, i32, i32)> {
    if !logical_x.is_finite()
        || !logical_y.is_finite()
        || logical_width <= 0.0
        || logical_height <= 0.0
        || scale_factor <= 0.0
    {
        return None;
    }
    // Clip to the window: partially scrolled rows keep their
    // visible part; fully off-window rows drop out.
    let left = logical_x.max(0.0);
    let top = logical_y.max(0.0);
    let right = (logical_x + logical_width).min(window_width);
    let bottom = (logical_y + logical_height).min(window_height);
    if right - left < 1.0 || bottom - top < 1.0 {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    let to_px = |value: f32| (value * scale_factor).round() as i32;
    let bounds = (to_px(left), to_px(top), to_px(right), to_px(bottom));
    (bounds.2 > bounds.0 && bounds.3 > bounds.1).then_some(bounds)
}

/// Walk the component's accessible tree and flatten it.
///
/// Elements are kept when they have a role other than `none`, a
/// non-empty label or value, and visible bounds. Decorative
/// duplicates the UI already marked `accessible-role: none` never
/// appear. Duplicate stops (same label, same bounds — a labelled
/// parent and its labelled child painting the same rect) are
/// collapsed to the first, so swipe does not stutter.
pub fn collect_snapshot(component: &impl ComponentHandle) -> CollectedSnapshot {
    let window = component.window();
    let scale_factor = window.scale_factor();
    let size = window.size();
    #[allow(clippy::cast_precision_loss)]
    let (window_width, window_height) = (
        size.width as f32 / scale_factor.max(f32::EPSILON),
        size.height as f32 / scale_factor.max(f32::EPSILON),
    );

    let mut nodes: Vec<BridgeNode> = Vec::new();
    let mut handles: Vec<ElementHandle> = Vec::new();
    let mut live: Vec<LiveRegion> = Vec::new();
    let mut containers: Vec<ScrollContainer> = Vec::new();

    component.root_element().visit_descendants(|element| {
        // Scroll containers are collected whether or not they
        // are accessible stops: a bare `Flickable`, and the
        // `Flickable` inside every std-widgets
        // `ListView`/`ScrollView`, carry no role or label.
        let is_flickable = element.type_name().as_deref() == Some("Flickable")
            || element
                .bases()
                .is_some_and(|mut bases| bases.any(|base| base == "Flickable"));
        if is_flickable {
            let position = element.absolute_position();
            let element_size = element.size();
            if let Some((l, t, r, b)) = physical_bounds(
                position.x,
                position.y,
                element_size.width,
                element_size.height,
                scale_factor,
                window_width,
                window_height,
            ) && !containers.iter().any(|container| {
                (container.l, container.t, container.r, container.b) == (l, t, r, b)
            }) {
                containers.push(ScrollContainer {
                    l,
                    t,
                    r,
                    b,
                    handle: element.clone(),
                });
            }
        }
        let Some(role) = element.accessible_role() else {
            return std::ops::ControlFlow::Continue(());
        };
        if role == AccessibleRole::None {
            return std::ops::ControlFlow::Continue(());
        }
        let label = element
            .accessible_label()
            .map(|label| label.trim().to_string())
            .unwrap_or_default();
        let is_password = element.accessible_id().as_deref() == Some(PASSWORD_ACCESSIBLE_ID);
        // Password values never enter the snapshot, whatever the
        // element reports.
        let value = if is_password {
            String::new()
        } else {
            element
                .accessible_value()
                .map(|value| value.to_string())
                .unwrap_or_default()
        };
        if label.is_empty() && value.is_empty() {
            return std::ops::ControlFlow::Continue(());
        }
        let position = element.absolute_position();
        let element_size = element.size();
        let Some((l, t, r, b)) = physical_bounds(
            position.x,
            position.y,
            element_size.width,
            element_size.height,
            scale_factor,
            window_width,
            window_height,
        ) else {
            return std::ops::ControlFlow::Continue(());
        };
        if nodes
            .iter()
            .any(|node| node.label == label && (node.l, node.t, node.r, node.b) == (l, t, r, b))
        {
            return std::ops::ControlFlow::Continue(());
        }

        let activatable = role_is_activatable(role);
        let mut actions = 0;
        if activatable {
            actions |= ACTION_DEFAULT;
        }
        if matches!(role, AccessibleRole::Slider | AccessibleRole::Spinbox) {
            actions |= ACTION_INCREMENT | ACTION_DECREMENT;
        }
        if element.accessible_expandable() == Some(true) {
            actions |= ACTION_EXPAND;
        }
        let editable =
            role == AccessibleRole::TextInput && element.accessible_read_only() != Some(true);
        if editable {
            actions |= ACTION_SET_VALUE | ACTION_FOCUS;
            // Cursor/selection need the text itself to convert
            // offsets; a password's value never enters the
            // snapshot, so those actions are not offered there.
            if !is_password {
                actions |= ACTION_SET_SELECTION | ACTION_MOVE_GRANULARITY;
            }
        }
        let hint = if editable {
            element
                .accessible_placeholder_text()
                .map(|hint| hint.trim().to_string())
                .unwrap_or_default()
        } else {
            String::new()
        };

        let range_min = element.accessible_value_minimum();
        let range_max = element.accessible_value_maximum();
        let range_current = value
            .trim()
            .trim_end_matches('%')
            .parse::<f32>()
            .ok()
            .filter(|current| current.is_finite());

        if let Some(liveness) = element.accessible_live_region()
            && liveness != AccessibleLiveness::Off
            && !label.is_empty()
        {
            live.push(LiveRegion {
                key: element
                    .accessible_id()
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| format!("live-{}", live.len())),
                text: label.clone(),
                assertive: liveness == AccessibleLiveness::Assertive,
            });
        }

        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        let id = (nodes.len() + 1) as i32;
        nodes.push(BridgeNode {
            id,
            l,
            t,
            r,
            b,
            cls: android_class_name(role),
            label,
            value,
            // Editable fields are double-tap targets: activation
            // focuses the field and raises the keyboard.
            click: activatable || editable,
            checkable: element.accessible_checkable() == Some(true)
                || matches!(
                    role,
                    AccessibleRole::Checkbox | AccessibleRole::Switch | AccessibleRole::RadioButton
                ),
            checked: element.accessible_checked() == Some(true),
            selected: element.accessible_item_selected() == Some(true),
            enabled: element.accessible_enabled() != Some(false),
            password: is_password,
            editable,
            hint,
            focused: false,
            sel_start: None,
            sel_end: None,
            actions,
            scrollable: false,
            scroll_horizontal: false,
            range_min,
            range_max,
            range_current: if range_min.is_some() && range_max.is_some() {
                range_current
            } else {
                None
            },
        });
        handles.push(element);
        std::ops::ControlFlow::Continue(())
    });

    // Route scroll actions: every node inside a container is
    // scrollable and scrolls that container. Sliders/spinboxes
    // keep their increment/decrement scroll actions, and
    // editable fields keep theirs for cursor movement, so
    // neither also scrolls the page.
    let container_bounds: Vec<(i32, i32, i32, i32)> = containers
        .iter()
        .map(|container| (container.l, container.t, container.r, container.b))
        .collect();
    let mut scroll_handles: Vec<Option<ElementHandle>> = Vec::with_capacity(nodes.len());
    for node in &mut nodes {
        let target = if node.editable || node.actions & ACTION_INCREMENT != 0 {
            None
        } else {
            scroll_target_for(
                (node.l + node.r) / 2,
                (node.t + node.b) / 2,
                &container_bounds,
            )
        };
        match target {
            Some(index) => {
                node.scrollable = true;
                node.scroll_horizontal = containers[index].horizontal();
                node.actions |= ACTION_SCROLL_FORWARD | ACTION_SCROLL_BACKWARD;
                scroll_handles.push(Some(containers[index].handle.clone()));
            }
            None => scroll_handles.push(None),
        }
    }

    CollectedSnapshot {
        nodes,
        handles,
        scroll_handles,
        live,
    }
}

/// Bridge-tracked state for one text field, keyed by label.
/// `ElementHandle` exposes no cursor/focus getter, so the bridge
/// records what it applied: selection in UTF-8 byte offsets
/// (Slint's space), the value length it last saw (to follow IME
/// typing), and whether it gave the field input focus. A sighted
/// tap elsewhere can make `focused` stale until the next bridge
/// focus action; that is documented, not hidden.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextFieldState {
    /// Selection anchor, UTF-8 byte offset.
    pub anchor: usize,
    /// Selection focus (cursor), UTF-8 byte offset.
    pub cursor: usize,
    /// Value byte length when the state was recorded.
    pub value_len: usize,
    /// The bridge gave this field input focus and has not given
    /// focus to another field since.
    pub focused: bool,
}

/// UTF-16 code-unit offset (Android) to UTF-8 byte offset
/// (Slint), clamped to the text and to a char boundary. An
/// offset landing inside a surrogate pair rounds down to the
/// character start.
#[must_use]
pub fn utf16_to_byte_offset(text: &str, utf16_offset: i32) -> usize {
    let target = usize::try_from(utf16_offset).unwrap_or(0);
    let mut utf16_seen = 0usize;
    for (byte_index, ch) in text.char_indices() {
        if utf16_seen >= target {
            return byte_index;
        }
        utf16_seen += ch.len_utf16();
        if utf16_seen > target {
            return byte_index;
        }
    }
    text.len()
}

/// UTF-8 byte offset (Slint) to UTF-16 code-unit offset
/// (Android), clamped to the text.
#[must_use]
pub fn byte_to_utf16_offset(text: &str, byte_offset: usize) -> i32 {
    let clamped = byte_offset.min(text.len());
    let mut utf16_seen = 0usize;
    for (byte_index, ch) in text.char_indices() {
        if byte_index >= clamped {
            break;
        }
        utf16_seen += ch.len_utf16();
    }
    i32::try_from(utf16_seen).unwrap_or(i32::MAX)
}

/// Byte offset after the grapheme cluster starting at
/// `offset` (UAX #29 via `unicode-segmentation`, already in
/// the lockfile through Slint): Bengali conjuncts, combining
/// marks, ZWJ emoji and flags move as one character, as
/// TalkBack character granularity expects.
fn next_grapheme_boundary(text: &str, offset: usize) -> usize {
    use unicode_segmentation::UnicodeSegmentation;
    let offset = offset.min(text.len());
    text[offset..]
        .grapheme_indices(true)
        .nth(1)
        .map_or(text.len(), |(at, _)| offset + at)
}

/// Byte offset before the grapheme cluster ending at `offset`.
fn prev_grapheme_boundary(text: &str, offset: usize) -> usize {
    use unicode_segmentation::UnicodeSegmentation;
    let offset = offset.min(text.len());
    text[..offset]
        .grapheme_indices(true)
        .next_back()
        .map_or(0, |(at, _)| at)
}

/// Combining marks that continue a word (Bengali/Indic vowel
/// signs and hasant, general diacritics, ZWJ/ZWNJ). Grapheme
/// movement above uses full UAX #29; this only classifies
/// word characters.
fn is_word_extend(ch: char) -> bool {
    matches!(ch,
        '\u{0300}'..='\u{036F}'
        | '\u{0900}'..='\u{097F}'
        | '\u{0981}'..='\u{09FE}'
        | '\u{0A01}'..='\u{0A7F}'
        | '\u{0A81}'..='\u{0AFF}'
        | '\u{0B01}'..='\u{0B7F}'
        | '\u{0B80}'..='\u{0BFF}'
        | '\u{0C00}'..='\u{0C7F}'
        | '\u{0C80}'..='\u{0CFF}'
        | '\u{0D00}'..='\u{0D7F}'
        | '\u{200C}'..='\u{200D}'
        | '\u{20D0}'..='\u{20F0}'
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{FE20}'..='\u{FE2F}')
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_' || is_word_extend(ch)
}

/// Move a cursor (UTF-8 byte offset) by one movement
/// granularity. Returns the new cursor offset; the caller keeps
/// or collapses the anchor for extend-selection.
#[must_use]
pub fn move_cursor(text: &str, cursor: usize, granularity: i32, forward: bool) -> usize {
    let cursor = cursor.min(text.len());
    match granularity {
        GRANULARITY_CHARACTER => {
            if forward {
                next_grapheme_boundary(text, cursor)
            } else {
                prev_grapheme_boundary(text, cursor)
            }
        }
        GRANULARITY_WORD => {
            if forward {
                let mut index = cursor;
                while index < text.len() {
                    let ch = text[index..].chars().next().expect("index < len");
                    if is_word_char(ch) {
                        break;
                    }
                    index += ch.len_utf8();
                }
                while index < text.len() {
                    let ch = text[index..].chars().next().expect("index < len");
                    if !is_word_char(ch) {
                        break;
                    }
                    index += ch.len_utf8();
                }
                index
            } else {
                let mut index = cursor;
                while index > 0 {
                    let ch = text[..index].chars().next_back().expect("index > 0");
                    if is_word_char(ch) {
                        break;
                    }
                    index -= ch.len_utf8();
                }
                while index > 0 {
                    let ch = text[..index].chars().next_back().expect("index > 0");
                    if !is_word_char(ch) {
                        break;
                    }
                    index -= ch.len_utf8();
                }
                index
            }
        }
        GRANULARITY_LINE => {
            if forward {
                match text[cursor..].find('\n') {
                    Some(at) => cursor + at,
                    None => text.len(),
                }
            } else {
                match text[..cursor].rfind('\n') {
                    Some(at) => at + 1,
                    None => 0,
                }
            }
        }
        GRANULARITY_PARAGRAPH => {
            if forward {
                match text[cursor..].find("\n\n") {
                    Some(at) => cursor + at,
                    None => text.len(),
                }
            } else {
                match text[..cursor].rfind("\n\n") {
                    Some(at) => at + 2,
                    None => 0,
                }
            }
        }
        // Page and anything unknown: document ends. TalkBack
        // only sends the documented granularities.
        _ => {
            if forward {
                text.len()
            } else {
                0
            }
        }
    }
}

/// Overlay bridge-tracked text-field state onto a fresh
/// snapshot: focused flag and UTF-16 selection for editable
/// non-password nodes. Typing through the IME is followed when
/// the cursor sat at the old end of text (the append case);
/// other external edits clamp the tracked offsets.
pub fn overlay_text_state(nodes: &mut [BridgeNode], state: &mut HashMap<String, TextFieldState>) {
    for node in nodes.iter_mut() {
        if !node.editable {
            continue;
        }
        let Some(field) = state.get_mut(&node.label) else {
            continue;
        };
        node.focused = field.focused;
        if node.password {
            continue;
        }
        if field.value_len != node.value.len() {
            if field.cursor >= field.value_len && field.anchor >= field.value_len {
                // Cursor was at the end and text grew/shrank
                // there (IME typing/backspace): follow the end.
                field.cursor = node.value.len();
                field.anchor = node.value.len();
            } else {
                field.cursor = field.cursor.min(node.value.len());
                field.anchor = field.anchor.min(node.value.len());
                while field.cursor > 0 && !node.value.is_char_boundary(field.cursor) {
                    field.cursor -= 1;
                }
                while field.anchor > 0 && !node.value.is_char_boundary(field.anchor) {
                    field.anchor -= 1;
                }
            }
            field.value_len = node.value.len();
        }
        node.sel_start = Some(byte_to_utf16_offset(&node.value, field.anchor));
        node.sel_end = Some(byte_to_utf16_offset(&node.value, field.cursor));
    }
}

/// Announcements to make for `live` given the previous snapshot's
/// live-region texts. A region announces when its text changed;
/// a newly appearing assertive region announces immediately, a
/// newly appearing polite one only records its baseline (opening
/// a screen must not read every status line aloud).
#[must_use]
pub fn live_announcements(
    previous: &HashMap<String, String>,
    live: &[LiveRegion],
) -> Vec<(String, bool)> {
    live.iter()
        .filter(|region| match previous.get(&region.key) {
            Some(old) => old != &region.text,
            None => region.assertive,
        })
        .map(|region| (region.text.clone(), region.assertive))
        .collect()
}

/// Serialise a snapshot plus announcements into the JSON array
/// `TalkBackBridgeView.update(String)` consumes.
#[must_use]
pub fn snapshot_json(nodes: &[BridgeNode], announcements: &[(String, bool)]) -> String {
    let mut entries: Vec<serde_json::Value> = nodes
        .iter()
        .filter_map(|node| serde_json::to_value(node).ok())
        .collect();
    for (text, assertive) in announcements {
        entries.push(serde_json::json!({
            "announce": text,
            "assertive": assertive,
        }));
    }
    serde_json::Value::Array(entries).to_string()
}

/// One TalkBack action queued from Java, drained on the Slint
/// event-loop thread. Node ids resolve against the most recent
/// snapshot's handles; a stale id is dropped, never guessed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedAction {
    /// Virtual view id from the snapshot Java was serving.
    pub node_id: i32,
    /// One of the `ACTION_*` bits.
    pub action: u32,
    /// Set-text argument, when the action carries one.
    pub argument: Option<String>,
    /// Set-selection start, UTF-16 code units.
    pub selection_start: i32,
    /// Set-selection end, UTF-16 code units.
    pub selection_end: i32,
    /// Signed movement granularity: magnitude is a
    /// `GRANULARITY_*`, sign is direction.
    pub granularity: i32,
    /// Extend the selection instead of collapsing it.
    pub extend_selection: bool,
}

static ACTION_QUEUE: Mutex<Vec<QueuedAction>> = Mutex::new(Vec::new());

/// Queue an action from the Java side. Called from the Android
/// UI thread through JNI; only touches the queue.
pub fn queue_action(
    node_id: i32,
    action: u32,
    argument: Option<String>,
    selection_start: i32,
    selection_end: i32,
    granularity: i32,
    extend_selection: bool,
) {
    if let Ok(mut queue) = ACTION_QUEUE.lock() {
        // Bound the queue: a misbehaving accessibility service
        // must not grow it without limit between timer drains.
        if queue.len() < 64 {
            queue.push(QueuedAction {
                node_id,
                action,
                argument,
                selection_start,
                selection_end,
                granularity,
                extend_selection,
            });
        }
    }
}

/// Take every queued action. Called on the Slint event-loop
/// thread by the bridge timer.
#[must_use]
pub fn drain_actions() -> Vec<QueuedAction> {
    ACTION_QUEUE
        .lock()
        .map(|mut queue| std::mem::take(&mut *queue))
        .unwrap_or_default()
}

/// Dispatch a pointer press/release at the element centre —
/// the same input a touch tap delivers, so a `TextInput` takes
/// focus, places its cursor and raises the IME through Slint's
/// own path. (`ElementHandle::mock_single_click` is not used:
/// it advances the animation/timer clock, which is a testing
/// facility, not production input.)
fn dispatch_centre_tap(window: &slint::Window, element: &ElementHandle) {
    use slint::platform::{PointerEventButton, WindowEvent};
    let position = element.absolute_position();
    let size = element.size();
    let centre = slint::LogicalPosition::new(
        position.x + size.width / 2.0,
        position.y + size.height / 2.0,
    );
    let _ = window.dispatch_event_with_result(WindowEvent::PointerMoved { position: centre });
    let _ = window.dispatch_event_with_result(WindowEvent::PointerPressed {
        position: centre,
        button: PointerEventButton::Left,
    });
    let _ = window.dispatch_event_with_result(WindowEvent::PointerReleased {
        position: centre,
        button: PointerEventButton::Left,
    });
}

/// Invoke one queued action against the snapshot handles and
/// nodes Java was serving. Returns false when the node id is
/// stale or the action is unknown — the caller logs and moves
/// on. Text-field actions update the tracked [`TextFieldState`]
/// so the next snapshot reports focus and selection.
pub fn apply_action(
    window: &slint::Window,
    handles: &[ElementHandle],
    scroll_handles: &[Option<ElementHandle>],
    nodes: &[BridgeNode],
    queued: &QueuedAction,
    text_state: &mut HashMap<String, TextFieldState>,
) -> bool {
    let index = usize::try_from(queued.node_id - 1).unwrap_or(usize::MAX);
    let (Some(element), Some(node)) = (handles.get(index), nodes.get(index)) else {
        return false;
    };
    if !element.is_valid() {
        return false;
    }
    match queued.action {
        // Double-tap on an editable field focuses it; on
        // anything else it is the element's default action.
        ACTION_FOCUS => {
            if !node.editable {
                return false;
            }
            focus_text_field(window, element, node, text_state);
        }
        ACTION_DEFAULT => {
            if node.editable {
                focus_text_field(window, element, node, text_state);
            } else {
                element.invoke_accessible_default_action();
            }
        }
        ACTION_INCREMENT => element.invoke_accessible_increment_action(),
        ACTION_DECREMENT => element.invoke_accessible_decrement_action(),
        ACTION_EXPAND => element.invoke_accessible_expand_action(),
        ACTION_SET_VALUE => {
            let text = queued.argument.clone().unwrap_or_default();
            element.set_accessible_value(text.clone());
            if node.editable && !node.password {
                text_state.insert(
                    node.label.clone(),
                    TextFieldState {
                        anchor: text.len(),
                        cursor: text.len(),
                        value_len: text.len(),
                        focused: text_state
                            .get(&node.label)
                            .is_some_and(|field| field.focused),
                    },
                );
            }
        }
        ACTION_SET_SELECTION => {
            if !node.editable || node.password {
                return false;
            }
            let anchor = utf16_to_byte_offset(&node.value, queued.selection_start);
            let cursor = utf16_to_byte_offset(&node.value, queued.selection_end);
            set_selection(element, node, anchor, cursor, text_state);
        }
        ACTION_MOVE_GRANULARITY => {
            if !node.editable
                || node.password
                || queued.granularity == 0
                || queued.granularity == i32::MIN
            {
                return false;
            }
            let (anchor, cursor) =
                text_state
                    .get(&node.label)
                    .map_or((node.value.len(), node.value.len()), |field| {
                        (
                            field.anchor.min(node.value.len()),
                            field.cursor.min(node.value.len()),
                        )
                    });
            let moved = move_cursor(
                &node.value,
                cursor,
                queued.granularity.abs(),
                queued.granularity > 0,
            );
            let new_anchor = if queued.extend_selection {
                anchor
            } else {
                moved
            };
            set_selection(element, node, new_anchor, moved, text_state);
        }
        ACTION_SCROLL_FORWARD | ACTION_SCROLL_BACKWARD => {
            // The wheel event goes to the container's centre;
            // the `Flickable` clamps it at its limits, so
            // scrolling past either end is a harmless no-op.
            let Some(Some(container)) = scroll_handles.get(index) else {
                return false;
            };
            if !container.is_valid() {
                return false;
            }
            let size = container.size();
            let (delta_x, delta_y) = scroll_delta(
                node.scroll_horizontal,
                queued.action == ACTION_SCROLL_FORWARD,
                size.width,
                size.height,
            );
            container.scroll(delta_x, delta_y);
        }
        _ => return false,
    }
    true
}

/// Focus a text field the way a tap does, then place the
/// cursor at the tracked selection (end of text first time) —
/// the centre tap alone would leave it mid-text.
fn focus_text_field(
    window: &slint::Window,
    element: &ElementHandle,
    node: &BridgeNode,
    text_state: &mut HashMap<String, TextFieldState>,
) {
    dispatch_centre_tap(window, element);
    for field in text_state.values_mut() {
        field.focused = false;
    }
    let (anchor, cursor) =
        text_state
            .get(&node.label)
            .map_or((node.value.len(), node.value.len()), |field| {
                (
                    field.anchor.min(node.value.len()),
                    field.cursor.min(node.value.len()),
                )
            });
    if !node.password {
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        element.set_accessible_selection_offsets(anchor as i32, cursor as i32);
    }
    text_state.insert(
        node.label.clone(),
        TextFieldState {
            anchor,
            cursor,
            value_len: node.value.len(),
            focused: true,
        },
    );
}

/// Apply a selection to the element and record it.
fn set_selection(
    element: &ElementHandle,
    node: &BridgeNode,
    anchor: usize,
    cursor: usize,
    text_state: &mut HashMap<String, TextFieldState>,
) {
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    element.set_accessible_selection_offsets(anchor as i32, cursor as i32);
    let focused = text_state
        .get(&node.label)
        .is_some_and(|field| field.focused);
    text_state.insert(
        node.label.clone(),
        TextFieldState {
            anchor,
            cursor,
            value_len: node.value.len(),
            focused,
        },
    );
}

/// Install the TalkBack bridge on the running window (Android
/// only; a no-op elsewhere, where AccessKit already serves the
/// tree). Starts the 300 ms snapshot timer; the timer does
/// nothing while no accessibility service is enabled, so the
/// bridge costs nothing for sighted users.
pub fn install(component: &impl ComponentHandle) {
    #[cfg(target_os = "android")]
    android_bridge::install(component);
    #[cfg(not(target_os = "android"))]
    let _ = component;
}

#[cfg(target_os = "android")]
mod android_bridge {
    use super::{
        BridgeNode, CollectedSnapshot, TextFieldState, apply_action, collect_snapshot,
        drain_actions, live_announcements, overlay_text_state, queue_action, snapshot_json,
    };
    use slint::ComponentHandle;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::rc::Rc;
    use std::time::Duration;

    /// Snapshot poll interval while TalkBack is enabled. Slint's
    /// Android backend exposes no repaint/accessibility hook, so
    /// polling is the honest mechanism; 300 ms keeps focus bounds
    /// fresh without walking the tree every frame.
    const POLL_INTERVAL: Duration = Duration::from_millis(300);

    pub fn install(component: &impl ComponentHandle) {
        register_native();
        if !call_java_bool(true) {
            eprintln!("aether: TalkBack bridge view install failed; continuing without it");
            return;
        }
        let weak = component.as_weak();
        let state: Rc<RefCell<BridgeState>> = Rc::new(RefCell::new(BridgeState::default()));
        // The timer must outlive this call: leak it into the
        // event loop's lifetime, like the app's other
        // process-lifetime timers. One bridge per process.
        let timer = Box::leak(Box::new(slint::Timer::default()));
        timer.start(slint::TimerMode::Repeated, POLL_INTERVAL, move || {
            let Some(component) = weak.upgrade() else {
                return;
            };
            tick(&component, &state);
        });
    }

    #[derive(Default)]
    struct BridgeState {
        handles: Vec<i_slint_backend_testing::ElementHandle>,
        /// Scroll-container handles parallel to `handles`.
        scroll_handles: Vec<Option<i_slint_backend_testing::ElementHandle>>,
        /// Nodes Java is currently serving (actions resolve
        /// against these, not the next snapshot).
        nodes: Vec<BridgeNode>,
        /// Bridge-tracked text-field focus/selection by label.
        text_state: HashMap<String, TextFieldState>,
        last_json: String,
        live_texts: HashMap<String, String>,
        was_enabled: bool,
        ticks_since_push: u32,
    }

    fn tick(component: &impl ComponentHandle, state: &Rc<RefCell<BridgeState>>) {
        let enabled = call_java_bool(false);
        let mut state = state.borrow_mut();
        if !enabled {
            if state.was_enabled {
                // TalkBack turned off: clear the tree so no stale
                // labels linger for the next service.
                push_json("[]");
                state.handles.clear();
                state.scroll_handles.clear();
                state.nodes.clear();
                state.text_state.clear();
                state.last_json.clear();
                state.live_texts.clear();
                state.was_enabled = false;
            }
            return;
        }
        state.was_enabled = true;

        // Actions first, against the handles/nodes Java was
        // serving, then a fresh snapshot so the result (focus,
        // cursor, value) is announced.
        let window = component.window();
        // Split the borrow: actions read handles/nodes and
        // write text_state.
        let BridgeState {
            handles,
            scroll_handles,
            nodes: served_nodes,
            text_state,
            ..
        } = &mut *state;
        for queued in drain_actions() {
            if !apply_action(
                window,
                handles,
                scroll_handles,
                served_nodes,
                &queued,
                text_state,
            ) {
                eprintln!(
                    "aether: TalkBack action {} for stale node {} dropped",
                    queued.action, queued.node_id
                );
            }
        }

        let CollectedSnapshot {
            mut nodes,
            handles,
            scroll_handles,
            live,
        } = collect_snapshot(component);
        overlay_text_state(&mut nodes, &mut state.text_state);
        let announcements = live_announcements(&state.live_texts, &live);
        state.live_texts = live
            .into_iter()
            .map(|region| (region.key, region.text))
            .collect();
        // Compare/persist the announcement-free form: forcing a
        // re-push (below) must not repeat announcements.
        let json = snapshot_json(&nodes, &[]);
        state.handles = handles;
        state.scroll_handles = scroll_handles;
        state.nodes = nodes.clone();
        state.ticks_since_push += 1;
        // Force a re-push every ~3 s even when unchanged: the
        // Java view install is posted asynchronously, so an
        // early push can land before the view exists and be
        // dropped; the periodic push (and install retry) is
        // what guarantees the tree eventually appears.
        let force = state.ticks_since_push >= 10;
        if force {
            let _ = call_java_bool(true);
        }
        if json != state.last_json || !announcements.is_empty() || force {
            push_json(&snapshot_json(&nodes, &announcements));
            state.last_json = json;
            state.ticks_since_push = 0;
        }
    }

    /// Call `TalkBackBridgeView.install(Activity)` when
    /// `install` is true, else
    /// `TalkBackBridgeView.isAccessibilityEnabled(Activity)`.
    /// Both take the activity and return boolean. The view
    /// install mutates the hierarchy, so it is posted to the
    /// Java UI thread and its result is not waited on — the
    /// first snapshot push simply no-ops until the view exists,
    /// and the poll retries every tick through `update`. This
    /// function therefore returns true once the post succeeded.
    fn call_java_bool(install: bool) -> bool {
        let Some(app) = crate::android::android_app() else {
            return false;
        };
        if install {
            app.run_on_java_main_thread(Box::new(move || {
                let _ = call_java_bool_on_thread(true);
            }));
            return true;
        }
        call_java_bool_on_thread(false)
    }

    fn call_java_bool_on_thread(install: bool) -> bool {
        let Some(app) = crate::android::android_app() else {
            return false;
        };
        let Some(vm) = crate::android::java_vm(&app) else {
            return false;
        };
        let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
        let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: `activity_raw` is the live activity
            // reference, borrowed for this JNI frame only.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = env.find_class(jni::jni_str!("org/aether/TalkBackBridgeView"))?;
            let result = if install {
                env.call_static_method(
                    class,
                    jni::jni_str!("install"),
                    jni::jni_sig!("(Landroid/app/Activity;)Z"),
                    &[jni::objects::JValue::Object(activity.as_ref())],
                )?
            } else {
                env.call_static_method(
                    class,
                    jni::jni_str!("isAccessibilityEnabled"),
                    jni::jni_sig!("(Landroid/app/Activity;)Z"),
                    &[jni::objects::JValue::Object(activity.as_ref())],
                )?
            };
            result.z()
        });
        outcome.unwrap_or(false)
    }

    /// Push a snapshot JSON string to the Java virtual hierarchy.
    /// View mutation must happen on the Java UI thread.
    fn push_json(json: &str) {
        let Some(app) = crate::android::android_app() else {
            return;
        };
        let json = json.to_string();
        app.run_on_java_main_thread(Box::new(move || {
            let Some(app) = crate::android::android_app() else {
                return;
            };
            let Some(vm) = crate::android::java_vm(&app) else {
                return;
            };
            let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
                let class = env.find_class(jni::jni_str!("org/aether/TalkBackBridgeView"))?;
                let argument = env.new_string(&json)?;
                env.call_static_method(
                    class,
                    jni::jni_str!("update"),
                    jni::jni_sig!("(Ljava/lang/String;)V"),
                    &[jni::objects::JValue::Object(argument.as_ref())],
                )?
                .v()?;
                Ok(())
            });
            if let Err(error) = outcome {
                eprintln!("aether: TalkBack snapshot push failed: {error}");
            }
        }));
    }

    /// Register `TalkBackBridgeView.nativeAction` (same
    /// RegisterNatives pattern as the push natives; name-based
    /// JNI lookup is not reliable for a library loaded by
    /// NativeActivity). Once per process.
    fn register_native() {
        static REGISTERED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        if REGISTERED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let Some(app) = crate::android::android_app() else {
            return;
        };
        let Some(vm) = crate::android::java_vm(&app) else {
            return;
        };
        let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
            let class = env.find_class(jni::jni_str!("org/aether/TalkBackBridgeView"))?;
            // Safety: the function matches the declared Java
            // signature
            // `nativeAction(int, int, String, int, int, int,
            // boolean)` exactly.
            let methods = [unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeAction"),
                    jni::jni_str!("(IILjava/lang/String;IIIZ)V"),
                    native_action as *mut std::ffi::c_void,
                )
            }];
            // Safety: registered on the class that declares it.
            unsafe {
                env.register_native_methods(class, &methods)?;
            }
            Ok(())
        });
        if let Err(error) = outcome {
            eprintln!("aether: TalkBack native registration failed: {error}");
        }
    }

    /// Native callback for `TalkBackBridgeView.nativeAction`.
    /// Runs on the Android UI thread; only queues — Slint is
    /// touched later, on its own event-loop thread, by the
    /// bridge timer. Must never panic across JNI: `with_env`
    /// catches panics and errors are logged, not thrown.
    #[expect(clippy::too_many_arguments)]
    extern "system" fn native_action(
        mut env: jni::EnvUnowned<'_>,
        _class: jni::objects::JClass<'_>,
        node_id: i32,
        action: i32,
        argument: jni::objects::JString<'_>,
        selection_start: i32,
        selection_end: i32,
        granularity: i32,
        extend_selection: jni::sys::jboolean,
    ) {
        env.with_env(|env| -> jni::errors::Result<()> {
            let text = if argument.as_raw().is_null() {
                None
            } else {
                argument.try_to_string(env).ok()
            };
            #[allow(clippy::cast_sign_loss)]
            queue_action(
                node_id,
                action as u32,
                text,
                selection_start,
                selection_end,
                granularity,
                extend_selection != 0,
            );
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(label: &str) -> BridgeNode {
        BridgeNode {
            id: 1,
            l: 0,
            t: 0,
            r: 100,
            b: 48,
            cls: "android.widget.Button",
            label: label.to_string(),
            value: String::new(),
            click: true,
            checkable: false,
            checked: false,
            selected: false,
            enabled: true,
            password: false,
            editable: false,
            hint: String::new(),
            focused: false,
            sel_start: None,
            sel_end: None,
            actions: ACTION_DEFAULT,
            scrollable: false,
            scroll_horizontal: false,
            range_min: None,
            range_max: None,
            range_current: None,
        }
    }

    #[test]
    fn role_mapping_gives_talkback_class_names() {
        assert_eq!(
            android_class_name(AccessibleRole::Button),
            "android.widget.Button"
        );
        assert_eq!(
            android_class_name(AccessibleRole::Switch),
            "android.widget.Switch"
        );
        assert_eq!(
            android_class_name(AccessibleRole::TextInput),
            "android.widget.EditText"
        );
        assert!(role_is_activatable(AccessibleRole::Tab));
        assert!(!role_is_activatable(AccessibleRole::Text));
        assert!(!role_is_activatable(AccessibleRole::Image));
    }

    #[test]
    fn bounds_clip_to_window_and_drop_offscreen() {
        // Fully visible at scale 2.
        assert_eq!(
            physical_bounds(10.0, 20.0, 50.0, 24.0, 2.0, 360.0, 640.0),
            Some((20, 40, 120, 88))
        );
        // Partially scrolled off the top: visible part kept.
        assert_eq!(
            physical_bounds(0.0, -30.0, 360.0, 72.0, 2.0, 360.0, 640.0),
            Some((0, 0, 720, 84))
        );
        // Fully off-window, zero-size and NaN drop out.
        assert_eq!(
            physical_bounds(0.0, 700.0, 360.0, 72.0, 2.0, 360.0, 640.0),
            None
        );
        assert_eq!(
            physical_bounds(0.0, 0.0, 0.0, 48.0, 2.0, 360.0, 640.0),
            None
        );
        assert_eq!(
            physical_bounds(f32::NAN, 0.0, 10.0, 10.0, 2.0, 360.0, 640.0),
            None
        );
    }

    #[test]
    fn scroll_target_is_innermost_containing_container() {
        // A vertical page, a horizontal strip inside it, and a
        // sheet list over both, in tree (depth-first) order.
        let containers = [(0, 0, 720, 1600), (0, 200, 720, 280), (0, 800, 720, 1600)];
        // Page row: only the page contains it.
        assert_eq!(scroll_target_for(360, 500, &containers), Some(0));
        // Strip tab: the strip is visited after the page.
        assert_eq!(scroll_target_for(360, 240, &containers), Some(1));
        // Sheet row: the sheet wins over the page behind it.
        assert_eq!(scroll_target_for(360, 1000, &containers), Some(2));
        // Outside every container (bottom navigation).
        assert_eq!(scroll_target_for(360, 1700, &containers), None);
        // Edges: right/bottom are exclusive.
        assert_eq!(scroll_target_for(720, 500, &containers), None);
    }

    #[test]
    fn scroll_delta_pages_along_container_axis() {
        // Forward reveals content below/right: negative wheel
        // delta, 80% of the page so rows overlap.
        assert_eq!(scroll_delta(false, true, 360.0, 800.0), (0.0, -640.0));
        assert_eq!(scroll_delta(false, false, 360.0, 800.0), (0.0, 640.0));
        assert_eq!(scroll_delta(true, true, 360.0, 40.0), (-288.0, 0.0));
        assert_eq!(scroll_delta(true, false, 360.0, 40.0), (288.0, 0.0));
    }

    #[test]
    fn live_regions_announce_on_change_not_on_appear() {
        let previous: HashMap<String, String> =
            [("typing".to_string(), "typing…".to_string())].into();
        let live = vec![
            LiveRegion {
                key: "typing".to_string(),
                text: "typing…".to_string(),
                assertive: false,
            },
            LiveRegion {
                key: "status".to_string(),
                text: "Connected".to_string(),
                assertive: false,
            },
            LiveRegion {
                key: "sos".to_string(),
                text: "SOS from Rahim".to_string(),
                assertive: true,
            },
        ];
        // Unchanged polite: silent. New polite: baseline only.
        // New assertive: announced immediately.
        assert_eq!(
            live_announcements(&previous, &live),
            vec![("SOS from Rahim".to_string(), true)]
        );
        let changed = vec![LiveRegion {
            key: "typing".to_string(),
            text: "recording a voice note…".to_string(),
            assertive: false,
        }];
        assert_eq!(
            live_announcements(&previous, &changed),
            vec![("recording a voice note…".to_string(), false)]
        );
    }

    #[test]
    fn snapshot_json_matches_java_wire_format() {
        let json = snapshot_json(&[node("Chats")], &[("SOS from Rahim".to_string(), true)]);
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        let entries = parsed.as_array().expect("array");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["cls"], "android.widget.Button");
        assert_eq!(entries[0]["label"], "Chats");
        assert_eq!(entries[0]["actions"], ACTION_DEFAULT);
        // Empty value / false flags are omitted, not sent.
        assert!(entries[0].get("value").is_none());
        assert!(entries[0].get("checked").is_none());
        assert_eq!(entries[1]["announce"], "SOS from Rahim");
        assert_eq!(entries[1]["assertive"], true);
        // Scrollable nodes carry the flag and both scroll bits;
        // plain nodes omit the flag entirely.
        assert!(entries[0].get("scrollable").is_none());
        let mut row = node("Rahim");
        row.scrollable = true;
        row.actions |= ACTION_SCROLL_FORWARD | ACTION_SCROLL_BACKWARD;
        let json = snapshot_json(&[row], &[]);
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(parsed[0]["scrollable"], true);
        assert_eq!(
            parsed[0]["actions"],
            ACTION_DEFAULT | ACTION_SCROLL_FORWARD | ACTION_SCROLL_BACKWARD
        );
        assert!(parsed[0].get("scrollHorizontal").is_none());
    }

    #[test]
    fn action_queue_round_trips_and_bounds() {
        let _ = drain_actions();
        queue_action(3, ACTION_DEFAULT, None, -1, -1, 0, false);
        queue_action(
            4,
            ACTION_MOVE_GRANULARITY,
            None,
            -1,
            -1,
            -GRANULARITY_WORD,
            true,
        );
        let drained = drain_actions();
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].node_id, 3);
        assert_eq!(drained[1].granularity, -GRANULARITY_WORD);
        assert!(drained[1].extend_selection);
        assert!(drain_actions().is_empty());
    }

    #[test]
    fn utf16_offsets_convert_for_bengali_and_emoji() {
        // "ক" is 3 UTF-8 bytes / 1 UTF-16 unit; "😀" is
        // 4 bytes / 2 units (surrogate pair).
        let text = "aক😀b";
        assert_eq!(utf16_to_byte_offset(text, 0), 0);
        assert_eq!(utf16_to_byte_offset(text, 1), 1);
        assert_eq!(utf16_to_byte_offset(text, 2), 4);
        // Inside the surrogate pair rounds down to its start.
        assert_eq!(utf16_to_byte_offset(text, 3), 4);
        assert_eq!(utf16_to_byte_offset(text, 4), 8);
        assert_eq!(utf16_to_byte_offset(text, 99), text.len());
        assert_eq!(utf16_to_byte_offset(text, -1), 0);
        assert_eq!(byte_to_utf16_offset(text, 4), 2);
        assert_eq!(byte_to_utf16_offset(text, 8), 4);
        assert_eq!(byte_to_utf16_offset(text, text.len()), 5);
    }

    #[test]
    fn granularity_moves_by_grapheme_word_and_line() {
        // ক্ষ = ক + hasant + ষ: one grapheme cluster.
        let text = "ক্ষ ভালো\nnext line";
        let after_cluster = "ক্ষ".len();
        assert_eq!(
            move_cursor(text, 0, GRANULARITY_CHARACTER, true),
            after_cluster
        );
        assert_eq!(
            move_cursor(text, after_cluster, GRANULARITY_CHARACTER, false),
            0
        );
        // Word forward lands at the end of the next word.
        let word_end = move_cursor(text, 0, GRANULARITY_WORD, true);
        assert_eq!(&text[..word_end], "ক্ষ");
        let second_end = move_cursor(text, word_end, GRANULARITY_WORD, true);
        assert_eq!(&text[..second_end], "ক্ষ ভালো");
        // Word backward from the end lands at its start.
        let back = move_cursor(text, text.len(), GRANULARITY_WORD, false);
        assert_eq!(&text[back..], "line");
        // Line forward stops at the newline; page goes to ends.
        assert_eq!(move_cursor(text, 0, GRANULARITY_LINE, true), "ক্ষ ভালো".len());
        assert_eq!(move_cursor(text, 3, GRANULARITY_PAGE, true), text.len());
        assert_eq!(move_cursor(text, 3, GRANULARITY_PAGE, false), 0);
        // ZWJ family emoji is one character step.
        let family = "👨‍👩‍👧x";
        assert_eq!(
            move_cursor(family, 0, GRANULARITY_CHARACTER, true),
            family.len() - 1
        );
    }

    #[test]
    fn overlay_reports_focus_selection_and_follows_typing() {
        let mut field = node("Message");
        field.editable = true;
        field.cls = "android.widget.EditText";
        field.value = "হ্যালো".to_string();
        let mut state: HashMap<String, TextFieldState> = [(
            "Message".to_string(),
            TextFieldState {
                anchor: field.value.len(),
                cursor: field.value.len(),
                value_len: field.value.len(),
                focused: true,
            },
        )]
        .into();
        let mut nodes = vec![field.clone()];
        overlay_text_state(&mut nodes, &mut state);
        assert!(nodes[0].focused);
        assert_eq!(nodes[0].sel_start, nodes[0].sel_end);
        assert_eq!(
            nodes[0].sel_end,
            Some(byte_to_utf16_offset(&field.value, field.value.len()))
        );
        // IME typing appends: cursor at the old end follows.
        nodes[0].value = "হ্যালো!".to_string();
        overlay_text_state(&mut nodes, &mut state);
        assert_eq!(
            nodes[0].sel_end,
            Some(byte_to_utf16_offset("হ্যালো!", "হ্যালো!".len()))
        );
        // Password fields never report a selection.
        let mut password = node("Passphrase");
        password.editable = true;
        password.password = true;
        state.insert(
            "Passphrase".to_string(),
            TextFieldState {
                anchor: 0,
                cursor: 0,
                value_len: 0,
                focused: true,
            },
        );
        let mut nodes = vec![password];
        overlay_text_state(&mut nodes, &mut state);
        assert!(nodes[0].focused);
        assert_eq!(nodes[0].sel_start, None);
        assert_eq!(nodes[0].sel_end, None);
    }
}

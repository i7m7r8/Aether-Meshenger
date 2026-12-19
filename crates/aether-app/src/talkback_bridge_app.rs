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
//! Honest limits of this slice (see
//! `docs/audit/talkback-bridge.md`): the hierarchy is flat (no
//! container nesting), polling is 300 ms while an accessibility
//! service is enabled (no repaint hook exists in the Android
//! backend), scroll containers expose no scroll actions of their
//! own (TalkBack swipe still walks every materialised row), and
//! text fields expose set-text but not cursor/selection actions.
//! Password fields are marked `accessible-id: "aether-password"`
//! in the UI; their value is never put in the snapshot.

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
    /// Supported `ACTION_*` bits.
    pub actions: u32,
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
    /// Live regions present in this snapshot.
    pub live: Vec<LiveRegion>,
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

    component.root_element().visit_descendants(|element| {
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
            actions |= ACTION_SET_VALUE;
        }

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
            click: activatable,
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
            actions,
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

    CollectedSnapshot {
        nodes,
        handles,
        live,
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
}

static ACTION_QUEUE: Mutex<Vec<QueuedAction>> = Mutex::new(Vec::new());

/// Queue an action from the Java side. Called from the Android
/// UI thread through JNI; only touches the queue.
pub fn queue_action(node_id: i32, action: u32, argument: Option<String>) {
    if let Ok(mut queue) = ACTION_QUEUE.lock() {
        // Bound the queue: a misbehaving accessibility service
        // must not grow it without limit between timer drains.
        if queue.len() < 64 {
            queue.push(QueuedAction {
                node_id,
                action,
                argument,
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

/// Invoke one queued action against the snapshot handles.
/// Returns false when the node id is stale or the action is
/// unknown — the caller logs and moves on.
pub fn apply_action(handles: &[ElementHandle], queued: &QueuedAction) -> bool {
    let index = usize::try_from(queued.node_id - 1).unwrap_or(usize::MAX);
    let Some(element) = handles.get(index) else {
        return false;
    };
    if !element.is_valid() {
        return false;
    }
    match queued.action {
        ACTION_DEFAULT => element.invoke_accessible_default_action(),
        ACTION_INCREMENT => element.invoke_accessible_increment_action(),
        ACTION_DECREMENT => element.invoke_accessible_decrement_action(),
        ACTION_EXPAND => element.invoke_accessible_expand_action(),
        ACTION_SET_VALUE => {
            element.set_accessible_value(queued.argument.clone().unwrap_or_default());
        }
        _ => return false,
    }
    true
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
        CollectedSnapshot, apply_action, collect_snapshot, drain_actions, live_announcements,
        queue_action, snapshot_json,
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
                state.last_json.clear();
                state.live_texts.clear();
                state.was_enabled = false;
            }
            return;
        }
        state.was_enabled = true;

        // Actions first, against the handles Java was serving,
        // then a fresh snapshot so the result is announced.
        for queued in drain_actions() {
            if !apply_action(&state.handles, &queued) {
                eprintln!(
                    "aether: TalkBack action {} for stale node {} dropped",
                    queued.action, queued.node_id
                );
            }
        }

        let CollectedSnapshot {
            nodes,
            handles,
            live,
        } = collect_snapshot(component);
        let announcements = live_announcements(&state.live_texts, &live);
        state.live_texts = live
            .into_iter()
            .map(|region| (region.key, region.text))
            .collect();
        // Compare/persist the announcement-free form: forcing a
        // re-push (below) must not repeat announcements.
        let json = snapshot_json(&nodes, &[]);
        state.handles = handles;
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
            // signature `nativeAction(int, int, String)` exactly.
            let methods = [unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeAction"),
                    jni::jni_str!("(IILjava/lang/String;)V"),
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
    extern "system" fn native_action(
        mut env: jni::EnvUnowned<'_>,
        _class: jni::objects::JClass<'_>,
        node_id: i32,
        action: i32,
        argument: jni::objects::JString<'_>,
    ) {
        env.with_env(|env| -> jni::errors::Result<()> {
            let text = if argument.as_raw().is_null() {
                None
            } else {
                argument.try_to_string(env).ok()
            };
            #[allow(clippy::cast_sign_loss)]
            queue_action(node_id, action as u32, text);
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
            actions: ACTION_DEFAULT,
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
    }

    #[test]
    fn action_queue_round_trips_and_bounds() {
        let _ = drain_actions();
        queue_action(3, ACTION_DEFAULT, None);
        queue_action(4, ACTION_SET_VALUE, Some("hello".to_string()));
        let drained = drain_actions();
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].node_id, 3);
        assert_eq!(drained[1].argument.as_deref(), Some("hello"));
        assert!(drain_actions().is_empty());
        // Stale node ids never resolve.
        assert!(!apply_action(&[], &drained[0]));
    }
}

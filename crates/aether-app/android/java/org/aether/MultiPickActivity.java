package org.aether;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ContentResolver;
import android.content.Intent;
import android.content.pm.ResolveInfo;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.webkit.MimeTypeMap;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Transparent activity that runs the system document picker
 * with {@code EXTRA_ALLOW_MULTIPLE}, so an album pick on
 * Android selects many files in one visit instead of one
 * tap per file (the robius-file-picker backend behind the
 * single-file picks has no multi-select).
 *
 * Started from Rust ({@code pick_multiple_files_blocking} in
 * crates/aether-app/src/android.rs) via the static
 * {@link #request(Activity)}. The result is left in statics
 * for Rust to poll, matching the NativeActivity shape (no
 * onActivityResult forwarding to Rust):
 * {@link #request(Activity, boolean)} returns the pick's
 * generation, and every poll/take/cancel is scoped to it:
 * {@link #pollState(long)} is 0 = pending, 1 = done (paths
 * in {@link #takePathsJoined(long)}), 2 = user cancelled,
 * 3 = error (message in {@link #takeError(long)}), and
 * 4 = superseded (a newer pick replaced this generation;
 * its result can never land in the newer pick, and a
 * stale cancel/take can never kill or steal the newer
 * pick).
 *
 * Picked {@code content://} URIs are stream-copied (64 KiB
 * blocks, count and size unlimited) into a fresh directory
 * under the app cache dir, keeping a sanitised display
 * name so the send path can still derive kind/MIME from
 * the extension. Rust owns those temp copies and deletes
 * them once staging has copied them again; a failed copy
 * deletes every partial file and reports the error instead
 * of silently dropping items from the album. No storage
 * permission is needed: SAF grants read access to exactly
 * the URIs the user picked.
 */
public class MultiPickActivity extends Activity {
    public static final int STATE_PENDING = 0;
    public static final int STATE_DONE = 1;
    public static final int STATE_CANCELLED = 2;
    public static final int STATE_ERROR = 3;
    /** This generation was replaced by a newer pick. */
    public static final int STATE_SUPERSEDED = 4;

    /**
     * {@link #request(Activity, boolean)} returns the new
     * pick's generation (&gt; 0) when it starts one, or this
     * when a pick is genuinely in flight (system picker
     * open or copying): the caller must not stack a second
     * picker.
     */
    public static final long START_ALREADY_OPEN = -1;

    // Lifecycle phase of the in-flight pick, distinct from
    // the result state Rust polls: it is what lets a later
    // request tell a genuinely open picker (never reclaim)
    // from a dead one whose Rust poller vanished without
    // taking the result (reclaim, or ACTIVE stays set and
    // every later tap fails with "could not open the file
    // picker" until the process dies — the reported bug).
    private static final int PHASE_IDLE = 0;
    private static final int PHASE_WAITING_CREATE = 1;
    private static final int PHASE_PICKER_OPEN = 2;
    private static final int PHASE_COPYING = 3;
    private static final int PHASE_TERMINAL = 4;

    private static final int REQUEST_PICK = 0x6d70;
    private static final AtomicBoolean ACTIVE = new AtomicBoolean(false);
    private static volatile int state = STATE_PENDING;
    private static volatile int phase = PHASE_IDLE;
    private static volatile String pathsJoined = "";
    private static volatile String error = "";
    private static volatile long requestStartedMillis;
    private static volatile long terminalMillis;
    // Phase start + last copy progress: lets Rust bound
    // no-progress phases (create never lands, provider copy
    // stalls in read()) without bounding how long the user
    // legitimately browses the picker.
    private static volatile long phaseStartedMillis;
    private static volatile long lastProgressMillis;
    private static final long COPY_STALL_MILLIS = 120_000;
    private static final long PICKER_OPEN_MAX_MILLIS = 30 * 60_000L;
    // Rust polls every 100 ms, so a terminal result nobody
    // took for this long has no poller left: reclaim it.
    private static final long TERMINAL_STALE_MILLIS = 3_000;
    // A picker that answers RESULT_CANCELED this fast never
    // rendered (broken OEM photo picker / invalid extras);
    // a human cannot read and dismiss it in this window.
    // Fall through to the next candidate instead of
    // reporting a cancel the user never made.
    private static final long INSTANT_CANCEL_MILLIS = 600;
    // Live instance (recreated on rotation): copy completion
    // must finish the current instance, not a destroyed one,
    // or a transparent blank activity stays on screen.
    private static volatile WeakReference<MultiPickActivity> current =
            new WeakReference<>(null);
    private static volatile long createdGeneration = -1;
    private static final long CREATE_TIMEOUT_MILLIS = 10_000;
    // Bumped per request (and when a finishing activity
    // cancels a copy still in flight): a stale copy thread
    // from a cancelled pick must never publish its result
    // into the next pick, or the wrong files would send.
    private static final AtomicLong GENERATION = new AtomicLong(0);

    private boolean launched;
    private volatile long pickGeneration;
    // Per-instance mode (rides the intent): a stale
    // activity from a superseded pick must never act on
    // the newer pick's mode. Camera mode delegates
    // ACTION_IMAGE_CAPTURE to the system camera app,
    // writing full-size JPEG into
    // filesDir/camera-capture/<uuid>/ via AetherFileProvider
    // write grant; the result path publishes like a pick.
    private boolean galleryMode;
    private boolean cameraMode;
    private volatile String capturePath = "";
    private volatile Uri captureUri;
    // Fallback candidates for this instance, in order, and
    // the one currently launched (see launchPicker).
    private List<Intent> candidates;
    private int candidateIndex;
    private long candidateLaunchedMillis;

    /**
     * Open the multi-select picker. Call from any thread.
     * Returns the new pick's generation (&gt; 0), or
     * {@link #START_ALREADY_OPEN} when a pick is genuinely
     * in flight (the caller reports that instead of
     * stacking pickers). A dead pick — terminal result
     * never taken, or the activity never created — is
     * reclaimed and replaced instead of refusing every
     * later tap for the life of the process.
     */
    public static long request(Activity activity, boolean gallery) {
        return requestMode(activity, gallery, false);
    }

    /** Open the system camera to take one photo. Same
     *  generation / poll states as {@link #request}. */
    public static long requestCamera(Activity activity) {
        return requestMode(activity, false, true);
    }

    private static synchronized long requestMode(
            Activity activity, boolean gallery, boolean camera) {
        long now = System.currentTimeMillis();
        if (ACTIVE.get() && !isStale(now)) {
            return START_ALREADY_OPEN;
        }
        ACTIVE.set(true);
        state = STATE_PENDING;
        phase = PHASE_WAITING_CREATE;
        pathsJoined = "";
        error = "";
        requestStartedMillis = now;
        phaseStartedMillis = now;
        lastProgressMillis = now;
        terminalMillis = 0;
        long generation = GENERATION.incrementAndGet();
        // Reclaiming a dead pick: finish its host activity
        // so a stale picker/camera result cannot stack over
        // (or publish into) this pick. Its generation is
        // already superseded, so every late callback from
        // it is discarded by the generation checks below.
        MultiPickActivity stale = current.get();
        if (stale != null && stale.pickGeneration != generation) {
            stale.runOnUiThread(stale::finish);
        }
        // Rust calls this from a worker thread; starting an
        // activity must happen on the UI thread. The
        // generation rides the intent so a launch that
        // lands late (after the create timeout, or after a
        // reclaim) recognises itself as stale and finishes
        // instead of opening a picker nobody polls.
        activity.runOnUiThread(() -> {
            if (generation != GENERATION.get() || !ACTIVE.get()) {
                return;
            }
            if (activity.isFinishing() || activity.isDestroyed()) {
                fail("could not open the file picker: app is closing", generation);
                return;
            }
            try {
                Intent intent = new Intent(activity, MultiPickActivity.class);
                intent.putExtra("generation", generation);
                intent.putExtra("gallery", gallery);
                intent.putExtra("camera", camera);
                activity.startActivity(intent);
            } catch (RuntimeException e) {
                fail("could not open the file picker: " + e.getMessage(), generation);
            }
        });
        // Background-activity-start restrictions can silently
        // drop the launch: never leave Rust polling (and
        // ACTIVE stuck) forever if onCreate never runs.
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            synchronized (MultiPickActivity.class) {
                if (ACTIVE.get() && state == STATE_PENDING
                        && phase == PHASE_WAITING_CREATE
                        && generation == GENERATION.get()
                        && createdGeneration != generation) {
                    // Invalidate the dropped launch first: if
                    // it still lands, onCreate sees the
                    // generation mismatch and finishes.
                    error = "could not open the file picker";
                    state = STATE_ERROR;
                    phase = PHASE_TERMINAL;
                    terminalMillis = System.currentTimeMillis();
                    GENERATION.incrementAndGet();
                }
            }
        }, CREATE_TIMEOUT_MILLIS);
        return generation;
    }

    /**
     * True when the in-flight pick is dead and may be
     * reclaimed: its result was never taken, or its
     * activity never created. A picker the user is looking
     * at, and a copy in flight, are never stale — both may
     * legitimately take as long as they take.
     */
    private static boolean isStale(long now) {
        if (phase == PHASE_TERMINAL) {
            return now - terminalMillis > TERMINAL_STALE_MILLIS;
        }
        if (phase == PHASE_WAITING_CREATE) {
            return now - requestStartedMillis > CREATE_TIMEOUT_MILLIS;
        }
        if (phase == PHASE_COPYING) {
            // Provider read() stalled: no chunk copied for
            // COPY_STALL_MILLIS. Reclaiming bumps the
            // generation in request(), so the wedged copy
            // thread can never publish into the next pick.
            return now - lastProgressMillis > COPY_STALL_MILLIS;
        }
        if (phase == PHASE_PICKER_OPEN) {
            // Lost-result guard only: far beyond any real
            // browsing session, so a result the system
            // never delivers cannot wedge picks forever.
            return now - phaseStartedMillis > PICKER_OPEN_MAX_MILLIS;
        }
        return false;
    }

    /**
     * State of {@code generation}; terminal states stay
     * until taken. A superseded generation reports
     * {@link #STATE_SUPERSEDED} instead of the newer
     * pick's state, so a stale poller can neither wait on
     * nor consume a pick it does not own.
     */
    public static synchronized int pollState(long generation) {
        if (!ACTIVE.get()) {
            return STATE_SUPERSEDED;
        }
        if (generation == GENERATION.get()) {
            return state;
        }
        // Predecessor terminal: onDestroy (cancel) and the
        // create timeout (error) bump the generation past
        // the owning poller to invalidate late callbacks,
        // while leaving the terminal result for that poller
        // to take. Report it instead of SUPERSEDED, or the
        // error/cancel is never taken and ACTIVE stays set
        // until the stale reclaim — every pick in between
        // refused as already open. A newer pick has moved
        // the generation/state on, so this cannot leak its
        // state to a stale poller.
        if (generation == GENERATION.get() - 1
                && phase == PHASE_TERMINAL
                && state != STATE_PENDING) {
            return state;
        }
        return STATE_SUPERSEDED;
    }

    /**
     * Lifecycle phase of {@code generation} (see PHASE_*
     * constants), or -1 when superseded.
     */
    public static synchronized int pollPhase(long generation) {
        if (generation != GENERATION.get() || !ACTIVE.get()) {
            return -1;
        }
        return phase;
    }

    /**
     * Milliseconds since {@code generation}'s phase last
     * made progress: copy heartbeat while copying, phase
     * age otherwise. Rust bounds each phase on this. A
     * superseded generation reports 0 (its poller learns
     * the truth from {@link #pollState(long)}).
     */
    public static synchronized long pollStallMillis(long generation) {
        if (generation != GENERATION.get() || !ACTIVE.get()) {
            return 0;
        }
        long since = phase == PHASE_COPYING ? lastProgressMillis : phaseStartedMillis;
        return Math.max(0, System.currentTimeMillis() - since);
    }

    /**
     * Abort {@code generation} from Rust (stall timeout):
     * bump the generation so a late launch/copy result is
     * discarded, clear ACTIVE so the next pick opens, and
     * finish the host activity so the system picker/camera
     * does not linger over the next pick. A cancel naming
     * a superseded generation is a no-op — it must never
     * kill the newer pick that replaced it (the old
     * unscoped cancel could, leaving that pick's poller
     * waiting on an idle phase forever). Returns whether
     * this call cancelled the pick.
     */
    public static boolean cancelPick(long generation) {
        MultiPickActivity activity;
        synchronized (MultiPickActivity.class) {
            if (generation != GENERATION.get() || !ACTIVE.get()) {
                return false;
            }
            GENERATION.incrementAndGet();
            state = STATE_PENDING;
            phase = PHASE_IDLE;
            pathsJoined = "";
            error = "";
            ACTIVE.set(false);
            activity = current.get();
        }
        // Outside the lock: file IO + finish. Both are
        // scoped to this generation's own instance, so a
        // newer pick starting meanwhile is untouched.
        if (activity != null && activity.pickGeneration == generation) {
            activity.deleteCaptureFile();
            activity.runOnUiThread(activity::finish);
        }
        return true;
    }

    /**
     * Atomically enter {@code nextPhase} for
     * {@code generation}; false when superseded/cancelled,
     * so a stale activity can never overwrite the newer
     * pick's phase/stall accounting.
     */
    private static synchronized boolean beginPhase(int nextPhase, long generation) {
        if (generation != GENERATION.get() || !ACTIVE.get()) {
            return false;
        }
        phase = nextPhase;
        phaseStartedMillis = System.currentTimeMillis();
        lastProgressMillis = phaseStartedMillis;
        return true;
    }

    /**
     * Newline-joined absolute paths of the copied picks
     * (display names are sanitised of newlines, so the join
     * is unambiguous), clearing the result for the next pick.
     */
    public static synchronized String takePathsJoined(long generation) {
        if (generation != GENERATION.get() || !ACTIVE.get()) {
            return null;
        }
        String value = pathsJoined;
        pathsJoined = "";
        state = STATE_PENDING;
        phase = PHASE_IDLE;
        ACTIVE.set(false);
        GENERATION.incrementAndGet();
        return value;
    }

    /**
     * Error message for {@link #STATE_ERROR}, clearing it;
     * null when {@code generation} is superseded (the
     * newer pick's error is not this poller's to take).
     */
    public static synchronized String takeError(long generation) {
        // Accept the create-timeout predecessor exactly as
        // takeCancelled accepts the onDestroy predecessor:
        // the timeout bumped past this generation while
        // leaving its error terminal for the owning poller.
        boolean timeoutError = generation == GENERATION.get() - 1
                && state == STATE_ERROR && phase == PHASE_TERMINAL;
        if (!ACTIVE.get()
                || (generation != GENERATION.get() && !timeoutError)) {
            return null;
        }
        String value = error;
        error = "";
        state = STATE_PENDING;
        phase = PHASE_IDLE;
        ACTIVE.set(false);
        GENERATION.incrementAndGet();
        return value;
    }

    /**
     * Acknowledge {@code generation}'s cancellation,
     * clearing the result. A stale acknowledgement is a
     * no-op and never clears the newer pick.
     */
    public static synchronized boolean takeCancelled(long generation) {
        // onDestroy already bumped past this generation to
        // invalidate its copy thread while leaving the
        // cancel for the poller to take: accept exactly
        // that predecessor while the cancel is still the
        // terminal state. Any newer pick has moved the
        // generation/state on, so a stale take still
        // cannot clear it.
        boolean destroyCancel = generation == GENERATION.get() - 1
                && state == STATE_CANCELLED && phase == PHASE_TERMINAL;
        if (!ACTIVE.get()
                || (generation != GENERATION.get() && !destroyCancel)) {
            return false;
        }
        state = STATE_PENDING;
        phase = PHASE_IDLE;
        ACTIVE.set(false);
        GENERATION.incrementAndGet();
        return true;
    }

    private static synchronized void fail(String message, long generation) {
        if (generation != GENERATION.get()) {
            return;
        }
        error = message;
        state = STATE_ERROR;
        phase = PHASE_TERMINAL;
        terminalMillis = System.currentTimeMillis();
    }

    /** Publish a terminal state for the current generation. */
    private static synchronized void publishTerminal(int terminalState, long generation) {
        if (generation != GENERATION.get()) {
            return;
        }
        state = terminalState;
        phase = PHASE_TERMINAL;
        terminalMillis = System.currentTimeMillis();
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        pickGeneration = getIntent().getLongExtra("generation", GENERATION.get());
        galleryMode = getIntent().getBooleanExtra("gallery", false);
        cameraMode = getIntent().getBooleanExtra("camera", false);
        if (savedInstanceState != null) {
            launched = savedInstanceState.getBoolean("launched", false);
            galleryMode = savedInstanceState.getBoolean("gallery", galleryMode);
            cameraMode = savedInstanceState.getBoolean("camera", cameraMode);
            capturePath = savedInstanceState.getString("capturePath", capturePath);
            String savedCaptureUri = savedInstanceState.getString("captureUri", "");
            if (!savedCaptureUri.isEmpty()) {
                captureUri = Uri.parse(savedCaptureUri);
            }
            pickGeneration = savedInstanceState.getLong("generation", pickGeneration);
        }
        if (!ACTIVE.get() || pickGeneration != GENERATION.get()) {
            // Stale launch: the create timeout already
            // reported the failure (and Rust fell back), or
            // a newer request reclaimed this pick. Opening
            // a picker now would stack it over whatever the
            // user is doing, with nobody polling its result.
            finish();
            return;
        }
        // Only a live-generation instance becomes current:
        // a stale launch overwriting it would make
        // cancelPick/finishCurrent aim at the dead instance
        // and leave the newer pick's host activity behind.
        current = new WeakReference<>(this);
        createdGeneration = pickGeneration;
        if (launched) {
            // Recreated (rotation / process restore) while the
            // system picker is up: its result is redelivered to
            // onActivityResult, so do not launch a second one.
            // If the copy already finished, the result is in
            // the statics for Rust: close this blank instance.
            if (state != STATE_PENDING) {
                finish();
            }
            return;
        }
        launched = true;
        launchPicker();
    }

    /**
     * Launch the best available picker, falling back instead
     * of failing: system photo picker (API 33+, images +
     * videos, no storage permission) -> SAF document picker
     * -> ACTION_GET_CONTENT. Some OEM builds ship no photo
     * picker activity, and a photo-picker max limit of 1
     * would make EXTRA_PICK_IMAGES_MAX invalid (the system
     * returns RESULT_CANCELED instantly, looking like a
     * missing permission), so that case goes straight to
     * SAF multi-select. No READ_MEDIA_* permission is
     * declared or needed: every route grants read access
     * to exactly the URIs the user picked.
     */
    private void launchPicker() {
        if (cameraMode) {
            launchCamera();
            return;
        }
        candidates = buildCandidates();
        launchCandidate(0);
    }

    /**
     * Delegate one full-size photo to the system camera
     * app. EXTRA_OUTPUT points at our provider so the
     * JPEG lands in app-private storage (never the shared
     * gallery); write+read grants ride the intent flags,
     * the ClipData, and explicit per-package grants (some
     * OEM camera apps ignore flags alone).
     */
    private void launchCamera() {
        try {
            String dirName = UUID.randomUUID().toString();
            File dir = new File(getFilesDir(), "camera-capture/" + dirName);
            if (!dir.mkdirs() && !dir.isDirectory()) {
                throw new IOException("could not create the capture directory");
            }
            String name = "photo-" + System.currentTimeMillis() + ".jpg";
            File dest = new File(dir, name);
            capturePath = dest.getAbsolutePath();
            Uri uri = new Uri.Builder()
                    .scheme("content")
                    .authority(AetherFileProvider.AUTHORITY)
                    .appendPath("camera-capture")
                    .appendPath(dirName)
                    .appendPath(name)
                    .build();
            captureUri = uri;
            Intent intent = new Intent(MediaStore.ACTION_IMAGE_CAPTURE);
            intent.putExtra(MediaStore.EXTRA_OUTPUT, uri);
            intent.addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                    | Intent.FLAG_GRANT_READ_URI_PERMISSION);
            intent.setClipData(ClipData.newRawUri("photo", uri));
            for (ResolveInfo info : getPackageManager().queryIntentActivities(
                    intent, android.content.pm.PackageManager.MATCH_DEFAULT_ONLY)) {
                grantUriPermission(info.activityInfo.packageName, uri,
                        Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                                | Intent.FLAG_GRANT_READ_URI_PERMISSION);
            }
            candidateLaunchedMillis = System.currentTimeMillis();
            if (!beginPhase(PHASE_PICKER_OPEN, pickGeneration)) {
                deleteCaptureFile();
                finish();
                return;
            }
            startActivityForResult(intent, REQUEST_PICK);
        } catch (ActivityNotFoundException e) {
            deleteCaptureFile();
            fail("no camera app is available on this device", pickGeneration);
            finish();
        } catch (IOException | RuntimeException e) {
            deleteCaptureFile();
            fail("could not open the camera: " + e.getMessage(), pickGeneration);
            finish();
        }
    }

    /** Delete this instance's capture file (never a newer pick's). */
    private void revokeCaptureGrant() {
        Uri uri = captureUri;
        captureUri = null;
        if (uri != null) {
            try {
                revokeUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION
                        | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
            } catch (RuntimeException ignored) {
                // Grant already gone; deletion still proceeds.
            }
        }
    }

    private void deleteCaptureFile() {
        revokeCaptureGrant();
        if (capturePath.isEmpty()) {
            return;
        }
        File file = new File(capturePath);
        file.delete();
        File parent = file.getParentFile();
        if (parent != null) {
            parent.delete();
        }
    }

    /** Camera result: data is usually null with EXTRA_OUTPUT. */
    private void handleCameraResult(int resultCode) {
        if (pickGeneration != GENERATION.get() || !ACTIVE.get()) {
            // Superseded while the camera was open: drop
            // this instance's photo, touch nothing global.
            deleteCaptureFile();
            finish();
            return;
        }
        File file = capturePath.isEmpty() ? null : new File(capturePath);
        if (resultCode == RESULT_OK && file != null
                && file.isFile() && file.length() > 0) {
            synchronized (MultiPickActivity.class) {
                if (pickGeneration == GENERATION.get()) {
                    pathsJoined = capturePath;
                    state = STATE_DONE;
                    phase = PHASE_TERMINAL;
                    terminalMillis = System.currentTimeMillis();
                }
            }
            revokeCaptureGrant();
        } else if (resultCode == RESULT_OK) {
            deleteCaptureFile();
            fail("the camera returned no photo; please try again", pickGeneration);
        } else {
            deleteCaptureFile();
            publishTerminal(STATE_CANCELLED, pickGeneration);
        }
        finish();
    }

    /** The fallback chain, best first (see launchPicker). */
    private List<Intent> buildCandidates() {
        List<Intent> built = new ArrayList<>();
        if (galleryMode && Build.VERSION.SDK_INT >= 33) {
            int max = MediaStore.getPickImagesMaxLimit();
            if (max > 1) {
                Intent photoPicker = new Intent(MediaStore.ACTION_PICK_IMAGES);
                // ACTION_PICK_IMAGES rejects "*/*" (only
                // image/*, video/* or both): it instantly
                // cancelled/crashed the picker on device.
                photoPicker.setType("image/*");
                photoPicker.putExtra(
                        Intent.EXTRA_MIME_TYPES,
                        new String[] {"image/*", "video/*"});
                photoPicker.putExtra(MediaStore.EXTRA_PICK_IMAGES_MAX, max);
                built.add(photoPicker);
            }
        }
        Intent document = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        document.addCategory(Intent.CATEGORY_OPENABLE);
        if (galleryMode) {
            document.setType("image/*");
            document.putExtra(
                    Intent.EXTRA_MIME_TYPES,
                    new String[] {"image/*", "video/*"});
        } else {
            document.setType("*/*");
        }
        document.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        document.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        built.add(document);

        Intent getContent = new Intent(Intent.ACTION_GET_CONTENT);
        getContent.addCategory(Intent.CATEGORY_OPENABLE);
        if (galleryMode) {
            getContent.setType("image/*");
            getContent.putExtra(
                    Intent.EXTRA_MIME_TYPES,
                    new String[] {"image/*", "video/*"});
        } else {
            getContent.setType("*/*");
        }
        getContent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        getContent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        built.add(getContent);
        return built;
    }

    /**
     * Launch candidate {@code index}, falling through to
     * the next on a launch failure. Also re-entered from
     * {@link #onActivityResult} when a candidate answers
     * with an instant cancel (it never rendered), so the
     * chain covers pickers that exist but are broken, not
     * only pickers that are missing.
     */
    private void launchCandidate(int index) {
        RuntimeException lastError = null;
        for (int i = index; i < candidates.size(); i++) {
            try {
                candidateIndex = i;
                candidateLaunchedMillis = System.currentTimeMillis();
                if (!beginPhase(PHASE_PICKER_OPEN, pickGeneration)) {
                    finish();
                    return;
                }
                startActivityForResult(candidates.get(i), REQUEST_PICK);
                return;
            } catch (ActivityNotFoundException | SecurityException e) {
                lastError = e;
            } catch (RuntimeException e) {
                lastError = e;
            }
        }
        fail("no file picker is available on this device"
                + (lastError == null ? "" : ": " + lastError.getMessage()),
                pickGeneration);
        finish();
    }

    /**
     * Finish the live instance if it still belongs to
     * {@code generation} (copy runs off-thread). A stale
     * copy must never finish the newer pick's activity.
     */
    private static void finishCurrent(long generation) {
        MultiPickActivity activity = current.get();
        if (activity != null && activity.pickGeneration == generation) {
            activity.runOnUiThread(activity::finish);
        }
    }

    @Override
    protected void onDestroy() {
        // Finishing with no result: explicit camera grants
        // persist until revoked/reboot, so revoke and drop
        // the orphan capture. A DONE capture must survive
        // for Rust to take its path (grant already revoked
        // in handleCameraResult).
        if (isFinishing() && cameraMode && state == STATE_PENDING) {
            deleteCaptureFile();
        }
        if (current.get() == this) {
            current = new WeakReference<>(null);
        }
        super.onDestroy();
        // Destroyed while finishing with no result delivered
        // (backed out of the transparent activity, system
        // teardown): report a cancel instead of leaving the
        // Rust poll pending forever and ACTIVE stuck true,
        // which made every later pick fail to open.
        synchronized (MultiPickActivity.class) {
            if (isFinishing() && ACTIVE.get() && state == STATE_PENDING
                    && pickGeneration == GENERATION.get()) {
                // Invalidate any copy thread still running
                // for this pick: its late DONE must not land
                // in the next pick after Rust took this
                // cancel. takeCancelled accepts exactly
                // this predecessor generation while the
                // cancel is terminal, so the owning poller
                // can still clear ACTIVE.
                state = STATE_CANCELLED;
                phase = PHASE_TERMINAL;
                terminalMillis = System.currentTimeMillis();
                GENERATION.incrementAndGet();
            }
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putBoolean("launched", launched);
        outState.putBoolean("gallery", galleryMode);
        outState.putBoolean("camera", cameraMode);
        outState.putString("capturePath", capturePath);
        outState.putString("captureUri", captureUri == null ? "" : captureUri.toString());
        outState.putLong("generation", pickGeneration);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_PICK) {
            return;
        }
        if (pickGeneration != GENERATION.get() || !ACTIVE.get()) {
            // Superseded/cancelled while the picker/camera
            // was open: discard the result, set no phase,
            // start no copy, delete only our own capture.
            if (cameraMode) {
                deleteCaptureFile();
            }
            finish();
            return;
        }
        if (cameraMode) {
            handleCameraResult(resultCode);
            return;
        }
        if (resultCode != RESULT_OK || data == null) {
            // Instant cancel: this candidate never rendered
            // (broken OEM picker, rejected extras). Try the
            // next candidate instead of reporting a cancel
            // the user never made; a cancel after the
            // picker was actually usable is the user's.
            if (candidates != null
                    && candidateIndex + 1 < candidates.size()
                    && System.currentTimeMillis() - candidateLaunchedMillis
                            < INSTANT_CANCEL_MILLIS) {
                launchCandidate(candidateIndex + 1);
                return;
            }
            publishTerminal(STATE_CANCELLED, pickGeneration);
            finish();
            return;
        }
        List<Uri> uris = new ArrayList<>();
        ClipData clip = data.getClipData();
        if (clip != null) {
            for (int i = 0; i < clip.getItemCount(); i++) {
                Uri uri = clip.getItemAt(i).getUri();
                if (uri != null) {
                    uris.add(uri);
                }
            }
        }
        if (uris.isEmpty() && data.getData() != null) {
            uris.add(data.getData());
        }
        if (uris.isEmpty()) {
            publishTerminal(STATE_CANCELLED, pickGeneration);
            finish();
            return;
        }
        // Dedupe (some pickers repeat the first item in both
        // ClipData and data), preserving pick order.
        final List<Uri> pickedUris = new ArrayList<>(new LinkedHashSet<>(uris));
        // Best effort: SAF grants can be persisted so a
        // process restart during the copy keeps read access.
        // Photo-picker grants are not persistable and throw;
        // the immediate copy below does not need it.
        final List<Uri> persistedUris = new ArrayList<>();
        if ((data.getFlags() & Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION) != 0) {
            for (Uri uri : pickedUris) {
                try {
                    getContentResolver().takePersistableUriPermission(
                            uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    persistedUris.add(uri);
                } catch (RuntimeException ignored) {
                    // Temporary grant still covers the copy.
                }
            }
        }
        // Copying can be gigabytes; never on the UI thread.
        long generation = pickGeneration;
        if (!beginPhase(PHASE_COPYING, generation)) {
            releasePersistable(persistedUris);
            finish();
            return;
        }
        new Thread(() -> copyPicks(pickedUris, persistedUris, generation),
                "aether-multi-pick-copy").start();
    }

    private void copyPicks(List<Uri> uris, List<Uri> persistedUris, long generation) {
        try {
            copyPicksInner(uris, generation);
        } finally {
            releasePersistable(persistedUris);
        }
    }

    private void releasePersistable(List<Uri> uris) {
        for (Uri uri : uris) {
            try {
                getContentResolver().releasePersistableUriPermission(
                        uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } catch (RuntimeException ignored) {
                // Not held.
            }
        }
    }

    private void copyPicksInner(List<Uri> uris, long generation) {
        File dir = new File(getCacheDir(), "multi-pick/" + UUID.randomUUID());
        List<File> copied = new ArrayList<>();
        File currentDest = null;
        try {
            if (!dir.mkdirs() && !dir.isDirectory()) {
                throw new IOException("could not create the pick cache directory");
            }
            ContentResolver resolver = getContentResolver();
            for (int i = 0; i < uris.size(); i++) {
                if (generation != GENERATION.get()) {
                    // Cancelled/superseded: stop copying a
                    // (possibly gigabyte) album nobody will
                    // take, instead of only discarding it at
                    // the end while its progress heartbeat
                    // masks the newer pick's copy stall.
                    throw new PickSupersededException();
                }
                Uri uri = uris.get(i);
                String name = displayName(resolver, uri, i);
                // Index prefix: two picks may share a display
                // name; pick order stays visible in the name.
                File dest = new File(dir, i + "-" + name);
                currentDest = dest;
                try (InputStream input = resolver.openInputStream(uri)) {
                    if (input == null) {
                        throw new IOException("could not open a picked file");
                    }
                    try (OutputStream output = new FileOutputStream(dest)) {
                        byte[] buffer = new byte[64 * 1024];
                        int read;
                        while ((read = input.read(buffer)) != -1) {
                            if (generation != GENERATION.get()) {
                                throw new PickSupersededException();
                            }
                            output.write(buffer, 0, read);
                            if (generation == GENERATION.get()) {
                                lastProgressMillis = System.currentTimeMillis();
                            }
                        }
                    }
                }
                copied.add(dest);
                currentDest = null;
            }
        } catch (PickSupersededException e) {
            deleteCopies(copied, currentDest, dir);
            finishCurrent(generation);
            return;
        } catch (IOException | RuntimeException | Error e) {
            deleteCopies(copied, currentDest, dir);
            fail("could not read the picked files: " + e.getMessage(), generation);
            finishCurrent(generation);
            return;
        }
        StringBuilder joined = new StringBuilder();
        for (File file : copied) {
            if (joined.length() > 0) {
                joined.append('\n');
            }
            joined.append(file.getAbsolutePath());
        }
        synchronized (MultiPickActivity.class) {
            if (generation != GENERATION.get() || !ACTIVE.get()) {
                // Cancelled/superseded while copying: drop
                // the temp copies instead of publishing
                // them into a later pick.
                deleteCopies(copied, null, dir);
                finishCurrent(generation);
                return;
            }
            pathsJoined = joined.toString();
            state = STATE_DONE;
            phase = PHASE_TERMINAL;
            terminalMillis = System.currentTimeMillis();
        }
        finishCurrent(generation);
    }

    /** Control-flow signal: this copy's generation died. */
    private static final class PickSupersededException extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    private static void deleteCopies(List<File> copied, File currentDest, File dir) {
        // Best effort: Rust's staging sweep owns the cache
        // dir, but do not leave partial albums behind.
        for (File file : copied) {
            file.delete();
        }
        if (currentDest != null) {
            currentDest.delete();
        }
        dir.delete();
    }

    private static String displayName(ContentResolver resolver, Uri uri, int index) {
        String name = null;
        try (Cursor cursor = resolver.query(
                uri, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int column = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (column >= 0) {
                    name = cursor.getString(column);
                }
            }
        } catch (RuntimeException e) {
            name = null;
        }
        if (name == null || name.trim().isEmpty()) {
            String segment = uri.getLastPathSegment();
            name = segment == null ? "" : segment;
        }
        // Keep the extension (kind/MIME derivation), drop
        // anything that could escape the cache directory or
        // break the newline join.
        StringBuilder clean = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == '/' || c == '\\' || c == '\n' || c == '\r' || c < 0x20) {
                clean.append('_');
            } else {
                clean.append(c);
            }
        }
        String result = clean.toString().trim();
        if (result.isEmpty() || result.equals(".") || result.equals("..")) {
            result = "picked-" + index;
        }
        if (!result.contains(".") || result.endsWith(".")) {
            // Photo-picker URIs often carry no extension;
            // the send path derives kind/MIME from it, so
            // recover it from the content type or an image
            // would travel as a generic file.
            String mime = resolver.getType(uri);
            String ext = mime == null
                    ? null
                    : MimeTypeMap.getSingleton().getExtensionFromMimeType(mime);
            if (ext != null && !ext.isEmpty()) {
                result = result + (result.endsWith(".") ? ext : "." + ext);
            }
        }
        return result;
    }
}

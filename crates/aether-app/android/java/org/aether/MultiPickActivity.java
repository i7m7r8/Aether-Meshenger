package org.aether;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ContentResolver;
import android.content.Intent;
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
 * {@link #pollState()} is 0 = pending, 1 = done (paths in
 * {@link #takePathsJoined()}), 2 = user cancelled,
 * 3 = error (message in {@link #takeError()}).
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

    private static final int REQUEST_PICK = 0x6d70;
    private static final AtomicBoolean ACTIVE = new AtomicBoolean(false);
    private static volatile int state = STATE_PENDING;
    private static volatile String pathsJoined = "";
    private static volatile String error = "";
    private static volatile boolean galleryMode;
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
    private long pickGeneration;

    /**
     * Open the multi-select picker. Call from any thread.
     * Returns false when a pick is already in flight (the
     * caller reports that instead of stacking pickers).
     */
    public static boolean request(Activity activity, boolean gallery) {
        if (!ACTIVE.compareAndSet(false, true)) {
            return false;
        }
        state = STATE_PENDING;
        pathsJoined = "";
        error = "";
        galleryMode = gallery;
        long generation = GENERATION.incrementAndGet();
        // Rust calls this from a worker thread; starting an
        // activity must happen on the UI thread.
        activity.runOnUiThread(() -> {
            if (activity.isFinishing() || activity.isDestroyed()) {
                fail("could not open the file picker: app is closing", generation);
                return;
            }
            try {
                activity.startActivity(new Intent(activity, MultiPickActivity.class));
            } catch (RuntimeException e) {
                fail("could not open the file picker: " + e.getMessage(), generation);
            }
        });
        // Background-activity-start restrictions can silently
        // drop the launch: never leave Rust polling (and
        // ACTIVE stuck) forever if onCreate never runs.
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            if (ACTIVE.get() && state == STATE_PENDING
                    && generation == GENERATION.get()
                    && createdGeneration != generation) {
                fail("could not open the file picker", generation);
            }
        }, CREATE_TIMEOUT_MILLIS);
        return true;
    }

    /** Current pick state; terminal states stay until taken. */
    public static int pollState() {
        return state;
    }

    /**
     * Newline-joined absolute paths of the copied picks
     * (display names are sanitised of newlines, so the join
     * is unambiguous), clearing the result for the next pick.
     */
    public static String takePathsJoined() {
        String value = pathsJoined;
        pathsJoined = "";
        state = STATE_PENDING;
        ACTIVE.set(false);
        return value;
    }

    /** Error message for {@link #STATE_ERROR}, clearing it. */
    public static String takeError() {
        String value = error;
        error = "";
        state = STATE_PENDING;
        ACTIVE.set(false);
        return value;
    }

    /** Acknowledge a cancellation, clearing the result. */
    public static void takeCancelled() {
        state = STATE_PENDING;
        ACTIVE.set(false);
    }

    private static void fail(String message, long generation) {
        if (generation != GENERATION.get()) {
            return;
        }
        error = message;
        state = STATE_ERROR;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        current = new WeakReference<>(this);
        pickGeneration = GENERATION.get();
        createdGeneration = pickGeneration;
        if (savedInstanceState != null) {
            launched = savedInstanceState.getBoolean("launched", false);
            galleryMode = savedInstanceState.getBoolean("gallery", galleryMode);
            pickGeneration = savedInstanceState.getLong("generation", pickGeneration);
            createdGeneration = pickGeneration;
        }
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
        List<Intent> candidates = new ArrayList<>();
        if (galleryMode && Build.VERSION.SDK_INT >= 33) {
            int max = MediaStore.getPickImagesMaxLimit();
            if (max > 1) {
                Intent photoPicker = new Intent(MediaStore.ACTION_PICK_IMAGES);
                photoPicker.setType("*/*");
                photoPicker.putExtra(MediaStore.EXTRA_PICK_IMAGES_MAX, max);
                candidates.add(photoPicker);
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
        candidates.add(document);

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
        candidates.add(getContent);

        RuntimeException lastError = null;
        for (Intent intent : candidates) {
            try {
                startActivityForResult(intent, REQUEST_PICK);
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

    /** Finish the live instance (copy runs off-thread). */
    private static void finishCurrent() {
        MultiPickActivity activity = current.get();
        if (activity != null) {
            activity.runOnUiThread(activity::finish);
        }
    }

    @Override
    protected void onDestroy() {
        if (current.get() == this) {
            current = new WeakReference<>(null);
        }
        super.onDestroy();
        // Destroyed while finishing with no result delivered
        // (backed out of the transparent activity, system
        // teardown): report a cancel instead of leaving the
        // Rust poll pending forever and ACTIVE stuck true,
        // which made every later pick fail to open.
        if (isFinishing() && state == STATE_PENDING
                && pickGeneration == GENERATION.get()) {
            // Invalidate any copy thread still running for
            // this pick: its late DONE must not land in the
            // next pick after Rust took this cancel.
            GENERATION.incrementAndGet();
            state = STATE_CANCELLED;
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putBoolean("launched", launched);
        outState.putBoolean("gallery", galleryMode);
        outState.putLong("generation", pickGeneration);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_PICK) {
            return;
        }
        if (resultCode != RESULT_OK || data == null) {
            state = STATE_CANCELLED;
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
            state = STATE_CANCELLED;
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
        if ((data.getFlags() & Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION) != 0) {
            for (Uri uri : pickedUris) {
                try {
                    getContentResolver().takePersistableUriPermission(
                            uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
                } catch (RuntimeException ignored) {
                    // Temporary grant still covers the copy.
                }
            }
        }
        // Copying can be gigabytes; never on the UI thread.
        long generation = pickGeneration;
        new Thread(() -> copyPicks(pickedUris, generation), "aether-multi-pick-copy").start();
    }

    private void copyPicks(List<Uri> uris, long generation) {
        File dir = new File(getCacheDir(), "multi-pick/" + UUID.randomUUID());
        List<File> copied = new ArrayList<>();
        try {
            if (!dir.mkdirs() && !dir.isDirectory()) {
                throw new IOException("could not create the pick cache directory");
            }
            ContentResolver resolver = getContentResolver();
            for (int i = 0; i < uris.size(); i++) {
                Uri uri = uris.get(i);
                String name = displayName(resolver, uri, i);
                // Index prefix: two picks may share a display
                // name; pick order stays visible in the name.
                File dest = new File(dir, i + "-" + name);
                try (InputStream input = resolver.openInputStream(uri)) {
                    if (input == null) {
                        throw new IOException("could not open a picked file");
                    }
                    try (OutputStream output = new FileOutputStream(dest)) {
                        byte[] buffer = new byte[64 * 1024];
                        int read;
                        while ((read = input.read(buffer)) != -1) {
                            output.write(buffer, 0, read);
                        }
                    }
                }
                copied.add(dest);
            }
        } catch (IOException | RuntimeException | Error e) {
            for (File file : copied) {
                // Best effort: Rust's staging sweep owns the
                // cache dir, but do not leave partial albums.
                file.delete();
            }
            dir.delete();
            fail("could not read the picked files: " + e.getMessage(), generation);
            finishCurrent();
            return;
        }
        StringBuilder joined = new StringBuilder();
        for (File file : copied) {
            if (joined.length() > 0) {
                joined.append('\n');
            }
            joined.append(file.getAbsolutePath());
        }
        if (generation != GENERATION.get()) {
            // Cancelled (or superseded) while copying: drop
            // the temp copies instead of publishing them
            // into a later pick.
            for (File file : copied) {
                file.delete();
            }
            dir.delete();
            finishCurrent();
            return;
        }
        pathsJoined = joined.toString();
        state = STATE_DONE;
        finishCurrent();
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

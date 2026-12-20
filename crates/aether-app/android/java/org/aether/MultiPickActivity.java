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
import android.provider.MediaStore;
import android.webkit.MimeTypeMap;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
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
            try {
                activity.startActivity(new Intent(activity, MultiPickActivity.class));
            } catch (RuntimeException e) {
                fail("could not open the file picker: " + e.getMessage(), generation);
            }
        });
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
        pickGeneration = GENERATION.get();
        if (savedInstanceState != null) {
            launched = savedInstanceState.getBoolean("launched", false);
        }
        if (launched) {
            // Recreated (rotation / process restore) while the
            // system picker is up: its result is redelivered to
            // onActivityResult, so do not launch a second one.
            return;
        }
        launched = true;
        Intent intent;
        if (galleryMode && Build.VERSION.SDK_INT >= 33) {
            // System photo picker: images + videos, no
            // storage permission, Signal-style gallery.
            intent = new Intent(MediaStore.ACTION_PICK_IMAGES);
            intent.setType("*/*");
            intent.putExtra(
                    MediaStore.EXTRA_PICK_IMAGES_MAX,
                    MediaStore.getPickImagesMaxLimit());
        } else {
            intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            if (galleryMode) {
                intent.setType("image/*");
                intent.putExtra(
                        Intent.EXTRA_MIME_TYPES,
                        new String[] {"image/*", "video/*"});
            } else {
                intent.setType("*/*");
            }
            intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        }
        try {
            startActivityForResult(intent, REQUEST_PICK);
        } catch (ActivityNotFoundException e) {
            fail("no document picker is available on this device", pickGeneration);
            finish();
        }
    }

    @Override
    protected void onDestroy() {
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
        // Copying can be gigabytes; never on the UI thread.
        long generation = pickGeneration;
        new Thread(() -> copyPicks(uris, generation), "aether-multi-pick-copy").start();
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
        } catch (IOException | RuntimeException e) {
            for (File file : copied) {
                // Best effort: Rust's staging sweep owns the
                // cache dir, but do not leave partial albums.
                file.delete();
            }
            dir.delete();
            fail("could not read the picked files: " + e.getMessage(), generation);
            runOnUiThread(this::finish);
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
            runOnUiThread(this::finish);
            return;
        }
        pathsJoined = joined.toString();
        state = STATE_DONE;
        runOnUiThread(this::finish);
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
        if (!result.contains(".")) {
            // Photo-picker URIs often carry no extension;
            // the send path derives kind/MIME from it, so
            // recover it from the content type or an image
            // would travel as a generic file.
            String mime = resolver.getType(uri);
            String ext = mime == null
                    ? null
                    : MimeTypeMap.getSingleton().getExtensionFromMimeType(mime);
            if (ext != null && !ext.isEmpty()) {
                result = result + "." + ext;
            }
        }
        return result;
    }
}

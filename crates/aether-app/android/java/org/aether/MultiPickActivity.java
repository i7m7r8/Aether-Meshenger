package org.aether;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ContentResolver;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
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

    private boolean launched;

    /**
     * Open the multi-select picker. Call from any thread.
     * Returns false when a pick is already in flight (the
     * caller reports that instead of stacking pickers).
     */
    public static boolean request(Activity activity) {
        if (!ACTIVE.compareAndSet(false, true)) {
            return false;
        }
        state = STATE_PENDING;
        pathsJoined = "";
        error = "";
        try {
            activity.startActivity(new Intent(activity, MultiPickActivity.class));
            return true;
        } catch (RuntimeException e) {
            ACTIVE.set(false);
            return false;
        }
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

    private static void fail(String message) {
        error = message;
        state = STATE_ERROR;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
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
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        try {
            startActivityForResult(intent, REQUEST_PICK);
        } catch (ActivityNotFoundException e) {
            fail("no document picker is available on this device");
            finish();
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
        new Thread(() -> copyPicks(uris), "aether-multi-pick-copy").start();
    }

    private void copyPicks(List<Uri> uris) {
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
            fail("could not read the picked files: " + e.getMessage());
            finish();
            return;
        }
        StringBuilder joined = new StringBuilder();
        for (File file : copied) {
            if (joined.length() > 0) {
                joined.append('\n');
            }
            joined.append(file.getAbsolutePath());
        }
        pathsJoined = joined.toString();
        state = STATE_DONE;
        finish();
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
        return result;
    }
}

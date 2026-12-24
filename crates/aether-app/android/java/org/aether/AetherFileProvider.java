package org.aether;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.webkit.MimeTypeMap;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.List;

/**
 * Serves received files (app-private internal storage) to other
 * apps through {@code content://com.aethermesh.p2p.qzkxvm.files/...} URIs, so
 * the system viewer and the share sheet can open them. No
 * androidx dependency: this is a plain {@link ContentProvider},
 * declared in AndroidManifest.xml with {@code exported=false} +
 * {@code grantUriPermissions}, so only an app handed a URI (with
 * {@code FLAG_GRANT_READ_URI_PERMISSION}) can read that one file.
 *
 * Only files under {@code getContext().getFilesDir()} are served,
 * and the canonical path is checked, so a crafted URI with ".."
 * segments cannot escape app-private storage. Read-only: insert /
 * delete / update throw.
 *
 * Started from Rust: {@code open_received_file} /
 * {@code share_received_file} in {@code src/android.rs} build the
 * URI and fire the {@code ACTION_VIEW} / {@code ACTION_SEND}
 * intent; the provider itself never starts anything.
 */
public class AetherFileProvider extends ContentProvider {
    /** Media/export subdirectories that may be handed to other apps. */
    private static final String[] SERVABLE_DIRS = {
        "media-shared", "media-sent", "downloads", "documents", "incoming",
        "outgoing-media", "voice-notes", "video-notes",
        "story-media", "story-cache", "updates", "proof-exports",
        "camera-capture",
        "whiteboard-exports", "trail-exports", "chat-exports",
        "call-history-exports", "share-exports"
    };

    /** Must stay in sync with the manifest and `FILE_PROVIDER_AUTHORITY` in `src/android.rs`. */
    public static final String AUTHORITY = "com.aethermesh.p2p.qzkxvm.files";

    @Override
    public boolean onCreate() {
        return true;
    }

    private File fileForUri(Uri uri) throws FileNotFoundException {
        return fileForUri(uri, false);
    }

    /**
     * Resolve a provider URI to a file, or throw when it is
     * not under the app files dir. {@code forWrite} is the
     * camera-capture exception: the system camera app
     * writes one new JPEG under camera-capture/<dir>/, so
     * the file may not exist yet and parent dirs are
     * created. Writes anywhere else stay impossible.
     */
    private File fileForUri(Uri uri, boolean forWrite) throws FileNotFoundException {
        File base;
        try {
            base = getContext().getFilesDir().getCanonicalFile();
        } catch (IOException e) {
            throw new FileNotFoundException("cannot resolve app files dir");
        }
        File file = base;
        for (String segment : uri.getPathSegments()) {
            file = new File(file, segment);
        }
        try {
            file = file.getCanonicalFile();
        } catch (IOException e) {
            throw new FileNotFoundException("cannot resolve file path");
        }
        // Canonical-path check: a ".." segment (or a symlink) that
        // escapes the files dir is rejected here, not just in Rust.
        if (!file.getPath().startsWith(base.getPath() + File.separator)) {
            throw new FileNotFoundException("file is outside app storage");
        }
        // Allowlist (external-handoffs audit): only media/export
        // subdirectories may ever be handed out. The store, key
        // files and identity live at the files-dir root and must
        // stay unservable even if a future caller builds a URI
        // for them by mistake.
        String relative = file.getPath().substring(base.getPath().length() + 1);
        String top = relative.split(File.separator, 2)[0];
        boolean allowed = false;
        for (String dir : SERVABLE_DIRS) {
            if (dir.equals(top)) {
                allowed = true;
                break;
            }
        }
        if (!allowed) {
            throw new FileNotFoundException("file is not in a shareable directory");
        }
        if (forWrite) {
            String name = file.getName().toLowerCase(java.util.Locale.ROOT);
            if (!"camera-capture".equals(top)
                    || !(name.endsWith(".jpg") || name.endsWith(".jpeg"))) {
                throw new FileNotFoundException("writes are camera-capture JPEGs only");
            }
            File parent = file.getParentFile();
            if (parent != null && !parent.isDirectory()) {
                parent.mkdirs();
            }
            return file;
        }
        if (!file.isFile()) {
            throw new FileNotFoundException("file not found: " + uri.getPath());
        }
        return file;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if ("r".equals(mode)) {
            return ParcelFileDescriptor.open(
                    fileForUri(uri), ParcelFileDescriptor.MODE_READ_ONLY);
        }
        // Camera capture only (enforced in fileForUri):
        // the delegated camera app writes the JPEG here.
        if ("w".equals(mode) || "wt".equals(mode) || "rwt".equals(mode)) {
            return ParcelFileDescriptor.open(fileForUri(uri, true),
                    ParcelFileDescriptor.MODE_CREATE
                            | ParcelFileDescriptor.MODE_WRITE_ONLY
                            | ParcelFileDescriptor.MODE_TRUNCATE);
        }
        if ("wa".equals(mode) || "rw".equals(mode)) {
            return ParcelFileDescriptor.open(fileForUri(uri, true),
                    ParcelFileDescriptor.MODE_CREATE
                            | ParcelFileDescriptor.MODE_READ_WRITE);
        }
        throw new FileNotFoundException("unsupported mode: " + mode);
    }

    @Override
    public String getType(Uri uri) {
        String name = uri.getLastPathSegment();
        if (name == null) {
            return "*/*";
        }
        int dot = name.lastIndexOf('.');
        if (dot < 0) {
            return "*/*";
        }
        String mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(
                name.substring(dot + 1).toLowerCase(java.util.Locale.ROOT));
        return mime != null ? mime : "*/*";
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        File file;
        try {
            file = fileForUri(uri);
        } catch (FileNotFoundException e) {
            // Camera apps may query the EXTRA_OUTPUT URI
            // before writing it: answer name/size 0 for a
            // valid capture path instead of null.
            try {
                file = fileForUri(uri, true);
            } catch (FileNotFoundException notCapture) {
                return null;
            }
        }
        MatrixCursor cursor = new MatrixCursor(
                new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE});
        cursor.newRow()
                .add(OpenableColumns.DISPLAY_NAME, file.getName())
                .add(OpenableColumns.SIZE, file.length());
        return cursor;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("read-only provider");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("read-only provider");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("read-only provider");
    }
}

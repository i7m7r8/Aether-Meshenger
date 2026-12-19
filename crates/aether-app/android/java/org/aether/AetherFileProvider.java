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
 * apps through {@code content://org.aether.files/...} URIs, so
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
    /** Must stay in sync with the manifest and `FILE_PROVIDER_AUTHORITY` in `src/android.rs`. */
    public static final String AUTHORITY = "org.aether.files";

    @Override
    public boolean onCreate() {
        return true;
    }

    /** Resolve a provider URI to a file, or throw when it is not a readable file under the app files dir. */
    private File fileForUri(Uri uri) throws FileNotFoundException {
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
        if (!file.isFile()) {
            throw new FileNotFoundException("file not found: " + uri.getPath());
        }
        return file;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (!"r".equals(mode)) {
            throw new FileNotFoundException("only read access is supported");
        }
        return ParcelFileDescriptor.open(fileForUri(uri), ParcelFileDescriptor.MODE_READ_ONLY);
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
            return null;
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

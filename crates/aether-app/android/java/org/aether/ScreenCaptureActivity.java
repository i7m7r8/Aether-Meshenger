package org.aether;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.graphics.ImageFormat;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.Image;
import android.media.ImageReader;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import java.nio.ByteBuffer;

/**
 * Transparent activity that runs the MediaProjection permission flow
 * and forwards screen frames to Rust.
 *
 * Started from Rust ({@code start_android_screen_capture} in
 * crates/aether-app/src/android.rs) via the static
 * {@link #requestCapture(Activity, int, int)}. The activity shows
 * only the system capture dialog, then finishes: the capture itself
 * lives on in the static {@code MediaProjection} /
 * {@code VirtualDisplay} / {@code ImageReader} until Rust calls
 * {@link #stopCapture()}.
 *
 * Each frame is forwarded to the native
 * {@code onFrame(int, int, byte[], byte[], byte[])} method, which
 * Rust registers with {@code register_native_methods} before
 * calling {@code requestCapture}. The three byte arrays are the Y,
 * U and V planes tightly packed (I420 layout: Y rows of
 * {@code width} bytes, U/V rows of {@code (width + 1) / 2} bytes),
 * so Rust can convert them with
 * {@code aether_media::yuv420_to_rgba} without knowing the
 * reader's row strides. Row-stride padding and interleaved chroma
 * (pixel stride 2) are handled here, in {@link #packPlane}.
 *
 * If the user declines the system dialog, no frames ever arrive
 * and the Rust side times out on the receiver. If the share ends
 * while the dialog is still up, the result is dropped (see the
 * {@code stopped} flag) instead of creating a projection nobody
 * would ever stop. The activity is declared with a translucent
 * theme in AndroidManifest.xml so the user never sees a flash
 * of UI.
 */
public class ScreenCaptureActivity extends Activity {
    private static final int REQUEST_CODE = 0x797b;

    private static MediaProjection projection;
    private static VirtualDisplay display;
    private static ImageReader reader;
    private static HandlerThread thread;
    private static int width;
    private static int height;
    /**
     * Set by {@link #stopCapture()} and cleared by
     * {@link #requestCapture(Activity, int, int)}: when the call
     * (or the share) ends while the system permission dialog is
     * still up, the dialog's result arrives after the stop — and
     * without this flag {@link #onActivityResult} would create a
     * MediaProjection / VirtualDisplay nobody ever stops, capturing
     * the screen with no receiver until the app is killed. A
     * stopped result is dropped instead.
     */
    private static boolean stopped;

    /** Implemented in Rust (registered by the caller before use). */
    private static native void onFrame(
            int width, int height, byte[] y, byte[] u, byte[] v);

    /**
     * Start the capture flow for a {@code width} x {@code height}
     * capture. Call from any thread; the activity is started on
     * the caller's context. The permission dialog appears; frames
     * start flowing to the native {@code onFrame} once granted.
     * Any previous capture is released first, so starting a new
     * share while an old projection lingers cannot leave two
     * captures running or mix the old size into the new flow.
     */
    public static void requestCapture(Activity activity, int w, int h) {
        stopCapture();
        stopped = false;
        width = w;
        height = h;
        Intent intent = new Intent(activity, ScreenCaptureActivity.class);
        activity.startActivity(intent);
    }

    /**
     * Release the projection, virtual display, reader and handler
     * thread. Safe to call when no capture is running. Call from
     * Rust when screen sharing ends.
     */
    public static void stopCapture() {
        stopped = true;
        if (display != null) {
            display.release();
            display = null;
        }
        if (reader != null) {
            reader.close();
            reader = null;
        }
        if (projection != null) {
            projection.stop();
            projection = null;
        }
        if (thread != null) {
            thread.quitSafely();
            thread = null;
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        MediaProjectionManager manager = (MediaProjectionManager)
                getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        Intent intent = manager.createScreenCaptureIntent();
        startActivityForResult(intent, REQUEST_CODE);
    }

    @Override
    @SuppressWarnings("deprecation")
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_CODE || resultCode != RESULT_OK || data == null) {
            finish();
            return;
        }
        if (stopped) {
            // The call (or the share) ended while the permission
            // dialog was up: do not create a projection nobody
            // will ever stop — the Rust side already dropped its
            // frame channel.
            finish();
            return;
        }
        MediaProjectionManager manager = (MediaProjectionManager)
                getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        projection = manager.getMediaProjection(resultCode, data);
        thread = new HandlerThread("aether-screen");
        thread.start();
        Handler handler = new Handler(thread.getLooper());
        reader = ImageReader.newInstance(
                width, height, ImageFormat.YUV_420_888, 2);
        reader.setOnImageAvailableListener(reader -> {
            Image image = reader.acquireLatestImage();
            if (image == null) {
                return;
            }
            try {
                Image.Plane[] planes = image.getPlanes();
                int w = image.getWidth();
                int h = image.getHeight();
                int cw = (w + 1) / 2;
                int ch = (h + 1) / 2;
                byte[] y = packPlane(planes[0], w, h);
                byte[] u = packPlane(planes[1], cw, ch);
                byte[] v = packPlane(planes[2], cw, ch);
                onFrame(w, h, y, u, v);
            } finally {
                image.close();
            }
        }, handler);
        display = projection.createVirtualDisplay(
                "aether-screen",
                width,
                height,
                getResources().getDisplayMetrics().densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                reader.getSurface(),
                null,
                handler);
        // The activity's job is done; the capture lives on in the
        // statics above until stopCapture().
        finish();
    }

    /**
     * Copy one YUV plane into a tightly-packed byte array of
     * {@code width} x {@code height} bytes, honouring the plane's
     * row stride and pixel stride (chroma planes may be interleaved
     * with pixel stride 2). Returns an array of exactly
     * {@code width * height} bytes.
     */
    private static byte[] packPlane(Image.Plane plane, int width, int height) {
        ByteBuffer buffer = plane.getBuffer();
        int rowStride = plane.getRowStride();
        int pixelStride = plane.getPixelStride();
        byte[] packed = new byte[width * height];
        if (pixelStride == 1 && rowStride == width) {
            buffer.get(packed);
            return packed;
        }
        for (int row = 0; row < height; row++) {
            for (int col = 0; col < width; col++) {
                packed[row * width + col] =
                        buffer.get(row * rowStride + col * pixelStride);
            }
        }
        return packed;
    }
}

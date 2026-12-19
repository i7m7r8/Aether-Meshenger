package org.aether;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;

/**
 * The service UnifiedPush distributors bind to in order to raise
 * this app to foreground importance for 5 seconds while delivering
 * a push message (spec AND_3.1.0, "Service to raise to the
 * foreground").
 *
 * <p>It does nothing but exist and hand out a binder: binding with
 * foreground importance is what raises the app, so the distributor
 * can start a foreground service from the background without
 * unrestricted battery usage rights. Declared in
 * {@code android/AndroidManifest.xml} with {@code android:exported="true"}
 * and the intent filter action
 * {@code org.unifiedpush.android.connector.RAISE_TO_FOREGROUND}.
 */
public class RaiseToForegroundService extends Service {
    private final IBinder binder = new Binder();

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }
}

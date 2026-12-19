package org.aether;

import android.content.Context;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.os.Bundle;
import android.os.Looper;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Real GPS fix for live location sharing, requested from Rust
 * over JNI ({@code crates/aether-app/src/android.rs}).
 *
 * <p>{@link #getFix(Context, long)} is the only entry point. It
 * first takes a fresh last-known GPS fix when one exists (a fix
 * the receiver produced within the last two minutes), otherwise
 * it registers a {@link LocationListener} with the system
 * {@link LocationManager} and waits — up to {@code timeoutMs} —
 * for a live fix. A GPS fix wins over a network fix; a network
 * fix is only returned when no GPS fix arrived in time. The
 * provider is reported honestly in the result, so Rust can label
 * the share "GPS" or "Network" and carry the real accuracy.
 *
 * <p>Returns {@code null} when there is no usable fix: location
 * off, no provider enabled, permission missing (the caller is
 * expected to have checked, but a race can still deny it here),
 * or the timeout elapsed with no fix. It never fabricates a
 * coordinate: a {@code null} makes Rust show an error and fall
 * back to manual entry.
 *
 * <p>Result layout: {@code double[] {latitude, longitude,
 * accuracyMetres, source, altitudeMetres}} where {@code source}
 * is {@code 1} for GPS and {@code 2} for the network provider.
 * Accuracy is the {@link Location#getAccuracy()} the receiver
 * reported. Altitude is {@link Location#getAltitude()} (metres
 * above sea level) when {@link Location#hasAltitude()} — the
 * elevation profile is drawn from it — and {@code NaN} when the
 * fix carries no height: unknown, never a fabricated 0.
 *
 * <p>No androidx, min API 26: only
 * {@code requestLocationUpdates(String, long, float,
 * LocationListener, Looper)} (API 1) and
 * {@code getLastKnownLocation} are used. {@code getCurrentLocation}
 * is deliberately not used — it needs API 30.
 */
public final class GpsFixHelper {
    /** Source code for a GPS-provider fix in the result array. */
    public static final int SOURCE_GPS = 1;
    /** Source code for a network-provider fix in the result array. */
    public static final int SOURCE_NETWORK = 2;

    /** A last-known fix older than this is stale, not a fix. */
    private static final long MAX_LAST_KNOWN_AGE_MS = 120_000;

    private GpsFixHelper() {}

    /**
     * Wait up to {@code timeoutMs} for a real location fix.
     *
     * @param context any context (the activity); only used to
     *                reach the {@link LocationManager}.
     * @param timeoutMs how long to wait for a live fix, in
     *                milliseconds. Non-positive means "last-known
     *                fix only, do not wait".
     * @return {@code {lat, lon, accuracy, source, altitude}} or {@code null}
     *         when no usable fix exists.
     */
    public static double[] getFix(Context context, long timeoutMs) {
        LocationManager manager =
                (LocationManager) context.getSystemService(Context.LOCATION_SERVICE);
        if (manager == null) {
            return null;
        }
        boolean gpsEnabled = isProviderEnabled(manager, LocationManager.GPS_PROVIDER);
        boolean networkEnabled = isProviderEnabled(manager, LocationManager.NETWORK_PROVIDER);
        if (!gpsEnabled && !networkEnabled) {
            return null;
        }

        // A fresh last-known GPS fix is a real fix the receiver
        // already produced: take it without waiting (and without
        // draining the battery on a new fix).
        double[] freshGps = freshLastKnown(manager, LocationManager.GPS_PROVIDER, SOURCE_GPS);
        if (freshGps != null) {
            return freshGps;
        }
        if (timeoutMs <= 0) {
            return freshLastKnown(manager, LocationManager.NETWORK_PROVIDER, SOURCE_NETWORK);
        }

        final AtomicReference<Location> gpsFix = new AtomicReference<>();
        final AtomicReference<Location> networkFix = new AtomicReference<>();
        final CountDownLatch gpsLatch = new CountDownLatch(1);
        LocationListener listener = new LocationListener() {
            @Override
            public void onLocationChanged(Location location) {
                if (location == null) {
                    return;
                }
                if (LocationManager.GPS_PROVIDER.equals(location.getProvider())) {
                    if (gpsFix.compareAndSet(null, location)) {
                        gpsLatch.countDown();
                    }
                } else if (LocationManager.NETWORK_PROVIDER.equals(location.getProvider())) {
                    networkFix.compareAndSet(null, location);
                }
            }

            @Override
            public void onStatusChanged(String provider, int status, Bundle extras) {}

            @Override
            public void onProviderEnabled(String provider) {}

            @Override
            public void onProviderDisabled(String provider) {}
        };

        // Callbacks arrive on the main looper: this method runs on
        // a Rust worker thread, which has no looper of its own.
        Looper looper = Looper.getMainLooper();
        boolean gpsRequested = false;
        boolean networkRequested = false;
        try {
            if (gpsEnabled) {
                manager.requestLocationUpdates(
                        LocationManager.GPS_PROVIDER, 0, 0, listener, looper);
                gpsRequested = true;
            }
            if (networkEnabled) {
                manager.requestLocationUpdates(
                        LocationManager.NETWORK_PROVIDER, 0, 0, listener, looper);
                networkRequested = true;
            }
            try {
                gpsLatch.await(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        } catch (SecurityException e) {
            // Permission was revoked between Rust's check and this
            // call: no fix, and the caller reports it honestly.
            return null;
        } finally {
            if (gpsRequested || networkRequested) {
                manager.removeUpdates(listener);
            }
        }

        // GPS wins when it arrived; otherwise a network fix that
        // arrived while waiting; otherwise a fresh last-known
        // network fix as the last resort.
        Location fix = gpsFix.get();
        if (fix != null) {
            return toResult(fix, SOURCE_GPS);
        }
        fix = networkFix.get();
        if (fix != null) {
            return toResult(fix, SOURCE_NETWORK);
        }
        return freshLastKnown(manager, LocationManager.NETWORK_PROVIDER, SOURCE_NETWORK);
    }

    private static boolean isProviderEnabled(LocationManager manager, String provider) {
        try {
            return manager.isProviderEnabled(provider);
        } catch (Exception e) {
            return false;
        }
    }

    /** A last-known fix from {@code provider}, when it is fresh and usable. */
    private static double[] freshLastKnown(
            LocationManager manager, String provider, int source) {
        Location last;
        try {
            last = manager.getLastKnownLocation(provider);
        } catch (SecurityException e) {
            return null;
        }
        if (last == null || !isUsable(last)) {
            return null;
        }
        if (System.currentTimeMillis() - last.getTime() > MAX_LAST_KNOWN_AGE_MS) {
            return null;
        }
        return toResult(last, source);
    }

    /** A location counts only with finite coordinates and a positive accuracy. */
    private static boolean isUsable(Location location) {
        return Double.isFinite(location.getLatitude())
                && Double.isFinite(location.getLongitude())
                && location.getAccuracy() > 0;
    }

    private static double[] toResult(Location location, int source) {
        return new double[] {
            location.getLatitude(),
            location.getLongitude(),
            (double) location.getAccuracy(),
            (double) source,
            location.hasAltitude() ? location.getAltitude() : Double.NaN,
        };
    }
}

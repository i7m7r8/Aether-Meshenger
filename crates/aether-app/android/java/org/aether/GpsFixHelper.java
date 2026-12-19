package org.aether;

import android.content.Context;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Looper;
import android.os.SystemClock;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Real GPS fix for live location sharing, requested from Rust
 * over JNI ({@code crates/aether-app/src/android.rs}).
 *
 * <p>{@link #getFix(Context, long)} is the only entry point. It
 * first takes a fresh last-known fix when one exists (produced
 * within the last 30 seconds, aged on the monotonic clock so a
 * wall-clock change cannot resurrect a stale fix), otherwise
 * it registers a {@link LocationListener} with the system
 * {@link LocationManager} and waits — up to {@code timeoutMs} —
 * for a live fix. Live fixes are not first-come: the first GPS
 * fix is often the worst (hundreds of metres while the receiver
 * converges), so the best fix per provider is kept and the wait
 * only ends early on a GPS fix of 20 m or better. At the
 * timeout the more accurate provider wins, with GPS preferred
 * unless the network fix is over twice as accurate (a Wi-Fi
 * access-point position can be confidently wrong). Mock
 * locations are refused: they are not a measured position.
 * The provider is reported honestly in the result, so Rust can
 * label the share "GPS" or "Network" and carry the real
 * accuracy.
 *
 * <p>Returns {@code null} when there is no usable fix: location
 * off, no provider enabled, permission missing (the caller is
 * expected to have checked, but a race can still deny it here),
 * or the timeout elapsed with no fix. It never fabricates a
 * coordinate: a {@code null} makes Rust show an error and fall
 * back to manual entry.
 *
 * <p>Result layout: {@code double[] {latitude, longitude,
 * accuracyMetres, source, altitudeMetres, fixTimeMillis}} where
 * {@code source}
 * is {@code 1} for GPS and {@code 2} for the network provider.
 * Accuracy is the {@link Location#getAccuracy()} the receiver
 * reported. Altitude is {@link Location#getAltitude()} (metres
 * above sea level) when {@link Location#hasAltitude()} — the
 * elevation profile is drawn from it — and {@code NaN} when the
 * fix carries no height: unknown, never a fabricated 0.
 * {@code fixTimeMillis} is {@link Location#getTime()} (epoch
 * millis the fix was measured): a last-known fix can be tens of
 * seconds old, and SOS location updates state that age honestly
 * instead of claiming the position is current.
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

    /**
     * A last-known fix older than this is stale, not a fix.
     * 30 s: the share update loop re-fixes every 30 s, and a
     * two-minute-old position shared as "live" understates
     * its error by however far the user moved meanwhile.
     */
    private static final long MAX_LAST_KNOWN_AGE_MS = 30_000;

    /** A live GPS fix this accurate ends the wait early. */
    private static final float GOOD_GPS_ACCURACY_M = 20f;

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

        // A fresh last-known fix is a real fix the receiver
        // already produced: take the better provider without
        // waiting (and without draining the battery on a new
        // fix). A good GPS fix is taken at once; a poor one
        // does not block waiting for a live fix to converge.
        Location lastGps = freshLastKnown(manager, LocationManager.GPS_PROVIDER);
        Location lastNetwork = freshLastKnown(manager, LocationManager.NETWORK_PROVIDER);
        if (lastGps != null && lastGps.getAccuracy() <= GOOD_GPS_ACCURACY_M) {
            return toResult(lastGps, SOURCE_GPS);
        }
        if (timeoutMs <= 0) {
            Location best = pickBest(lastGps, lastNetwork);
            return best == null ? null : toResult(best, sourceOf(best));
        }

        final AtomicReference<Location> gpsFix = new AtomicReference<>();
        final AtomicReference<Location> networkFix = new AtomicReference<>();
        final CountDownLatch gpsLatch = new CountDownLatch(1);
        LocationListener listener = new LocationListener() {
            @Override
            public void onLocationChanged(Location location) {
                if (location == null || !isUsable(location)) {
                    // An unusable live fix (no accuracy, mock,
                    // out of range) must not end the wait or
                    // poison the result: Rust would reject the
                    // whole fix even with a good network fix
                    // beside it.
                    return;
                }
                if (LocationManager.GPS_PROVIDER.equals(location.getProvider())) {
                    keepBest(gpsFix, location);
                    if (location.getAccuracy() <= GOOD_GPS_ACCURACY_M) {
                        gpsLatch.countDown();
                    }
                } else if (LocationManager.NETWORK_PROVIDER.equals(location.getProvider())) {
                    keepBest(networkFix, location);
                }
            }

            // Required on API < 30, where it is still abstract;
            // deprecated (and never called) on newer versions.
            @Override
            @SuppressWarnings("deprecation")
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

        // The best live fix per provider, falling back to the
        // fresh last-known fix of either provider; the more
        // accurate provider wins (GPS preferred unless the
        // network fix is over twice as accurate).
        Location gps = gpsFix.get() != null ? gpsFix.get() : lastGps;
        Location network = networkFix.get() != null ? networkFix.get() : lastNetwork;
        Location best = pickBest(gps, network);
        return best == null ? null : toResult(best, sourceOf(best));
    }

    private static boolean isProviderEnabled(LocationManager manager, String provider) {
        try {
            return manager.isProviderEnabled(provider);
        } catch (Exception e) {
            return false;
        }
    }

    /** A last-known fix from {@code provider}, when it is fresh and usable. */
    private static Location freshLastKnown(LocationManager manager, String provider) {
        Location last;
        try {
            last = manager.getLastKnownLocation(provider);
        } catch (SecurityException e) {
            return null;
        }
        if (last == null || !isUsable(last) || !provider.equals(last.getProvider())) {
            return null;
        }
        // Age on the monotonic clock: getTime() is wall clock,
        // so a clock change (or a fix timestamped in the
        // future) made an ancient fix look fresh forever.
        long ageMs =
                (SystemClock.elapsedRealtimeNanos() - last.getElapsedRealtimeNanos())
                        / 1_000_000;
        if (ageMs < 0 || ageMs > MAX_LAST_KNOWN_AGE_MS) {
            return null;
        }
        return last;
    }

    /** Keep {@code candidate} when it beats the stored fix. */
    private static void keepBest(AtomicReference<Location> slot, Location candidate) {
        Location current = slot.get();
        while (current == null || candidate.getAccuracy() < current.getAccuracy()) {
            if (slot.compareAndSet(current, candidate)) {
                return;
            }
            current = slot.get();
        }
    }

    /**
     * The fix to return: GPS unless the network fix is over
     * twice as accurate. Either may be null.
     */
    private static Location pickBest(Location gps, Location network) {
        if (gps == null) {
            return network;
        }
        if (network == null) {
            return gps;
        }
        return network.getAccuracy() * 2 < gps.getAccuracy() ? network : gps;
    }

    private static int sourceOf(Location location) {
        return LocationManager.GPS_PROVIDER.equals(location.getProvider())
                ? SOURCE_GPS
                : SOURCE_NETWORK;
    }

    /**
     * A location counts only as a real measured position:
     * in-range finite coordinates, a reported positive finite
     * accuracy, and not a mock location.
     */
    @SuppressWarnings("deprecation") // isFromMockProvider fallback below API 31
    private static boolean isUsable(Location location) {
        return Double.isFinite(location.getLatitude())
                && location.getLatitude() >= -90
                && location.getLatitude() <= 90
                && Double.isFinite(location.getLongitude())
                && location.getLongitude() >= -180
                && location.getLongitude() <= 180
                && location.hasAccuracy()
                && Float.isFinite(location.getAccuracy())
                && location.getAccuracy() > 0
                && !(Build.VERSION.SDK_INT >= 31
                        ? location.isMock()
                        : location.isFromMockProvider());
    }

    private static double[] toResult(Location location, int source) {
        return new double[] {
            location.getLatitude(),
            location.getLongitude(),
            (double) location.getAccuracy(),
            (double) source,
            location.hasAltitude() ? location.getAltitude() : Double.NaN,
            (double) location.getTime(),
        };
    }
}

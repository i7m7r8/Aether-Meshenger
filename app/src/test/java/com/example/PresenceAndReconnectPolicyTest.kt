package com.example

import com.example.p2p.NetworkFingerprint
import com.example.p2p.PresencePolicy
import com.example.p2p.ReconnectAction
import com.example.p2p.ReconnectPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PresenceAndReconnectPolicyTest {

    private fun fp(
        id: Long = 1L,
        wifi: Boolean = true,
        cellular: Boolean = false,
        validated: Boolean = true,
        internet: Boolean = true
    ) = NetworkFingerprint(
        networkId = id,
        hasWifi = wifi,
        hasCellular = cellular,
        hasEthernet = false,
        hasVpn = false,
        validated = validated,
        hasInternet = internet
    )

    // ---- ReconnectPolicy ----

    @Test
    fun wifiToMobileDataTriggersFullRefresh() {
        val wifi = fp(id = 10L, wifi = true, cellular = false)
        val mobile = fp(id = 11L, wifi = false, cellular = true)
        assertEquals(ReconnectAction.FULL_REFRESH, ReconnectPolicy.decide(wifi, mobile))
    }

    @Test
    fun sameNetworkNoChangeIsNone() {
        assertEquals(ReconnectAction.NONE, ReconnectPolicy.decide(fp(), fp()))
    }

    @Test
    fun firstNetworkTriggersRefresh() {
        assertEquals(ReconnectAction.FULL_REFRESH, ReconnectPolicy.decide(null, fp()))
    }

    @Test
    fun losingNetworkGoesOffline() {
        assertEquals(ReconnectAction.WENT_OFFLINE, ReconnectPolicy.decide(fp(), null))
        assertEquals(
            ReconnectAction.WENT_OFFLINE,
            ReconnectPolicy.decide(fp(), fp(id = -1L, internet = false))
        )
        assertEquals(ReconnectAction.NONE, ReconnectPolicy.decide(null, null))
    }

    @Test
    fun regainingValidatedInternetRefreshes() {
        val captive = fp(validated = false)
        assertEquals(ReconnectAction.FULL_REFRESH, ReconnectPolicy.decide(captive, fp()))
        // Losing validation alone does not tear down routes.
        assertEquals(ReconnectAction.NONE, ReconnectPolicy.decide(fp(), captive))
    }

    @Test
    fun backoffGrowsAndCaps() {
        val b0 = ReconnectPolicy.backoffMs(0, seed = 7)
        val b2 = ReconnectPolicy.backoffMs(2, seed = 7)
        val bBig = ReconnectPolicy.backoffMs(30, seed = 7)
        assertTrue(b0 >= ReconnectPolicy.BASE_BACKOFF_MS)
        assertTrue(b2 > b0)
        assertTrue(bBig <= ReconnectPolicy.MAX_BACKOFF_MS + ReconnectPolicy.MAX_BACKOFF_MS / 4)
        // Deterministic for a given seed.
        assertEquals(b2, ReconnectPolicy.backoffMs(2, seed = 7))
    }

    // ---- PresencePolicy ----

    @Test
    fun onlineWithinThresholdOnly() {
        val now = 1_000_000_000L
        assertTrue(PresencePolicy.isOnline(now - 45_000L, now))
        assertTrue(PresencePolicy.isOnline(now - PresencePolicy.ONLINE_THRESHOLD_MS, now))
        assertFalse(PresencePolicy.isOnline(now - PresencePolicy.ONLINE_THRESHOLD_MS - 1, now))
        assertFalse(PresencePolicy.isOnline(0L, now))
        assertFalse(PresencePolicy.isOnline(now + 60_000L, now))
    }

    @Test
    fun lastSeenLabels() {
        val now = 1_000_000_000L
        assertEquals(PresencePolicy.LastSeenLabel.Never, PresencePolicy.label(0L, now))
        assertEquals(PresencePolicy.LastSeenLabel.Online, PresencePolicy.label(now - 10_000L, now))
        assertEquals(
            PresencePolicy.LastSeenLabel.MinutesAgo(10),
            PresencePolicy.label(now - 10 * 60_000L, now)
        )
        assertEquals(
            PresencePolicy.LastSeenLabel.HoursAgo(5),
            PresencePolicy.label(now - 5 * 3_600_000L, now)
        )
        assertEquals(
            PresencePolicy.LastSeenLabel.Yesterday,
            PresencePolicy.label(now - 30 * 3_600_000L, now)
        )
        val old = now - 10L * 24 * 3_600_000L
        assertEquals(PresencePolicy.LastSeenLabel.OnDate(old), PresencePolicy.label(old, now))
    }
}

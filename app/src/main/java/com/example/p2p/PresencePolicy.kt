package com.example.p2p

/**
 * Pure presence / last-seen logic (unit-testable, no Android types).
 *
 * Presence is serverless and sighting-based only: a peer counts as online
 * when we have authenticated traffic from them (signed HELLO heartbeat,
 * ratchet envelope, contact frame) within [ONLINE_THRESHOLD_MS]. The
 * heartbeat runs every [HEARTBEAT_INTERVAL_MS], so the threshold tolerates
 * three missed beats (mobile-data NAT churn, brief signal loss) before a
 * peer flips to "last seen". DHT announce sightings are NOT used for
 * online: a get_peers result can be a stored announce up to ~30 minutes
 * old, which proves nothing about the peer being online now.
 */
object PresencePolicy {

    const val HEARTBEAT_INTERVAL_MS: Long = 45_000L
    const val ONLINE_THRESHOLD_MS: Long = 180_000L

    fun isOnline(lastSeenAtMs: Long, nowMs: Long): Boolean {
        if (lastSeenAtMs <= 0L) return false
        val age = nowMs - lastSeenAtMs
        // Small clock skew tolerance: a sighting stamped slightly in the
        // future still counts as online, a far-future stamp does not.
        return age in -30_000L..ONLINE_THRESHOLD_MS
    }

    /** How a last-seen timestamp should be phrased in the UI. */
    sealed interface LastSeenLabel {
        data object Online : LastSeenLabel
        data object Never : LastSeenLabel
        data object JustNow : LastSeenLabel
        data class MinutesAgo(val minutes: Int) : LastSeenLabel
        data class HoursAgo(val hours: Int) : LastSeenLabel
        data object Yesterday : LastSeenLabel
        /** Older than yesterday: UI formats [timestampMs] as a date. */
        data class OnDate(val timestampMs: Long) : LastSeenLabel
    }

    fun label(lastSeenAtMs: Long, nowMs: Long): LastSeenLabel {
        if (lastSeenAtMs <= 0L) return LastSeenLabel.Never
        if (isOnline(lastSeenAtMs, nowMs)) return LastSeenLabel.Online
        val ageMs = (nowMs - lastSeenAtMs).coerceAtLeast(0L)
        val minutes = ageMs / 60_000L
        return when {
            minutes < 1 -> LastSeenLabel.JustNow
            minutes < 60 -> LastSeenLabel.MinutesAgo(minutes.toInt())
            minutes < 24 * 60 -> LastSeenLabel.HoursAgo((minutes / 60).toInt())
            minutes < 48 * 60 -> LastSeenLabel.Yesterday
            else -> LastSeenLabel.OnDate(lastSeenAtMs)
        }
    }
}

package com.example.ui.components

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.res.stringResource
import com.example.R
import com.example.p2p.PresencePolicy
import kotlinx.coroutines.delay
import java.text.DateFormat
import java.util.Date

/** Ticking "now" so online dots / last-seen labels age without new data. */
@Composable
fun rememberNowMs(tickMs: Long = 30_000L): Long {
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(tickMs)
            now = System.currentTimeMillis()
        }
    }
    return now
}

/**
 * Localized presence label for a peer last seen at [lastSeenAtMs], or null
 * when the peer has never been sighted (show nothing rather than fake it).
 */
@Composable
fun presenceLabel(lastSeenAtMs: Long, nowMs: Long): String? =
    when (val label = PresencePolicy.label(lastSeenAtMs, nowMs)) {
        PresencePolicy.LastSeenLabel.Online -> stringResource(R.string.presence_online)
        PresencePolicy.LastSeenLabel.Never -> null
        PresencePolicy.LastSeenLabel.JustNow ->
            stringResource(R.string.presence_last_seen_just_now)
        is PresencePolicy.LastSeenLabel.MinutesAgo ->
            stringResource(R.string.presence_last_seen_minutes, label.minutes)
        is PresencePolicy.LastSeenLabel.HoursAgo ->
            stringResource(R.string.presence_last_seen_hours, label.hours)
        PresencePolicy.LastSeenLabel.Yesterday ->
            stringResource(R.string.presence_last_seen_yesterday)
        is PresencePolicy.LastSeenLabel.OnDate -> stringResource(
            R.string.presence_last_seen_date,
            DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(label.timestampMs))
        )
    }

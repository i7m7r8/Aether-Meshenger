package com.example.p2p

import java.security.MessageDigest

/**
 * Pure v1.2.0 feature/security policies (unit-testable, no Android).
 * Wire kinds added: typing (ephemeral signed A2 frame), ttl, profile,
 * reaction (per-user toggle), poll / poll_vote, pin, forward marker,
 * scheduled (local), sticker (emoji pack payload), group_admin.
 */
object FeaturePolicy {
    const val TYPING_THROTTLE_MS = 3_000L
    const val TYPING_EXPIRE_MS = 5_000L
    const val REPLAY_WINDOW_MS = 300_000L
    const val MAX_TCP_LINE_BYTES = 256 * 1024
    const val MAX_TCP_CONNS = 32
    const val MAX_FRAG_BUFFERS_PER_SENDER = 32
    /** bundleKnownPeers entry lifetime: after this, directed HELLOs
     *  re-include the bundle (periodic re-include) so a peer that lost
     *  our bundle (reinstall / DB wipe) relearns it without a NACK. */
    const val BUNDLE_KNOWN_TTL_MS = 300_000L
    /** Minimum interval between HELLO verify-fail UNKNOWN_SENDER NACKs
     *  to the same sender+endpoint (rate limit against NACK storms). */
    const val HELLO_NACK_RATE_LIMIT_MS = 5_000L
    /** Contact/secure repository handler budget: past this the frame
     *  is NACKed (sender retries) instead of hanging the ACK path. */
    const val HANDLER_TIMEOUT_MS = 3_000L
    const val MAX_PENDING_OPS = 256
    const val PENDING_OP_TTL_MS = 7L * 24 * 60 * 60 * 1000
    const val MAX_CONTACT_FRAMES_PER_MIN = 30

    fun typingShouldSend(lastSentMs: Long, nowMs: Long, enabled: Boolean): Boolean =
        enabled && nowMs - lastSentMs >= TYPING_THROTTLE_MS

    fun typingActive(receivedAtMs: Long, nowMs: Long): Boolean =
        receivedAtMs > 0 && nowMs - receivedAtMs < TYPING_EXPIRE_MS

    /** Replay gate: signed ts within window and nonce unseen. */
    fun replayAcceptable(tsMs: Long, nowMs: Long, nonceSeen: Boolean): Boolean =
        tsMs > 0 && kotlin.math.abs(nowMs - tsMs) <= REPLAY_WINDOW_MS && !nonceSeen

    /** C2: a peer-supplied messageId never becomes a path. */
    fun safeFileStem(messageId: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(messageId.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }.take(32)
    }

    fun sanitizeFileName(name: String): String {
        val base = name.substringAfterLast('/').substringAfterLast('\\')
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
            .trim('.', '_')
        return base.take(80).ifBlank { "file.bin" }
    }

    /** Strict dotted-quad parser (M1): no leading zeros, 0-255 only. */
    fun isStrictIpv4(ip: String?): Boolean {
        if (ip.isNullOrBlank()) return false
        val parts = ip.trim().split(".")
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 &&
                part.all { it.isDigit() } &&
                (part.length == 1 || part[0] != '0') &&
                (part.toIntOrNull() ?: -1) in 0..255
        }
    }

    /** Per-user reaction encoding: "emoji|nodeIdPrefix;..." plus legacy
     *  "emoji:count" rows still parse for display counts. */
    fun toggleReaction(
        current: String, emoji: String, userKey: String
    ): Pair<String, Boolean> {
        val entries = parseReactionEntries(current).toMutableList()
        val mine = "$emoji|$userKey"
        val added = if (mine in entries) {
            entries.remove(mine); false
        } else {
            entries.add(mine); true
        }
        return entries.joinToString(";") to added
    }

    fun parseReactionEntries(raw: String): List<String> =
        raw.split(";").map { it.trim() }.filter { it.contains("|") }

    fun reactionCounts(raw: String): Map<String, Int> {
        val counts = linkedMapOf<String, Int>()
        parseReactionEntries(raw).forEach { entry ->
            val emoji = entry.substringBefore("|")
            counts[emoji] = (counts[emoji] ?: 0) + 1
        }
        if (counts.isEmpty()) {
            // Legacy "🔥:2,⚡:1" display format.
            raw.split(",").forEach { part ->
                val bits = part.split(":")
                if (bits.size == 2) {
                    counts[bits[0]] = bits[1].toIntOrNull() ?: 1
                }
            }
        }
        return counts
    }

    fun reactionDisplay(raw: String): String =
        reactionCounts(raw).entries.joinToString(",") { "${it.key}:${it.value}" }

    /** Poll payload helpers: options + per-user votes encoded in the
     *  message content JSON by the repository; tally is pure. */
    fun pollTally(votes: Map<String, Int>, optionCount: Int): List<Int> {
        val tally = MutableList(optionCount.coerceAtLeast(0)) { 0 }
        votes.values.forEach { idx -> if (idx in tally.indices) tally[idx]++ }
        return tally
    }

    fun scheduledDue(scheduledAtMs: Long, nowMs: Long): Boolean =
        scheduledAtMs > 0 && scheduledAtMs <= nowMs

    fun searchMatches(query: String, title: String, body: String): Boolean {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return true
        return title.lowercase().contains(q) || body.lowercase().contains(q)
    }

    /** SAS from the full bundle hash: >=40 bits shown as emoji/hex. */
    fun sasCode(bundleA: String, bundleB: String): String {
        val (first, second) = listOf(bundleA, bundleB).sorted()
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$first|$second".toByteArray(Charsets.UTF_8))
        return digest.take(6).joinToString("") { "%02x".format(it) }
            .uppercase().chunked(4).joinToString("-")
    }

    val STICKER_PACK: List<String> = listOf(
        "😀", "😂", "🥰", "😎", "🤔", "👍", "👏", "🙏",
        "🔥", "🎉", "❤️", "💯", "🚀", "🌙", "☕", "🐱"
    )

    fun isStickerPayload(content: String): Boolean =
        content.startsWith("sticker:") &&
            content.removePrefix("sticker:") in STICKER_PACK
}

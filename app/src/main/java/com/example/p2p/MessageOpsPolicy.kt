package com.example.p2p

/**
 * Pure message edit/delete policy (v1.1.8). Shared by sender UI gating,
 * receiver application, and pending-op replay so every path agrees.
 *
 * Rules:
 *  - Only the original sender may edit/delete-for-everyone (sender-auth).
 *  - Edit window 24h from the original timestamp; receiver allows a
 *    clock-skew grace on top so a sender editing at 23:59 is not
 *    rejected by a fast receiver clock.
 *  - editedAt is monotonic: a replayed/older edit never overwrites a
 *    newer one (replay-proof against outbox retries arriving late).
 *  - Delete is idempotent and wins over edits at/after it; an edit
 *    after a delete never resurrects content.
 *  - Unknown target -> pending op, applied when the original arrives.
 */
object MessageOpsPolicy {
    const val EDIT_WINDOW_MS = 24L * 60 * 60 * 1000
    const val RECEIVER_GRACE_MS = 5L * 60 * 1000
    const val PENDING_OP_TTL_MS = 7L * 24 * 60 * 60 * 1000
    const val TOMBSTONE_PREVIEW = "This message was deleted"

    enum class Decision { APPLY, REJECT_NOT_SENDER, REJECT_WINDOW, REJECT_STALE, REJECT_DELETED, PENDING_UNKNOWN, ALREADY_DELETED }

    fun canEditLocally(isFromMe: Boolean, messageTs: Long, deletedAt: Long, nowMs: Long): Boolean =
        isFromMe && deletedAt <= 0L && nowMs - messageTs in 0..EDIT_WINDOW_MS

    fun decideEdit(
        targetKnown: Boolean,
        targetSenderNodeId: String?,
        opSenderNodeId: String,
        targetTs: Long,
        currentEditedAt: Long,
        targetDeletedAt: Long,
        editedAt: Long,
        nowMs: Long,
        receiverSide: Boolean = true
    ): Decision {
        if (!targetKnown) return Decision.PENDING_UNKNOWN
        if (targetSenderNodeId == null ||
            NodeIdPolicy.canonical(targetSenderNodeId) != NodeIdPolicy.canonical(opSenderNodeId)
        ) return Decision.REJECT_NOT_SENDER
        if (targetDeletedAt > 0L) return Decision.REJECT_DELETED
        val window = EDIT_WINDOW_MS + if (receiverSide) RECEIVER_GRACE_MS else 0L
        // editedAt is the sender-claimed edit time; bound it against the
        // original timestamp (window) and against receiver now (future
        // edits beyond grace are clock attacks / replay pre-positioning).
        if (editedAt - targetTs > window || editedAt < targetTs) return Decision.REJECT_WINDOW
        if (editedAt - nowMs > RECEIVER_GRACE_MS) return Decision.REJECT_WINDOW
        if (editedAt <= currentEditedAt) return Decision.REJECT_STALE
        return Decision.APPLY
    }

    fun decideDelete(
        targetKnown: Boolean,
        targetSenderNodeId: String?,
        opSenderNodeId: String,
        targetDeletedAt: Long,
        deletedAt: Long,
        nowMs: Long
    ): Decision {
        if (!targetKnown) return Decision.PENDING_UNKNOWN
        if (targetSenderNodeId == null ||
            NodeIdPolicy.canonical(targetSenderNodeId) != NodeIdPolicy.canonical(opSenderNodeId)
        ) return Decision.REJECT_NOT_SENDER
        if (targetDeletedAt > 0L) return Decision.ALREADY_DELETED
        if (deletedAt - nowMs > RECEIVER_GRACE_MS) return Decision.REJECT_WINDOW
        return Decision.APPLY
    }

    /** Hash-chain: edited/deleted/hidden rows skip the content hash so
     *  verification does not flag a legitimate edit as tampering. */
    fun skipContentHash(editedAt: Long, deletedAt: Long, hiddenForMe: Boolean): Boolean =
        editedAt > 0L || deletedAt > 0L || hiddenForMe

    fun previewAfter(content: String, deletedAt: Long, hiddenForMe: Boolean): String = when {
        hiddenForMe -> ""
        deletedAt > 0L -> TOMBSTONE_PREVIEW
        else -> content.take(80)
    }
}

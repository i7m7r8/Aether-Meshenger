package com.example

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CrashCaptureTest {

    @Test
    fun formatCrash_roundTripsTimestampAndTrace() {
        val text = CrashCapture.formatCrash(
            threadName = "main",
            throwable = IllegalStateException("boom-marker"),
            versionName = "1.1.2",
            versionCode = 4,
            timestampMs = 1_700_000_000_000L
        )
        assertEquals(1_700_000_000_000L, CrashCapture.parseCrashTimestamp(text))
        assertTrue(text.contains("AetherMesh 1.1.2 (code 4)"))
        assertTrue(text.contains("thread 'main'"))
        assertTrue(text.contains("boom-marker"))
        assertTrue(text.contains("IllegalStateException"))
    }

    @Test
    fun parseCrashTimestamp_rejectsGarbage() {
        assertNull(CrashCapture.parseCrashTimestamp(""))
        assertNull(CrashCapture.parseCrashTimestamp("no header here"))
        assertNull(CrashCapture.parseCrashTimestamp("timestampMs=notanumber\nrest"))
    }

    @Test
    fun formatExitReason_nativeCrashAndFgsKillAreEvidence() {
        val native = CrashCapture.formatExitReason(
            CrashCapture.REASON_CRASH_NATIVE, 6, null, 1_700_000_000_000L
        )
        assertTrue(native!!.contains("CRASH_NATIVE (signal 6)"))

        val signaled = CrashCapture.formatExitReason(
            CrashCapture.REASON_SIGNALED, 11, "segfault", 1_700_000_000_000L
        )
        assertTrue(signaled!!.contains("SIGNALED (native signal 11)"))
        assertTrue(signaled.contains("segfault"))

        // Foreground-service kill: interesting whatever the reason code.
        val fgs = CrashCapture.formatExitReason(
            13, 0,
            "ForegroundServiceDidNotStartInTimeException: did not start",
            1_700_000_000_000L
        )
        assertTrue(fgs!!.contains("foreground-service kill"))
    }

    @Test
    fun formatExitReason_benignExitsAreIgnored() {
        // USER_REQUESTED=10, USER_STOPPED=11, PACKAGE_UPDATED=16
        assertNull(CrashCapture.formatExitReason(10, 0, null, 1L))
        assertNull(CrashCapture.formatExitReason(11, 0, null, 1L))
        assertNull(CrashCapture.formatExitReason(16, 0, null, 1L))
    }

    @Test
    fun formatStage_showsLastNativeStage() {
        val text = CrashCapture.formatStage("offer-create\n1700000000000")
        assertTrue(text!!.contains("Last call stage reached: offer-create"))
        assertNull(CrashCapture.formatStage(null))
        assertNull(CrashCapture.formatStage("  "))
        assertTrue(CrashCapture.formatStage("ice-gathering-gathering")!!
            .contains("ice-gathering-gathering"))
    }
}

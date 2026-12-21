package com.example

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * User-visible crash capture, in release builds too.
 *
 * Two evidence sources, shown once on the next launch:
 * 1. An uncaught-exception handler writing thread + stack trace +
 *    timestamp + app version to filesDir/last_crash.txt before chaining
 *    to the previous handler (the process still dies as before).
 * 2. [ApplicationExitInfo] history (API 30+): native-signal deaths,
 *    ANRs and foreground-service kills leave NO Java stack trace, but
 *    the system records reason + signal + description. That is the
 *    only on-device evidence for a native WebRTC abort or an
 *    ForegroundServiceDidNotStartInTime kill, so it is surfaced here.
 */
object CrashCapture {

    private const val CRASH_FILE = "last_crash.txt"
    private const val STAGE_FILE = "call_stage.txt"
    private const val PREFS = "crash_capture"
    private const val KEY_LAST_EXIT_SHOWN_MS = "last_exit_shown_ms"

    // ApplicationExitInfo reason codes (kept as ints so the formatting
    // logic is pure and unit-testable on the JVM).
    const val REASON_SIGNALED = 2
    const val REASON_CRASH = 4
    const val REASON_CRASH_NATIVE = 5
    const val REASON_ANR = 6
    const val REASON_INITIALIZATION_FAILURE = 7
    const val REASON_EXCESSIVE_RESOURCE_USAGE = 9

    @Volatile private var installed = false

    fun install(context: Context) {
        if (installed) return
        installed = true
        val appContext = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching {
                val text = formatCrash(
                    threadName = thread.name,
                    throwable = throwable,
                    versionName = BuildConfig.VERSION_NAME,
                    versionCode = BuildConfig.VERSION_CODE,
                    timestampMs = System.currentTimeMillis()
                )
                java.io.FileOutputStream(File(appContext.filesDir, CRASH_FILE)).use { out ->
                    out.write(text.toByteArray(Charsets.UTF_8))
                    out.flush()
                    runCatching { out.fd.sync() }
                }
            }
            // Preserve the original death behaviour exactly.
            if (previous != null) {
                previous.uncaughtException(thread, throwable)
            } else {
                android.os.Process.killProcess(android.os.Process.myPid())
                kotlin.system.exitProcess(10)
            }
        }
    }

    /**
     * Persist the last native call stage reached (synchronously, with
     * fsync) before entering a native WebRTC step. A SIGSEGV leaves no
     * Java trace; on next launch the crash dialog shows this stage, which
     * pinpoints the exact native call that died. Cleared on connect.
     */
    fun markStage(context: Context, stage: String) {
        runCatching {
            val file = File(context.filesDir, STAGE_FILE)
            java.io.FileOutputStream(file).use { out ->
                out.write((stage + "\n" + System.currentTimeMillis()).toByteArray())
                out.fd.sync()
            }
        }
    }

    fun clearStage(context: Context) {
        runCatching { File(context.filesDir, STAGE_FILE).delete() }
    }

    /** Pure formatter for the persisted stage (unit-tested). */
    fun formatStage(raw: String?): String? {
        val lines = raw?.trim()?.lines().orEmpty()
        val stage = lines.firstOrNull()?.takeIf { it.isNotBlank() } ?: return null
        val ts = lines.getOrNull(1)?.toLongOrNull()
        val whenText = ts?.let {
            SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(it))
        }
        return "Last call stage reached: " + stage +
            (whenText?.let { " at " + it } ?: "")
    }

    /** Pure formatter (unit-tested). First line is machine-parseable. */
    fun formatCrash(
        threadName: String,
        throwable: Throwable,
        versionName: String,
        versionCode: Int,
        timestampMs: Long
    ): String {
        val sw = StringWriter()
        throwable.printStackTrace(PrintWriter(sw))
        val whenText = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(timestampMs))
        return buildString {
            append("timestampMs=").append(timestampMs).append('\n')
            append("AetherMesh ").append(versionName)
            append(" (code ").append(versionCode).append(") crashed at ")
            append(whenText).append(" on thread '").append(threadName).append("'\n\n")
            append(sw.toString())
        }
    }

    /** Pure parser for the timestampMs= header (unit-tested). */
    fun parseCrashTimestamp(text: String): Long? =
        text.lineSequence().firstOrNull()
            ?.takeIf { it.startsWith("timestampMs=") }
            ?.removePrefix("timestampMs=")?.trim()?.toLongOrNull()

    /**
     * Pure exit-reason formatter (unit-tested). Returns null for exits
     * that are not crash evidence (user stop, package update, ...),
     * unless the description names a foreground-service kill.
     */
    fun formatExitReason(
        reason: Int,
        status: Int,
        description: String?,
        timestampMs: Long
    ): String? {
        val fgsKill = description?.contains("ForegroundService", ignoreCase = true) == true
        val interesting = fgsKill || reason in setOf(
            REASON_SIGNALED, REASON_CRASH, REASON_CRASH_NATIVE, REASON_ANR,
            REASON_INITIALIZATION_FAILURE, REASON_EXCESSIVE_RESOURCE_USAGE
        )
        if (!interesting) return null
        val reasonName = when (reason) {
            REASON_SIGNALED -> "SIGNALED (native signal $status)"
            REASON_CRASH -> "CRASH (Java)"
            REASON_CRASH_NATIVE -> "CRASH_NATIVE (signal $status)"
            REASON_ANR -> "ANR"
            REASON_INITIALIZATION_FAILURE -> "INITIALIZATION_FAILURE"
            REASON_EXCESSIVE_RESOURCE_USAGE -> "EXCESSIVE_RESOURCE_USAGE"
            else -> "reason=$reason status=$status"
        }
        val whenText = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(timestampMs))
        return buildString {
            append("Previous process exit at ").append(whenText)
            append(": ").append(reasonName)
            if (fgsKill) append(" [foreground-service kill]")
            if (!description.isNullOrBlank()) {
                append("\nSystem description: ").append(description)
            }
        }
    }

    /**
     * Returns the report to show (Java crash file and/or a newer
     * interesting system exit record), consuming both so each is shown
     * exactly once. Null when there is nothing new.
     */
    fun consumePendingReport(context: Context): String? {
        val parts = mutableListOf<String>()
        runCatching {
            val file = File(context.filesDir, CRASH_FILE)
            if (file.exists()) {
                val text = file.readText()
                if (text.isNotBlank()) parts += text.trim()
                file.delete()
            }
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                val lastShown = prefs.getLong(KEY_LAST_EXIT_SHOWN_MS, 0L)
                val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                val exits: List<ApplicationExitInfo> =
                    am?.getHistoricalProcessExitReasons(context.packageName, 0, 8).orEmpty()
                val newest = exits
                    .filter { it.timestamp > lastShown }
                    .sortedByDescending { it.timestamp }
                var maxSeen = lastShown
                for (exit in newest) {
                    if (exit.timestamp > maxSeen) maxSeen = exit.timestamp
                    val formatted = formatExitReason(
                        reason = exit.reason,
                        status = exit.status,
                        description = exit.description,
                        timestampMs = exit.timestamp
                    )
                    if (formatted != null) {
                        parts += formatted
                        break // newest interesting exit only
                    }
                }
                if (maxSeen > lastShown) {
                    prefs.edit().putLong(KEY_LAST_EXIT_SHOWN_MS, maxSeen).apply()
                }
            }
        }
        if (parts.isNotEmpty()) {
            runCatching {
                val stageFile = File(context.filesDir, STAGE_FILE)
                if (stageFile.exists()) {
                    formatStage(stageFile.readText())?.let { parts += it }
                }
            }
        }
        runCatching { File(context.filesDir, STAGE_FILE).delete() }
        return parts.takeIf { it.isNotEmpty() }?.joinToString("\n\n---\n\n")
    }
}

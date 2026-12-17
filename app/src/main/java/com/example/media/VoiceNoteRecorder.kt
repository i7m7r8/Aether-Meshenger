package com.example.media

import android.content.Context
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.os.Build
import java.io.File

/**
 * Real on-device voice note recorder and player for Telegram-style P2P voice messages.
 */
class VoiceNoteRecorder(private val context: Context) {

    private var recorder: MediaRecorder? = null
    private var outputFile: File? = null
    private var startedAtMs: Long = 0L

    private var player: MediaPlayer? = null
    private var playingPath: String? = null

    fun startRecording(): Boolean {
        return try {
            val dir = File(context.filesDir, "voice_notes").apply { mkdirs() }
            val file = File(dir, "vn_${System.currentTimeMillis()}.m4a")
            outputFile = file

            val mr = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                MediaRecorder(context)
            } else {
                @Suppress("DEPRECATION")
                MediaRecorder()
            }
            mr.setAudioSource(MediaRecorder.AudioSource.MIC)
            mr.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
            mr.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
            mr.setAudioEncodingBitRate(96_000)
            mr.setAudioSamplingRate(44_100)
            mr.setOutputFile(file.absolutePath)
            mr.prepare()
            mr.start()

            recorder = mr
            startedAtMs = System.currentTimeMillis()
            true
        } catch (_: Exception) {
            cleanupRecorder()
            false
        }
    }

    fun stopRecording(): Pair<String, Int>? {
        val file = outputFile ?: return null
        val durationSec = (((System.currentTimeMillis() - startedAtMs) / 1000L).toInt()).coerceAtLeast(1)
        return try {
            recorder?.stop()
            cleanupRecorder()
            file.absolutePath to durationSec
        } catch (_: Exception) {
            cleanupRecorder()
            if (file.exists()) file.absolutePath to durationSec else null
        }
    }

    fun cancelRecording() {
        runCatching { recorder?.stop() }
        cleanupRecorder()
        outputFile?.delete()
        outputFile = null
    }

    fun togglePlayback(path: String, onCompleted: () -> Unit): Boolean {
        if (playingPath == path && player?.isPlaying == true) {
            stopPlayback()
            return false
        }
        stopPlayback()
        return try {
            val mp = MediaPlayer().apply {
                setDataSource(path)
                prepare()
                setOnCompletionListener {
                    stopPlayback()
                    onCompleted()
                }
                start()
            }
            player = mp
            playingPath = path
            true
        } catch (_: Exception) {
            stopPlayback()
            false
        }
    }

    fun stopPlayback() {
        runCatching { player?.stop() }
        runCatching { player?.release() }
        player = null
        playingPath = null
    }

    private fun cleanupRecorder() {
        runCatching { recorder?.release() }
        recorder = null
    }
}

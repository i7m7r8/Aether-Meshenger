package com.example.media

import android.annotation.SuppressLint
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlin.math.sqrt

class P2pAudioStreamer {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var captureJob: Job? = null
    private var audioTrack: AudioTrack? = null

    @Volatile
    var currentMicAmplitude: Float = 0f
        private set

    fun start(
        isMuted: () -> Boolean,
        onAmplitude: (Float) -> Unit,
        onSendAudioFrame: (ByteArray) -> Unit
    ) {
        stop()
        ensureAudioTrack()
        captureJob = scope.launch {
            val minBuf = AudioRecord.getMinBufferSize(
                SAMPLE_RATE,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT
            ).coerceAtLeast(FRAME_BYTES)

            @SuppressLint("MissingPermission")
            val recorder = runCatching {
                AudioRecord(
                    MediaRecorder.AudioSource.VOICE_COMMUNICATION,
                    SAMPLE_RATE,
                    AudioFormat.CHANNEL_IN_MONO,
                    AudioFormat.ENCODING_PCM_16BIT,
                    minBuf
                )
            }.getOrNull() ?: return@launch

            if (recorder.state != AudioRecord.STATE_INITIALIZED) {
                runCatching { recorder.release() }
                return@launch
            }

            runCatching {
                recorder.startRecording()
                val shortBuf = ShortArray(FRAME_BYTES / 2)
                val byteBuf = ByteArray(FRAME_BYTES)
                while (isActive) {
                    val readShorts = recorder.read(shortBuf, 0, shortBuf.size)
                    if (readShorts > 0) {
                        if (isMuted()) {
                            currentMicAmplitude = 0f
                            onAmplitude(0f)
                        } else {
                            var sum = 0.0
                            for (i in 0 until readShorts) {
                                val s = shortBuf[i].toInt()
                                sum += s.toDouble() * s.toDouble()
                                byteBuf[i * 2] = (s and 0xFF).toByte()
                                byteBuf[i * 2 + 1] = ((s shr 8) and 0xFF).toByte()
                            }
                            val rms = sqrt(sum / readShorts).toFloat()
                            val amp = (rms / 6000f).coerceIn(0f, 1f)
                            currentMicAmplitude = amp
                            onAmplitude(amp)
                            onSendAudioFrame(byteBuf.copyOf(readShorts * 2))
                        }
                    }
                }
            }
            runCatching { recorder.stop() }
            runCatching { recorder.release() }
        }
    }

    fun playIncomingPcm(pcm16Bytes: ByteArray) {
        val track = ensureAudioTrack() ?: return
        runCatching {
            track.write(pcm16Bytes, 0, pcm16Bytes.size)
        }
    }

    private fun ensureAudioTrack(): AudioTrack? {
        audioTrack?.let { if (it.state == AudioTrack.STATE_INITIALIZED) return it }
        val minBuf = AudioTrack.getMinBufferSize(
            SAMPLE_RATE,
            AudioFormat.CHANNEL_OUT_MONO,
            AudioFormat.ENCODING_PCM_16BIT
        ).coerceAtLeast(FRAME_BYTES * 2)
        val track = runCatching {
            AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build()
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(SAMPLE_RATE)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build()
                )
                .setBufferSizeInBytes(minBuf)
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build()
        }.getOrNull() ?: return null
        if (track.state == AudioTrack.STATE_INITIALIZED) {
            runCatching { track.play() }
            audioTrack = track
            return track
        }
        runCatching { track.release() }
        return null
    }

    fun stop() {
        captureJob?.cancel()
        captureJob = null
        currentMicAmplitude = 0f
        runCatching {
            audioTrack?.stop()
            audioTrack?.release()
        }
        audioTrack = null
    }

    companion object {
        private const val SAMPLE_RATE = 16_000
        private const val FRAME_BYTES = 640
    }
}

package com.example.update

import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.zip.GZIPInputStream

/**
 * Applies an AEDLT001 delta patch (see tools/make_delta.py) to the installed
 * APK, reconstructing the new APK byte-for-byte so its v2/v3 signature stays
 * valid. Returns false on any format/hash/size mismatch; callers then fall
 * back to downloading the full APK. Never installs anything itself.
 */
object DeltaPatch {

    private val MAGIC = "AEDLT001".toByteArray(Charsets.US_ASCII)

    fun apply(oldApk: File, patchFile: File, outFile: File): Boolean {
        val result = try {
            DataInputStream(
                BufferedInputStream(GZIPInputStream(FileInputStream(patchFile)))
            ).use { input ->
                val magic = ByteArray(MAGIC.size)
                input.readFully(magic)
                if (!magic.contentEquals(MAGIC)) return false
                val newSize = input.readLong()
                if (newSize <= 0 || newSize > 512L * 1024 * 1024) return false
                val expectedSha = ByteArray(32)
                input.readFully(expectedSha)

                val digest = MessageDigest.getInstance("SHA-256")
                var written = 0L
                RandomAccessFile(oldApk, "r").use { old ->
                    FileOutputStream(outFile).buffered().use { out ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            when (input.readUnsignedByte()) {
                                0 -> {
                                    out.flush()
                                    return written == newSize &&
                                        digest.digest().contentEquals(expectedSha)
                                }
                                1 -> { // COPY offset,length from old APK
                                    val offset = input.readLong()
                                    var remaining = input.readInt()
                                    if (offset < 0 || remaining < 0 ||
                                        offset + remaining > old.length()
                                    ) return false
                                    old.seek(offset)
                                    while (remaining > 0) {
                                        val n = old.read(
                                            buffer, 0, minOf(buffer.size, remaining)
                                        )
                                        if (n <= 0) return false
                                        out.write(buffer, 0, n)
                                        digest.update(buffer, 0, n)
                                        written += n
                                        remaining -= n
                                    }
                                }
                                2 -> { // DATA literal bytes
                                    var remaining = input.readInt()
                                    if (remaining < 0) return false
                                    while (remaining > 0) {
                                        val n = input.read(
                                            buffer, 0, minOf(buffer.size, remaining)
                                        )
                                        if (n <= 0) return false
                                        out.write(buffer, 0, n)
                                        digest.update(buffer, 0, n)
                                        written += n
                                        remaining -= n
                                    }
                                }
                                else -> return false
                            }
                            if (written > newSize) return false
                        }
                    }
                }
            }
            false
        } catch (e: Exception) {
            outFile.delete()
            false
        }
        return result
    }

    fun sha256Hex(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).buffered().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n <= 0) break
                digest.update(buffer, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}

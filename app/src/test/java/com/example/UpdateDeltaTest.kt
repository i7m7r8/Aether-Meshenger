package com.example

import com.example.update.DeltaPatch
import com.example.update.UpdateManager
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.zip.GZIPOutputStream
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class UpdateDeltaTest {

    private fun makePatch(old: ByteArray, new: ByteArray): ByteArray {
        // Hand-built AEDLT001: copy first half from old, literal rest.
        val half = minOf(old.size, new.size) / 2
        val raw = ByteArrayOutputStream()
        DataOutputStream(raw).use { out ->
            out.write("AEDLT001".toByteArray(Charsets.US_ASCII))
            out.writeLong(new.size.toLong())
            out.write(MessageDigest.getInstance("SHA-256").digest(new))
            if (half > 0) {
                out.writeByte(1)
                out.writeLong(0)
                out.writeInt(half)
            }
            val rest = new.size - half
            if (rest > 0) {
                out.writeByte(2)
                out.writeInt(rest)
                out.write(new, half, rest)
            }
            out.writeByte(0)
        }
        val gz = ByteArrayOutputStream()
        GZIPOutputStream(gz).use { it.write(raw.toByteArray()) }
        return gz.toByteArray()
    }

    @Test
    fun deltaApplyReconstructsNewFile() {
        val old = ByteArray(100_000) { (it * 31 % 251).toByte() }
        val new = old.copyOf()
        for (i in 60_000 until 70_000) new[i] = 7
        val dir = java.nio.file.Files.createTempDirectory("aether-test").toFile()
        val oldFile = File(dir, "old.apk").apply { writeBytes(old) }
        val patchFile = File(dir, "patch.aedelta").apply { writeBytes(makePatch(old, new)) }
        val outFile = File(dir, "new.apk")
        assertTrue(DeltaPatch.apply(oldFile, patchFile, outFile))
        assertArrayEquals(new, outFile.readBytes())
    }

    @Test
    fun deltaApplyRejectsCorruptPatch() {
        val old = ByteArray(10_000) { it.toByte() }
        val new = ByteArray(10_000) { (it + 1).toByte() }
        val patch = makePatch(old, new)
        patch[patch.size - 5] = (patch[patch.size - 5] + 1).toByte()
        val dir = java.nio.file.Files.createTempDirectory("aether-test").toFile()
        val oldFile = File(dir, "old.apk").apply { writeBytes(old) }
        val patchFile = File(dir, "patch.aedelta").apply { writeBytes(patch) }
        assertFalse(DeltaPatch.apply(oldFile, patchFile, File(dir, "new.apk")))
    }

    @Test
    fun manifestParsePicksSupportedAbiAndDelta() {
        val manifest = JSONObject(
            """
            {
              "versionCode": 3,
              "versionName": "1.2.0",
              "tag": "v1.2.0",
              "changelog": "fixes",
              "assets": [
                {"abi":"x86_64","file":"a-x86.apk","size":10,"sha256":"aa","url":"https://x/x86"},
                {"abi":"arm64-v8a","file":"a-arm.apk","size":20,"sha256":"bb","url":"https://x/arm",
                 "delta":{"file":"a-arm.aedelta","size":3,"url":"https://x/d",
                          "fromVersionCode":2,"fromSha256":"cc"}}
              ]
            }
            """.trimIndent()
        )
        val update = UpdateManager.parseManifest(
            manifest, "v1.2.0", "", listOf("arm64-v8a", "armeabi-v7a")
        )
        assertNotNull(update)
        assertEquals(3, update!!.versionCode)
        assertEquals("arm64-v8a", update.asset.abi)
        assertEquals(3L, update.asset.deltaSize)
        assertEquals(2, update.asset.deltaFromVersionCode)
        assertTrue(UpdateManager.isNewer(3, 2))
        assertFalse(UpdateManager.isNewer(2, 2))
        assertNull(
            UpdateManager.parseManifest(manifest, "v1.2.0", "", listOf("mips"))
        )
    }
}

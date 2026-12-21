package com.example

import com.example.p2p.FeaturePolicy
import com.example.p2p.FragPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class V121FragCapTest {

    @Test
    fun fragIdDeterministic() {
        val frame = "A2|SECURE|abc|payload|sig"
        assertEquals(FragPolicy.fragIdFor(frame), FragPolicy.fragIdFor(frame))
        assertEquals(16, FragPolicy.fragIdFor(frame).length)
        assertNotEquals(FragPolicy.fragIdFor(frame), FragPolicy.fragIdFor(frame + "x"))
    }

    @Test
    fun parseFragRequiresCanonicalSender() {
        assertNull(FragPolicy.parseFrag("A2|FRAG|node|f1|0|2|chunk"))
        val sender = "0123456789abcdef0123456789abcdef01234567"
        val parsed = FragPolicy.parseFrag(
            FragPolicy.buildFrag(sender.uppercase(), "f1", 0, 2, "chunk")
        )!!
        assertEquals(sender, parsed.senderNodeId)
    }

    @Test
    fun fragCapAndExpiry() {
        assertEquals(32, FeaturePolicy.MAX_FRAG_BUFFERS_PER_SENDER)
        assertTrue(FragPolicy.FRAG_EXPIRY_MS in 10_000L..30_000L)
        assertTrue(FragPolicy.FRAG_TOMBSTONE_MS >= 60_000L)
    }
}

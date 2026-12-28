package net.bionicloud.knock

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanTest {
    private val link = "knock://203.0.113.7:8443/invite/Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXU/bmV0d29ya25ldHdvcmtuZXR3b3JrbmV0d29ya25ldHc/c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U"

    /** A camera picture of [text] as a QR code: grey, with the code somewhere in the middle. */
    private fun picture(text: String, dark: Int, light: Int): Triple<ByteArray, Int, Int> {
        val code = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 360, 360)
        val width = 640
        val height = 480
        val grey = ByteArray(width * height) { light.toByte() }
        for (y in 0 until code.height) for (x in 0 until code.width) {
            if (code.get(x, y)) grey[(y + 60) * width + x + 140] = dark.toByte()
        }
        return Triple(grey, width, height)
    }

    @Test
    fun readsALink() {
        val (grey, width, height) = picture(link, dark = 20, light = 230)
        assertEquals(link, readCode(grey, width, height))
    }

    @Test
    fun readsLightOnDark() {
        val (grey, width, height) = picture(link, dark = 230, light = 20)
        assertEquals(link, readCode(grey, width, height))
    }

    @Test
    fun findsNothingInAnEmptyPicture() {
        assertNull(readCode(ByteArray(640 * 480) { 128.toByte() }, 640, 480))
    }

    @Test
    fun knowsALink() {
        assertTrue(looksLikeLink(" $link\n"))
        assertFalse(looksLikeLink("https://example.com/"))
        assertFalse(looksLikeLink("WIFI:S:home;T:WPA;P:secret;;"))
    }
}

package net.bionicloud.knock

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.util.concurrent.Executors

// Scanning a link that a computer shows as a QR code. The picture is read on
// the phone and goes nowhere: nothing here stores it or sends it.

/**
 * Reads a QR code out of a grey picture: one byte of brightness for each
 * point, row after row. It returns what the code says, or null if there is
 * none to be read. A code that is light on dark is read too.
 */
internal fun readCode(grey: ByteArray, width: Int, height: Int): String? {
    val picture = PlanarYUVLuminanceSource(grey, width, height, 0, 0, width, height, false)
    val hints = mapOf<DecodeHintType, Any>(DecodeHintType.TRY_HARDER to true, DecodeHintType.CHARACTER_SET to "UTF-8")
    for (source in listOf<LuminanceSource>(picture, picture.invert())) {
        try {
            return QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), hints).text
        } catch (_: ReaderException) {
            // No code in this picture, or one that could not be read: the next picture may do.
        }
    }
    return null
}

/** Whether a scanned text is worth showing as a link. What kind of link it is, the join screen says. */
internal fun looksLikeLink(text: String) = text.trim().startsWith("knock://")

/** Looks for a code in each picture the camera takes. */
private class CodeReader(private val read: (String) -> Unit) : ImageAnalysis.Analyzer {
    override fun analyze(image: ImageProxy) {
        image.use {
            // The first plane of a camera picture is its brightness, which is all a QR code needs.
            val plane = it.planes[0]
            val width = it.width
            val height = it.height
            val bytes = plane.buffer
            val grey = ByteArray(width * height)
            if (plane.rowStride == width) {
                bytes.get(grey, 0, minOf(grey.size, bytes.remaining()))
            } else {
                for (row in 0 until height) {
                    bytes.position(row * plane.rowStride)
                    bytes.get(grey, row * width, minOf(width, bytes.remaining()))
                }
            }
            readCode(grey, width, height)?.let(read)
        }
    }
}

/** The camera, looking for a link. [found] gets the link; [close] is asked for when the person gives up. */
@Composable
fun Scan(found: (String) -> Unit, close: () -> Unit) {
    val context = LocalContext.current
    var allowed by remember { mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) }
    var refused by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<String?>(null) }
    var other by remember { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        allowed = it
        refused = !it
    }
    LaunchedEffect(Unit) { if (!allowed) ask.launch(Manifest.permission.CAMERA) }

    Dialog(onDismissRequest = close, properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
        Box(Modifier.fillMaxSize().background(Color.Black)) {
            if (allowed && problem == null) {
                Camera(
                    read = { text -> if (looksLikeLink(text)) found(text.trim()) else other = true },
                    failed = { problem = "The camera could not be opened. You can paste the link instead." },
                )
                // Where to hold the code. The whole picture is read, so this is only a help to aim.
                Box(Modifier.align(Alignment.Center).size(250.dp).border(2.dp, Color.White.copy(alpha = .85f), RoundedCornerShape(28.dp)))
            }
            Column(
                Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing).padding(horizontal = 24.dp, vertical = 24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text("Scan a code", color = Color.White, fontSize = 22.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.semantics { heading() })
                Spacer(Modifier.height(8.dp))
                Text(
                    when {
                        problem != null -> problem!!
                        refused -> "knock may not use the camera. Allow it in this phone's settings under Apps, or paste the link instead."
                        !allowed -> "knock asks for the camera only to read the code."
                        other -> "That code is not a knock link. Ask your admin for the code of a join link or an invite."
                        else -> "Point the camera at the code on your admin's screen."
                    },
                    color = Color.White.copy(alpha = .85f), fontSize = 15.sp, lineHeight = 21.sp, textAlign = TextAlign.Center,
                )
                Spacer(Modifier.weight(1f))
                Box(
                    Modifier.fillMaxWidth().heightIn(min = 52.dp).clip(RoundedCornerShape(14.dp)).background(Color.White.copy(alpha = .16f))
                        .clickable(role = Role.Button, onClick = close),
                    contentAlignment = Alignment.Center,
                ) {
                    Text("Close", color = Color.White, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
private fun Camera(read: (String) -> Unit, failed: () -> Unit) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val onRead by rememberUpdatedState(read)
    val onFailed by rememberUpdatedState(failed)
    val view = remember { PreviewView(context).apply { scaleType = PreviewView.ScaleType.FILL_CENTER } }

    DisposableEffect(owner) {
        val main = ContextCompat.getMainExecutor(context)
        val worker = Executors.newSingleThreadExecutor()
        val waiting = ProcessCameraProvider.getInstance(context)
        var cameras: ProcessCameraProvider? = null
        var done = false
        waiting.addListener({
            if (done) return@addListener
            try {
                val provider = waiting.get()
                cameras = provider
                val preview = Preview.Builder().build().also { it.setSurfaceProvider(view.surfaceProvider) }
                val pictures = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
                pictures.setAnalyzer(worker, CodeReader { text -> main.execute { if (!done) onRead(text) } })
                val lens = if (provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)) CameraSelector.DEFAULT_BACK_CAMERA else CameraSelector.DEFAULT_FRONT_CAMERA
                provider.unbindAll()
                provider.bindToLifecycle(owner, lens, preview, pictures)
            } catch (_: Exception) {
                onFailed()
            }
        }, main)
        onDispose {
            done = true
            cameras?.unbindAll()
            worker.shutdown()
        }
    }
    AndroidView(factory = { view }, modifier = Modifier.fillMaxSize())
}

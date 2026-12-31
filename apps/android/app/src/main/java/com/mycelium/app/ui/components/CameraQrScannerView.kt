package com.mycelium.app.ui.components

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.RectF
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.SystemClock
import android.util.Size
import android.view.Surface
import android.view.TextureView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.abs
import kotlin.math.max

private const val SCAN_WIDTH = 640
private const val SCAN_HEIGHT = 480
private const val MIN_DECODE_INTERVAL_MS = 105L // ~9.5 fps max
internal const val CAMERA_BASE_RETRY_BACKOFF_MS = 1_500L
internal const val CAMERA_MAX_RETRY_BACKOFF_MS = 12_000L
private val VIEWFINDER_ACCENT_COLOR = Color(0xFF1185FE)

/**
 * Zero-dependency Camera2 live QR code scanner embedded cleanly in Jetpack Compose.
 *
 * Streams 640x480 YUV_420_888 frames on a dedicated background [HandlerThread], extracts the
 * Y-luminance plane without intermediate bitmap allocation, and decodes QR symbols via
 * [MyceliumNativeBridge.decodeQrLuminance].
 */
@Composable
fun CameraQrScannerView(
    onQrDetected: (String) -> Unit,
    modifier: Modifier = Modifier,
    acceptPredicate: (String) -> Boolean = { true },
    onQrRejected: ((String) -> Unit)? = null,
    rearmEpoch: Long = 0L,
) {
    val context = LocalContext.current
    val currentOnQrDetected by rememberUpdatedState(onQrDetected)
    val currentAcceptPredicate by rememberUpdatedState(acceptPredicate)
    val currentOnQrRejected by rememberUpdatedState(onQrRejected)

    val sessionHolder = remember(context) {
        Camera2QrSessionHolder(
            context = context.applicationContext ?: context,
            acceptPredicate = { candidate -> currentAcceptPredicate(candidate) },
            onDetectedMain = { detectedText ->
                currentOnQrDetected(detectedText)
            },
            onRejectedMain = { rejectedText ->
                currentOnQrRejected?.invoke(rejectedText)
            },
        )
    }

    LaunchedEffect(rearmEpoch) {
        if (rearmEpoch > 0L) {
            sessionHolder.rearmScan()
        }
    }

    DisposableEffect(sessionHolder) {
        onDispose {
            sessionHolder.close()
        }
    }

    Box(
        modifier = modifier
            .clip(RoundedCornerShape(22.dp))
            .background(Color(0xFF0F1419)),
    ) {
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                TextureView(ctx).apply {
                    isOpaque = true
                    surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                        override fun onSurfaceTextureAvailable(
                            surface: SurfaceTexture,
                            width: Int,
                            height: Int,
                        ) {
                            sessionHolder.attachAndOpen(this@apply, width, height)
                        }

                        override fun onSurfaceTextureSizeChanged(
                            surface: SurfaceTexture,
                            width: Int,
                            height: Int,
                        ) {
                            sessionHolder.updateTransform(this@apply, width, height)
                        }

                        override fun onSurfaceTextureDestroyed(surface: SurfaceTexture): Boolean {
                            // Transition to Detached (NOT terminal Disposed) so surface reattach reopens cleanly.
                            sessionHolder.detachSurface()
                            return true
                        }

                        override fun onSurfaceTextureUpdated(surface: SurfaceTexture) = Unit
                    }
                }
            },
            update = { view ->
                if (view.isAvailable && view.width > 0 && view.height > 0) {
                    sessionHolder.attachAndOpen(view, view.width, view.height)
                }
            },
        )

        // Sleek rounded sky-blue corner viewfinder overlay
        Canvas(modifier = Modifier.fillMaxSize()) {
            val side = minOf(size.width, size.height) * 0.68f
            val left = (size.width - side) * 0.5f
            val top = (size.height - side) * 0.5f
            val right = left + side
            val bottom = top + side

            val arm = side * 0.17f
            val cornerRadius = 18.dp.toPx()
            val strokeWidth = 3.5.dp.toPx()
            val stroke = Stroke(
                width = strokeWidth,
                cap = StrokeCap.Round,
                join = StrokeJoin.Round,
            )

            // Subtle dark vignette border inside frame for contrast on bright rooms
            drawRoundRect(
                color = Color.White.copy(alpha = 0.18f),
                topLeft = Offset(left, top),
                size = androidx.compose.ui.geometry.Size(side, side),
                cornerRadius = androidx.compose.ui.geometry.CornerRadius(cornerRadius, cornerRadius),
                style = Stroke(width = 1.dp.toPx()),
            )

            // Top-left corner bracket
            val tl = Path().apply {
                moveTo(left, top + arm)
                lineTo(left, top + cornerRadius)
                quadraticTo(left, top, left + cornerRadius, top)
                lineTo(left + arm, top)
            }
            drawPath(path = tl, color = VIEWFINDER_ACCENT_COLOR, style = stroke)

            // Top-right corner bracket
            val tr = Path().apply {
                moveTo(right - arm, top)
                lineTo(right - cornerRadius, top)
                quadraticTo(right, top, right, top + cornerRadius)
                lineTo(right, top + arm)
            }
            drawPath(path = tr, color = VIEWFINDER_ACCENT_COLOR, style = stroke)

            // Bottom-left corner bracket
            val bl = Path().apply {
                moveTo(left, bottom - arm)
                lineTo(left, bottom - cornerRadius)
                quadraticTo(left, bottom, left + cornerRadius, bottom)
                lineTo(left + arm, bottom)
            }
            drawPath(path = bl, color = VIEWFINDER_ACCENT_COLOR, style = stroke)

            // Bottom-right corner bracket
            val br = Path().apply {
                moveTo(right - arm, bottom)
                lineTo(right - cornerRadius, bottom)
                quadraticTo(right, bottom, right, bottom - cornerRadius)
                lineTo(right, bottom - arm)
            }
            drawPath(path = br, color = VIEWFINDER_ACCENT_COLOR, style = stroke)
        }
    }
}

/**
 * Extracts the Y-luminance plane from a YUV_420_888 [ByteBuffer].
 */
internal fun extractYPlaneLuminance(
    buffer: ByteBuffer,
    width: Int,
    height: Int,
    rowStride: Int,
    pixelStride: Int,
): Pair<ByteArray, Int> {
    if (width <= 0 || height <= 0) return ByteArray(0) to 0
    val dup = buffer.duplicate()
    dup.rewind()

    return if (pixelStride == 1 && rowStride >= width) {
        val out = ByteArray(rowStride * height)
        val toCopy = minOf(dup.remaining(), out.size)
        if (toCopy > 0) {
            dup.get(out, 0, toCopy)
        }
        out to rowStride
    } else {
        val safePixelStride = pixelStride.coerceAtLeast(1)
        val safeRowStride = rowStride.coerceAtLeast(width * safePixelStride)
        val out = ByteArray(width * height)
        val limit = dup.limit()
        for (row in 0 until height) {
            val srcRowBase = row * safeRowStride
            val dstRowBase = row * width
            for (col in 0 until width) {
                val srcIdx = srcRowBase + col * safePixelStride
                out[dstRowBase + col] = if (srcIdx in 0 until limit) dup.get(srcIdx) else 0
            }
        }
        out to width
    }
}

internal sealed interface CameraLifecycle {
    data object Detached : CameraLifecycle

    data class Opening(
        val gen: Long,
        val handlerThread: HandlerThread? = null,
        val backgroundHandler: Handler? = null,
        val imageReader: ImageReader? = null,
        val previewSurface: Surface? = null,
        val cameraDevice: CameraDevice? = null,
    ) : CameraLifecycle

    data class Active(
        val gen: Long,
        val handlerThread: HandlerThread? = null,
        val backgroundHandler: Handler? = null,
        val imageReader: ImageReader? = null,
        val previewSurface: Surface? = null,
        val cameraDevice: CameraDevice? = null,
        val captureSession: CameraCaptureSession? = null,
        val scanArmed: Boolean = true,
    ) : CameraLifecycle

    data class Failed(
        val backoffUntilMs: Long,
        val consecutiveFailures: Int = 1,
    ) : CameraLifecycle

    data object Disposed : CameraLifecycle
}

internal fun computeCameraRetryBackoffMs(consecutiveFailures: Int): Long {
    val shift = (consecutiveFailures - 1).coerceIn(0, 3)
    return (CAMERA_BASE_RETRY_BACKOFF_MS * (1L shl shift)).coerceAtMost(CAMERA_MAX_RETRY_BACKOFF_MS)
}

internal class Camera2QrSessionHolder(
    private val context: Context,
    private val acceptPredicate: (String) -> Boolean = { true },
    private val onDetectedMain: (String) -> Unit,
    private val onRejectedMain: ((String) -> Unit)? = null,
    private val clockMs: () -> Long = SystemClock::elapsedRealtime,
    private val postToMain: (() -> Unit) -> Unit = { block ->
        val mainLooper = Looper.getMainLooper()
        if (mainLooper != null) {
            Handler(mainLooper).post(block)
        } else {
            block()
        }
    },
) : AutoCloseable {

    private val lock = Any()
    private var generationCounter: Long = 0L
    @Volatile internal var lifecycle: CameraLifecycle = CameraLifecycle.Detached
        private set
    private var consecutiveFailures: Int = 0

    private val isDecodingFrame = AtomicBoolean(false)
    private val lastDecodeTimestampMs = AtomicLong(0L)
    private val lastRejectedNoticeMs = AtomicLong(0L)
    private var chosenPreviewSize: Size = Size(SCAN_WIDTH, SCAN_HEIGHT)
    private var sensorOrientation: Int = 90

    private data class ReleasedHandles(
        val captureSession: CameraCaptureSession? = null,
        val cameraDevice: CameraDevice? = null,
        val imageReader: ImageReader? = null,
        val previewSurface: Surface? = null,
        val handlerThread: HandlerThread? = null,
    ) {
        fun closeAll() {
            runCatching { captureSession?.stopRepeating() }
            runCatching { captureSession?.close() }
            runCatching { cameraDevice?.close() }
            runCatching { imageReader?.setOnImageAvailableListener(null, null) }
            runCatching { imageReader?.close() }
            runCatching { previewSurface?.release() }
            runCatching { handlerThread?.quitSafely() }
        }
    }

    private fun extractHandlesLocked(state: CameraLifecycle): ReleasedHandles = when (state) {
        is CameraLifecycle.Opening -> ReleasedHandles(
            cameraDevice = state.cameraDevice,
            imageReader = state.imageReader,
            previewSurface = state.previewSurface,
            handlerThread = state.handlerThread,
        )
        is CameraLifecycle.Active -> ReleasedHandles(
            captureSession = state.captureSession,
            cameraDevice = state.cameraDevice,
            imageReader = state.imageReader,
            previewSurface = state.previewSurface,
            handlerThread = state.handlerThread,
        )
        CameraLifecycle.Detached,
        is CameraLifecycle.Failed,
        CameraLifecycle.Disposed,
        -> ReleasedHandles()
    }

    internal fun canAttemptOpenNow(): Boolean = synchronized(lock) {
        when (val cur = lifecycle) {
            CameraLifecycle.Detached -> true
            is CameraLifecycle.Failed -> clockMs() >= cur.backoffUntilMs
            is CameraLifecycle.Opening,
            is CameraLifecycle.Active,
            CameraLifecycle.Disposed,
            -> false
        }
    }

    internal fun beginOpeningForTest(): Long? = synchronized(lock) {
        when (val cur = lifecycle) {
            CameraLifecycle.Detached -> {
                val gen = ++generationCounter
                lifecycle = CameraLifecycle.Opening(gen = gen)
                gen
            }
            is CameraLifecycle.Failed -> {
                if (clockMs() < cur.backoffUntilMs) {
                    null
                } else {
                    val gen = ++generationCounter
                    lifecycle = CameraLifecycle.Opening(gen = gen)
                    gen
                }
            }
            else -> null
        }
    }

    internal fun markActiveForTest(gen: Long, camera: CameraDevice? = null): Boolean = synchronized(lock) {
        val cur = lifecycle as? CameraLifecycle.Opening ?: return false
        if (cur.gen != gen) return false
        consecutiveFailures = 0
        lifecycle = CameraLifecycle.Active(
            gen = gen,
            handlerThread = cur.handlerThread,
            backgroundHandler = cur.backgroundHandler,
            imageReader = cur.imageReader,
            previewSurface = cur.previewSurface,
            cameraDevice = camera ?: cur.cameraDevice,
            captureSession = null,
            scanArmed = true,
        )
        true
    }

    fun rearmScan(): Boolean = synchronized(lock) {
        val cur = lifecycle as? CameraLifecycle.Active ?: return false
        if (!cur.scanArmed) {
            lifecycle = cur.copy(scanArmed = true)
        }
        true
    }

    fun detachSurface() {
        val released: ReleasedHandles
        synchronized(lock) {
            if (lifecycle is CameraLifecycle.Disposed) return
            generationCounter++
            consecutiveFailures = 0
            released = extractHandlesLocked(lifecycle)
            lifecycle = CameraLifecycle.Detached
        }
        released.closeAll()
    }

    internal fun failSession(
        expectedGen: Long,
        expectedCamera: CameraDevice? = null,
    ): Boolean {
        val released: ReleasedHandles
        synchronized(lock) {
            val cur = lifecycle
            val curGen: Long
            val curCamera: CameraDevice?
            when (cur) {
                is CameraLifecycle.Opening -> {
                    curGen = cur.gen
                    curCamera = cur.cameraDevice
                }
                is CameraLifecycle.Active -> {
                    curGen = cur.gen
                    curCamera = cur.cameraDevice
                }
                else -> return false
            }
            if (curGen != expectedGen) return false
            if (expectedCamera != null && curCamera != null && curCamera !== expectedCamera) {
                return false
            }
            released = extractHandlesLocked(cur)
            consecutiveFailures = (consecutiveFailures + 1).coerceAtMost(8)
            val backoff = computeCameraRetryBackoffMs(consecutiveFailures)
            lifecycle = CameraLifecycle.Failed(
                backoffUntilMs = clockMs() + backoff,
                consecutiveFailures = consecutiveFailures,
            )
        }
        released.closeAll()
        return true
    }

    internal fun handleDecodedCandidate(expectedGen: Long, rawDecodedText: String): Boolean {
        val decodedText = rawDecodedText.trim()
        if (decodedText.isBlank()) return false
        val accepted = acceptPredicate(decodedText)
        if (!accepted) {
            // Auto-rearm / stay armed when QR validation rejects an invalid QR code!
            val stillActive = synchronized(lock) {
                val cur = lifecycle as? CameraLifecycle.Active
                if (cur != null && cur.gen == expectedGen) {
                    if (!cur.scanArmed) {
                        lifecycle = cur.copy(scanArmed = true)
                    }
                    true
                } else {
                    false
                }
            }
            if (stillActive && onRejectedMain != null) {
                val now = clockMs()
                val prevNotice = lastRejectedNoticeMs.get()
                if (now - prevNotice >= 1_200L && lastRejectedNoticeMs.compareAndSet(prevNotice, now)) {
                    postToMain {
                        val validNow = synchronized(lock) {
                            val cur = lifecycle as? CameraLifecycle.Active
                            cur != null && cur.gen == expectedGen
                        }
                        if (validNow) {
                            onRejectedMain.invoke(decodedText)
                        }
                    }
                }
            }
            return false
        }

        val claimed = synchronized(lock) {
            val cur = lifecycle as? CameraLifecycle.Active ?: return false
            if (cur.gen != expectedGen || !cur.scanArmed) return false
            lifecycle = cur.copy(scanArmed = false)
            true
        }
        if (!claimed) return false

        postToMain {
            val stillActiveForGen = synchronized(lock) {
                val cur = lifecycle as? CameraLifecycle.Active
                cur != null && cur.gen == expectedGen
            }
            if (stillActiveForGen) {
                onDetectedMain(decodedText)
            }
        }
        return true
    }

    @SuppressLint("MissingPermission")
    fun attachAndOpen(textureView: TextureView, viewWidth: Int, viewHeight: Int) {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }

        val expectedGen: Long
        synchronized(lock) {
            when (val cur = lifecycle) {
                CameraLifecycle.Disposed -> return
                is CameraLifecycle.Opening,
                is CameraLifecycle.Active,
                -> {
                    updateTransform(textureView, viewWidth, viewHeight)
                    return
                }
                is CameraLifecycle.Failed -> {
                    if (clockMs() < cur.backoffUntilMs) {
                        return
                    }
                    expectedGen = ++generationCounter
                    lifecycle = CameraLifecycle.Opening(gen = expectedGen)
                }
                CameraLifecycle.Detached -> {
                    expectedGen = ++generationCounter
                    lifecycle = CameraLifecycle.Opening(gen = expectedGen)
                }
            }
        }

        val cameraManager = runCatching {
            context.getSystemService(CameraManager::class.java)
        }.getOrNull() ?: run {
            failSession(expectedGen)
            return
        }

        val cameraId = selectBestCameraId(cameraManager) ?: run {
            failSession(expectedGen)
            return
        }
        val characteristics = runCatching {
            cameraManager.getCameraCharacteristics(cameraId)
        }.getOrNull() ?: run {
            failSession(expectedGen)
            return
        }

        sensorOrientation = characteristics.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
        chosenPreviewSize = chooseOptimalPreviewSize(characteristics)
        updateTransform(textureView, viewWidth, viewHeight)

        val surfaceTexture = textureView.surfaceTexture ?: run {
            synchronized(lock) {
                if ((lifecycle as? CameraLifecycle.Opening)?.gen == expectedGen) {
                    lifecycle = CameraLifecycle.Detached
                }
            }
            return
        }
        surfaceTexture.setDefaultBufferSize(chosenPreviewSize.width, chosenPreviewSize.height)

        val thread = HandlerThread("mycelium-qr-camera-$expectedGen").apply { start() }
        val handler = Handler(thread.looper)

        val reader = ImageReader.newInstance(
            SCAN_WIDTH,
            SCAN_HEIGHT,
            ImageFormat.YUV_420_888,
            2,
        )
        reader.setOnImageAvailableListener(
            { imgReader -> processIncomingFrame(imgReader, expectedGen) },
            handler,
        )
        val surface = Surface(surfaceTexture)

        val installedHandles = synchronized(lock) {
            val cur = lifecycle as? CameraLifecycle.Opening
            if (cur == null || cur.gen != expectedGen) {
                false
            } else {
                lifecycle = cur.copy(
                    handlerThread = thread,
                    backgroundHandler = handler,
                    imageReader = reader,
                    previewSurface = surface,
                )
                true
            }
        }
        if (!installedHandles) {
            ReleasedHandles(
                imageReader = reader,
                previewSurface = surface,
                handlerThread = thread,
            ).closeAll()
            return
        }

        runCatching {
            cameraManager.openCamera(
                cameraId,
                object : CameraDevice.StateCallback() {
                    override fun onOpened(camera: CameraDevice) {
                        val accepted = synchronized(lock) {
                            val cur = lifecycle as? CameraLifecycle.Opening
                            if (cur == null || cur.gen != expectedGen) {
                                false
                            } else {
                                lifecycle = cur.copy(cameraDevice = camera)
                                true
                            }
                        }
                        if (!accepted) {
                            runCatching { camera.close() }
                            return
                        }
                        startPreviewSession(
                            expectedGen = expectedGen,
                            camera = camera,
                            characteristics = characteristics,
                            previewSurf = surface,
                            readerSurf = reader.surface,
                            handler = handler,
                        )
                    }

                    override fun onDisconnected(camera: CameraDevice) {
                        if (!failSession(expectedGen = expectedGen, expectedCamera = camera)) {
                            runCatching { camera.close() }
                        }
                    }

                    override fun onError(camera: CameraDevice, error: Int) {
                        if (!failSession(expectedGen = expectedGen, expectedCamera = camera)) {
                            runCatching { camera.close() }
                        }
                    }
                },
                handler,
            )
        }.onFailure {
            failSession(expectedGen = expectedGen)
        }
    }

    @Suppress("DEPRECATION")
    private fun startPreviewSession(
        expectedGen: Long,
        camera: CameraDevice,
        characteristics: CameraCharacteristics,
        previewSurf: Surface,
        readerSurf: Surface,
        handler: Handler,
    ) {
        val stillOpening = synchronized(lock) {
            val cur = lifecycle as? CameraLifecycle.Opening
            cur != null && cur.gen == expectedGen && cur.cameraDevice === camera
        }
        if (!stillOpening) return

        runCatching {
            val requestBuilder = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                addTarget(previewSurf)
                addTarget(readerSurf)

                val afModes = characteristics.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES)
                    ?: IntArray(0)
                when {
                    CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE in afModes ->
                        set(
                            CaptureRequest.CONTROL_AF_MODE,
                            CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE,
                        )
                    CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO in afModes ->
                        set(
                            CaptureRequest.CONTROL_AF_MODE,
                            CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO,
                        )
                    CaptureRequest.CONTROL_AF_MODE_AUTO in afModes ->
                        set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_AUTO)
                }

                val aeModes = characteristics.get(CameraCharacteristics.CONTROL_AE_AVAILABLE_MODES)
                    ?: IntArray(0)
                if (CaptureRequest.CONTROL_AE_MODE_ON in aeModes) {
                    set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
                }
            }

            camera.createCaptureSession(
                listOf(previewSurf, readerSurf),
                object : CameraCaptureSession.StateCallback() {
                    override fun onConfigured(session: CameraCaptureSession) {
                        val promoted = synchronized(lock) {
                            val cur = lifecycle as? CameraLifecycle.Opening
                            if (cur == null || cur.gen != expectedGen || cur.cameraDevice !== camera) {
                                false
                            } else {
                                consecutiveFailures = 0
                                lifecycle = CameraLifecycle.Active(
                                    gen = expectedGen,
                                    handlerThread = cur.handlerThread,
                                    backgroundHandler = cur.backgroundHandler,
                                    imageReader = cur.imageReader,
                                    previewSurface = cur.previewSurface,
                                    cameraDevice = camera,
                                    captureSession = session,
                                    scanArmed = true,
                                )
                                true
                            }
                        }
                        if (!promoted) {
                            runCatching { session.close() }
                            return
                        }
                        runCatching {
                            session.setRepeatingRequest(requestBuilder.build(), null, handler)
                        }.onFailure {
                            failSession(expectedGen = expectedGen, expectedCamera = camera)
                        }
                    }

                    override fun onConfigureFailed(session: CameraCaptureSession) {
                        runCatching { session.close() }
                        failSession(expectedGen = expectedGen, expectedCamera = camera)
                    }
                },
                handler,
            )
        }.onFailure {
            failSession(expectedGen = expectedGen, expectedCamera = camera)
        }
    }

    private fun processIncomingFrame(reader: ImageReader, expectedGen: Long) {
        val image = runCatching { reader.acquireLatestImage() }.getOrNull() ?: return
        try {
            val isArmed = synchronized(lock) {
                val cur = lifecycle as? CameraLifecycle.Active
                cur != null && cur.gen == expectedGen && cur.scanArmed
            }
            if (!isArmed) return

            val now = clockMs()
            if (now - lastDecodeTimestampMs.get() < MIN_DECODE_INTERVAL_MS) return
            if (!isDecodingFrame.compareAndSet(false, true)) return

            try {
                lastDecodeTimestampMs.set(now)
                val planes = image.planes
                if (planes.isNullOrEmpty()) return
                val yPlane = planes[0]
                val (yBytes, effectiveStride) = extractYPlaneLuminance(
                    buffer = yPlane.buffer,
                    width = image.width,
                    height = image.height,
                    rowStride = yPlane.rowStride,
                    pixelStride = yPlane.pixelStride,
                )
                if (yBytes.isEmpty() || effectiveStride <= 0) return

                val result = MyceliumNativeBridge.decodeQrLuminance(
                    yPlane = yBytes,
                    width = image.width,
                    height = image.height,
                    rowStride = effectiveStride,
                )
                if (result.optBoolean("found", false)) {
                    val decodedText = result.optString("text", "")
                    handleDecodedCandidate(expectedGen, decodedText)
                }
            } finally {
                isDecodingFrame.set(false)
            }
        } finally {
            runCatching { image.close() }
        }
    }

    fun updateTransform(textureView: TextureView, viewWidth: Int, viewHeight: Int) {
        if (viewWidth <= 0 || viewHeight <= 0) return
        val preview = chosenPreviewSize
        val rotation = textureView.display?.rotation ?: Surface.ROTATION_0
        val matrix = Matrix()
        val viewRect = RectF(0f, 0f, viewWidth.toFloat(), viewHeight.toFloat())
        val centerX = viewRect.centerX()
        val centerY = viewRect.centerY()

        if (rotation == Surface.ROTATION_90 || rotation == Surface.ROTATION_270) {
            val bufferRect = RectF(0f, 0f, preview.height.toFloat(), preview.width.toFloat())
            bufferRect.offset(centerX - bufferRect.centerX(), centerY - bufferRect.centerY())
            matrix.setRectToRect(viewRect, bufferRect, Matrix.ScaleToFit.FILL)
            val scale = max(
                viewHeight.toFloat() / preview.height.toFloat(),
                viewWidth.toFloat() / preview.width.toFloat(),
            )
            matrix.postScale(scale, scale, centerX, centerY)
            matrix.postRotate(90f * (rotation - 2), centerX, centerY)
        } else {
            if (rotation == Surface.ROTATION_180) {
                matrix.postRotate(180f, centerX, centerY)
            }
            val swapped = sensorOrientation == 90 || sensorOrientation == 270
            val uprightW = (if (swapped) preview.height else preview.width).toFloat()
            val uprightH = (if (swapped) preview.width else preview.height).toFloat()
            if (uprightW > 0f && uprightH > 0f) {
                val coverScale = max(viewWidth / uprightW, viewHeight / uprightH)
                val scaleX = (uprightW / viewWidth) * coverScale
                val scaleY = (uprightH / viewHeight) * coverScale
                matrix.postScale(scaleX, scaleY, centerX, centerY)
            }
        }

        postToMain {
            runCatching { textureView.setTransform(matrix) }
        }
    }

    private fun selectBestCameraId(cameraManager: CameraManager): String? {
        val ids = runCatching { cameraManager.cameraIdList }.getOrNull() ?: return null
        if (ids.isEmpty()) return null
        for (id in ids) {
            val facing = runCatching {
                cameraManager.getCameraCharacteristics(id)
                    .get(CameraCharacteristics.LENS_FACING)
            }.getOrNull()
            if (facing == CameraCharacteristics.LENS_FACING_BACK) {
                return id
            }
        }
        return ids.firstOrNull()
    }

    private fun chooseOptimalPreviewSize(characteristics: CameraCharacteristics): Size {
        val map = characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
            ?: return Size(SCAN_WIDTH, SCAN_HEIGHT)
        val choices = map.getOutputSizes(SurfaceTexture::class.java)
            ?.filter { it.width in 480..1600 && it.height in 480..1600 }
            .orEmpty()
        if (choices.isEmpty()) return Size(SCAN_WIDTH, SCAN_HEIGHT)
        val targetArea = 1280 * 720
        return choices.minByOrNull { abs(it.width * it.height - targetArea) }
            ?: Size(SCAN_WIDTH, SCAN_HEIGHT)
    }

    override fun close() {
        val released: ReleasedHandles
        synchronized(lock) {
            if (lifecycle is CameraLifecycle.Disposed) return
            generationCounter++
            released = extractHandlesLocked(lifecycle)
            lifecycle = CameraLifecycle.Disposed
        }
        released.closeAll()
    }
}

package com.mycelium.app.ui.util

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ImageDecoder
import android.graphics.Matrix
import android.graphics.drawable.AnimatedImageDrawable
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.media.ExifInterface
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.util.Base64
import android.util.LruCache
import android.webkit.MimeTypeMap
import android.widget.ImageView
import android.widget.MediaController
import android.widget.Toast
import android.widget.VideoView
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.InsertDriveFile
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.rounded.AudioFile
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.PictureAsPdf
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Videocam
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.FileProvider
import com.mycelium.app.ui.components.SyncModalSheetSystemBars
import com.mycelium.app.ui.theme.LocalMyceliumColors
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class EncodedImage(
    val base64: String,
    val mime: String = ImagePickerUtil.WEBP_MIME,
) {
    fun toDataUrl(): String = "data:$mime;base64,$base64"
}

sealed class MediaPrepResult {
    data class Ready(
        val filename: String,
        val base64: String,
        val mime: String,
        val isVideo: Boolean,
        val previewDataUrl: String?,
        val mediaKind: String = if (isVideo) "video" else "image",
        val sizeBytes: Long = 0L,
    ) : MediaPrepResult()

    data class Error(val message: String) : MediaPrepResult()
}

data class UriAttachmentPreview(
    val filename: String,
    val mime: String,
    val mediaKind: String,
    val sizeBytes: Long,
    val thumbnail: ImageBitmap?,
)

object ImagePickerUtil {
    const val WEBP_MIME = "image/webp"
    const val AUDIO_UNSUPPORTED_ERROR = "Audio uploads are not supported"
    const val MAX_IMAGE_DIMENSION = 2560
    const val MAX_RAW_MEDIA_BYTES = 64 * 1024 * 1024
    private const val AVATAR_SIZE = 192
    private const val AVATAR_QUALITY = 76
    private const val BANNER_WIDTH = 960
    private const val BANNER_HEIGHT = 320
    private const val BANNER_QUALITY = 76
    private const val POST_IMAGE_QUALITY = 84

    private val AUDIO_EXTENSIONS = setOf(
        "mp3", "wav", "ogg", "opus", "flac", "aac", "m4a", "weba", "wma", "amr", "mid", "midi",
    )
    private val VIDEO_EXTENSIONS = setOf(
        "mp4", "mov", "m4v", "webm", "mkv", "3gp", "avi", "ts",
    )
    private val IMAGE_EXTENSIONS = setOf(
        "jpg", "jpeg", "png", "webp", "gif", "bmp", "heic", "heif", "avif",
    )

    fun isAudioMimeOrExtension(mimeType: String?, filename: String? = null): Boolean {
        val cleanMime = mimeType?.trim()?.lowercase().orEmpty()
        if (cleanMime.startsWith("audio/")) return true
        val ext = filename?.substringAfterLast('.', "")?.trim()?.lowercase().orEmpty()
        return ext in AUDIO_EXTENSIONS
    }

    fun isVideoMimeOrExtension(mimeType: String?, filename: String? = null): Boolean {
        val cleanMime = mimeType?.trim()?.lowercase().orEmpty()
        if (cleanMime.startsWith("video/")) return true
        val ext = filename?.substringAfterLast('.', "")?.trim()?.lowercase().orEmpty()
        return ext in VIDEO_EXTENSIONS
    }

    fun isImageMimeOrExtension(mimeType: String?, filename: String? = null): Boolean {
        val cleanMime = mimeType?.trim()?.lowercase().orEmpty()
        if (cleanMime.startsWith("image/") && !cleanMime.contains("svg")) return true
        val ext = filename?.substringAfterLast('.', "")?.trim()?.lowercase().orEmpty()
        return ext in IMAGE_EXTENSIONS
    }

    fun resolveEffectiveMime(context: Context, uri: Uri, displayName: String? = null): String {
        val rawType = runCatching { context.contentResolver.getType(uri) }
            .getOrNull()
            ?.trim()
            ?.lowercase()
            .orEmpty()
        if (rawType.isNotBlank() && rawType != "application/octet-stream") {
            return rawType
        }
        val name = displayName ?: queryDisplayName(context, uri)
        val ext = name?.substringAfterLast('.', "")?.trim()?.lowercase()
            ?: uri.lastPathSegment?.substringAfterLast('.', "")?.trim()?.lowercase()
            ?: ""
        if (ext.isNotBlank()) {
            MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext)?.let { return it.lowercase() }
            fallbackMimeForExtension(ext)?.let { return it }
        }
        return rawType
    }

    private fun fallbackMimeForExtension(ext: String): String? = when (ext.lowercase()) {
        "webp" -> "image/webp"
        "jpg", "jpeg" -> "image/jpeg"
        "png" -> "image/png"
        "gif" -> "image/gif"
        "mp4", "m4v" -> "video/mp4"
        "mov" -> "video/quicktime"
        "webm" -> "video/webm"
        "mkv" -> "video/x-matroska"
        "3gp" -> "video/3gpp"
        "avi" -> "video/x-msvideo"
        "pdf" -> "application/pdf"
        "zip" -> "application/zip"
        "txt", "log", "md" -> "text/plain"
        "json" -> "application/json"
        "mp3" -> "audio/mpeg"
        "wav" -> "audio/wav"
        "ogg", "opus" -> "audio/ogg"
        "m4a" -> "audio/mp4"
        else -> null
    }

    fun preparePostMediaForUpload(context: Context, uri: Uri): MediaPrepResult {
        val displayName = queryDisplayName(context, uri)
        val mime = resolveEffectiveMime(context, uri, displayName)

        if (isAudioMimeOrExtension(mime, displayName)) {
            return MediaPrepResult.Error(AUDIO_UNSUPPORTED_ERROR)
        }

        if (isVideoMimeOrExtension(mime, displayName)) {
            return prepareVideoForUpload(context, uri, mime, displayName)
        }

        return prepareImageForUpload(context, uri, mime, displayName)
    }

    fun prepareChatAttachmentForUpload(context: Context, uri: Uri): MediaPrepResult {
        val displayName = queryDisplayName(context, uri)
        val mime = resolveEffectiveMime(context, uri, displayName)

        if (isVideoMimeOrExtension(mime, displayName)) {
            return prepareVideoForUpload(context, uri, mime, displayName)
        }
        if (isImageMimeOrExtension(mime, displayName)) {
            return prepareImageForUpload(context, uri, mime, displayName)
        }
        return prepareArbitraryFileForUpload(context, uri, mime, displayName)
    }

    private fun prepareVideoForUpload(
        context: Context,
        uri: Uri,
        mime: String,
        displayName: String?,
    ): MediaPrepResult {
        val bytes = readBoundedBytes(context, uri, MAX_RAW_MEDIA_BYTES + 1)
            ?: return MediaPrepResult.Error("Couldn't read that video.")
        if (bytes.isEmpty()) {
            return MediaPrepResult.Error("Couldn't read that video.")
        }
        if (bytes.size > MAX_RAW_MEDIA_BYTES) {
            return MediaPrepResult.Error("File is too large (max 64 MB input).")
        }
        val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
        val resolvedMime = if (mime.startsWith("video/")) mime else "video/mp4"
        val fallbackExt = extensionForMime(resolvedMime) ?: "mp4"
        val safeName = sanitizeUploadFilename(displayName, fallbackExt = fallbackExt, defaultPrefix = "video")
        return MediaPrepResult.Ready(
            filename = safeName,
            base64 = b64,
            mime = resolvedMime,
            isVideo = true,
            previewDataUrl = null,
            mediaKind = "video",
            sizeBytes = bytes.size.toLong(),
        )
    }

    private fun prepareImageForUpload(
        context: Context,
        uri: Uri,
        mime: String,
        displayName: String?,
    ): MediaPrepResult {
        val resolver = context.contentResolver
        return try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            resolver.openInputStream(uri)?.use { stream ->
                BitmapFactory.decodeStream(stream, null, bounds)
            }
            val srcWidth = bounds.outWidth
            val srcHeight = bounds.outHeight
            if (srcWidth <= 0 || srcHeight <= 0) {
                return MediaPrepResult.Error("Couldn't read that media file.")
            }

            val isMinimalFfmpegSupported = mime.equals("image/jpeg", ignoreCase = true) ||
                mime.equals("image/jpg", ignoreCase = true) ||
                mime.equals("image/png", ignoreCase = true) ||
                mime.equals("image/webp", ignoreCase = true) ||
                mime.equals("image/gif", ignoreCase = true)
            val rawBytes = if (isMinimalFfmpegSupported && srcWidth <= MAX_IMAGE_DIMENSION && srcHeight <= MAX_IMAGE_DIMENSION) {
                readBoundedBytes(context, uri, MAX_RAW_MEDIA_BYTES + 1)
                    ?: return MediaPrepResult.Error("Couldn't read that photo.")
            } else {
                null
            }

            if (rawBytes != null && rawBytes.isNotEmpty() && rawBytes.size <= MAX_RAW_MEDIA_BYTES) {
                val b64 = Base64.encodeToString(rawBytes, Base64.NO_WRAP)
                val resolvedMime = if (mime.startsWith("image/")) mime else WEBP_MIME
                val defaultExt = when {
                    resolvedMime.contains("png") -> "png"
                    resolvedMime.contains("jpeg") || resolvedMime.contains("jpg") -> "jpg"
                    resolvedMime.contains("gif") -> "gif"
                    else -> "webp"
                }
                val safeName = sanitizeUploadFilename(displayName, defaultExt, defaultPrefix = "photo")
                return MediaPrepResult.Ready(
                    filename = safeName,
                    base64 = b64,
                    mime = resolvedMime,
                    isVideo = false,
                    previewDataUrl = "data:$resolvedMime;base64,$b64",
                    mediaKind = "image",
                    sizeBytes = rawBytes.size.toLong(),
                )
            }

            val sampleSize = calculateInSampleSize(
                srcWidth = srcWidth,
                srcHeight = srcHeight,
                reqWidth = MAX_IMAGE_DIMENSION,
                reqHeight = MAX_IMAGE_DIMENSION,
            )
            val decodeOpts = BitmapFactory.Options().apply {
                inSampleSize = sampleSize
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
            val decoded = resolver.openInputStream(uri)?.use { stream ->
                BitmapFactory.decodeStream(stream, null, decodeOpts)
            } ?: return MediaPrepResult.Error("Couldn't read that photo.")

            val oriented = applyExifOrientation(context, uri, decoded)
            if (oriented !== decoded) {
                decoded.recycle()
            }

            val maxSide = maxOf(oriented.width, oriented.height)
            val targetW: Int
            val targetH: Int
            if (maxSide > MAX_IMAGE_DIMENSION) {
                val scale = MAX_IMAGE_DIMENSION.toFloat() / maxSide.toFloat()
                targetW = ((oriented.width * scale).toInt() and 1.inv()).coerceAtLeast(2)
                targetH = ((oriented.height * scale).toInt() and 1.inv()).coerceAtLeast(2)
            } else {
                targetW = (oriented.width and 1.inv()).coerceAtLeast(2)
                targetH = (oriented.height and 1.inv()).coerceAtLeast(2)
            }
            val scaled = if (targetW != oriented.width || targetH != oriented.height) {
                Bitmap.createScaledBitmap(oriented, targetW, targetH, true).also {
                    if (it !== oriented) oriented.recycle()
                }
            } else {
                oriented
            }

            val compressFormat = if (Build.VERSION.SDK_INT >= 30) {
                Bitmap.CompressFormat.WEBP_LOSSY
            } else {
                @Suppress("DEPRECATION")
                Bitmap.CompressFormat.WEBP
            }
            val out = ByteArrayOutputStream()
            scaled.compress(compressFormat, POST_IMAGE_QUALITY, out)
            scaled.recycle()

            val webpBytes = out.toByteArray()
            if (webpBytes.isEmpty() || webpBytes.size > MAX_RAW_MEDIA_BYTES) {
                return MediaPrepResult.Error("File is too large (max 64 MB input).")
            }
            val b64 = Base64.encodeToString(webpBytes, Base64.NO_WRAP)
            val safeName = replaceExtension(sanitizeUploadFilename(displayName, "webp", defaultPrefix = "photo"), "webp")
            MediaPrepResult.Ready(
                filename = safeName,
                base64 = b64,
                mime = WEBP_MIME,
                isVideo = false,
                previewDataUrl = "data:$WEBP_MIME;base64,$b64",
                mediaKind = "image",
                sizeBytes = webpBytes.size.toLong(),
            )
        } catch (_: Exception) {
            MediaPrepResult.Error("Couldn't read that photo.")
        }
    }

    private fun prepareArbitraryFileForUpload(
        context: Context,
        uri: Uri,
        mime: String,
        displayName: String?,
    ): MediaPrepResult {
        val bytes = readBoundedBytes(context, uri, MAX_RAW_MEDIA_BYTES + 1)
            ?: return MediaPrepResult.Error("Couldn't read that file.")
        if (bytes.isEmpty()) {
            return MediaPrepResult.Error("Couldn't read that file.")
        }
        if (bytes.size > MAX_RAW_MEDIA_BYTES) {
            return MediaPrepResult.Error("File is too large (max 64 MB input).")
        }
        val resolvedMime = mime.ifBlank { "application/octet-stream" }
        val fallbackExt = extensionForMime(resolvedMime) ?: "bin"
        val safeName = sanitizeUploadFilename(displayName, fallbackExt = fallbackExt, defaultPrefix = "file")
        val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
        return MediaPrepResult.Ready(
            filename = safeName,
            base64 = b64,
            mime = resolvedMime,
            isVideo = false,
            previewDataUrl = null,
            mediaKind = "file",
            sizeBytes = bytes.size.toLong(),
        )
    }

    fun inspectUriAttachmentPreview(context: Context, uri: Uri): UriAttachmentPreview {
        val displayName = queryDisplayName(context, uri)
        val mime = resolveEffectiveMime(context, uri, displayName)
        val sizeBytes = queryDisplaySize(context, uri)
        val isVideo = isVideoMimeOrExtension(mime, displayName)
        val isImage = isImageMimeOrExtension(mime, displayName)
        val mediaKind = when {
            isVideo -> "video"
            isImage -> "image"
            else -> "file"
        }
        val safeName = displayName?.takeIf { it.isNotBlank() } ?: when (mediaKind) {
            "video" -> "Video clip"
            "image" -> "Photo"
            else -> "File attachment"
        }
        val thumb: ImageBitmap? = when (mediaKind) {
            "image" -> encodeAvatarBase64(context, uri)?.let(::decodeDataUrlOrBase64ToBitmap)
            "video" -> extractVideoThumbnailFromUri(context, uri)
            else -> null
        }
        return UriAttachmentPreview(
            filename = safeName,
            mime = mime.ifBlank { "application/octet-stream" },
            mediaKind = mediaKind,
            sizeBytes = sizeBytes,
            thumbnail = thumb,
        )
    }

    private fun extractVideoThumbnailFromUri(context: Context, uri: Uri): ImageBitmap? {
        val retriever = MediaMetadataRetriever()
        return try {
            retriever.setDataSource(context, uri)
            retriever.getFrameAtTime(0L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)?.asImageBitmap()
        } catch (_: Exception) {
            null
        } finally {
            runCatching { retriever.release() }
        }
    }

    fun queryDisplayName(context: Context, uri: Uri): String? {
        return runCatching {
            context.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) cursor.getString(idx) else null
                } else {
                    null
                }
            }
        }.getOrNull()
    }

    fun queryDisplaySize(context: Context, uri: Uri): Long {
        return runCatching {
            context.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.SIZE),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (idx >= 0 && !cursor.isNull(idx)) cursor.getLong(idx) else 0L
                } else {
                    0L
                }
            }
        }.getOrNull() ?: 0L
    }

    private fun readBoundedBytes(context: Context, uri: Uri, limitBytes: Int): ByteArray? {
        return try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                var total = 0
                while (total < limitBytes) {
                    val toRead = minOf(buf.size, limitBytes - total)
                    val read = input.read(buf, 0, toRead)
                    if (read < 0) break
                    out.write(buf, 0, read)
                    total += read
                }
                out.toByteArray()
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun extensionForMime(mime: String): String? {
        val clean = mime.trim().lowercase().substringBefore(';')
        if (clean.isBlank() || clean == "application/octet-stream") return null
        MimeTypeMap.getSingleton().getExtensionFromMimeType(clean)?.let { if (it.isNotBlank()) return it }
        return when (clean) {
            "image/webp" -> "webp"
            "image/jpeg" -> "jpg"
            "image/png" -> "png"
            "image/gif" -> "gif"
            "video/mp4" -> "mp4"
            "video/quicktime" -> "mov"
            "video/webm" -> "webm"
            "video/x-matroska" -> "mkv"
            "application/pdf" -> "pdf"
            "application/zip" -> "zip"
            "text/plain" -> "txt"
            else -> null
        }
    }

    private fun sanitizeUploadFilename(
        rawName: String?,
        fallbackExt: String,
        defaultPrefix: String = "post",
    ): String {
        val base = rawName?.trim()
            ?.substringAfterLast('/')
            ?.substringAfterLast('\\')
            ?.replace(Regex("[^A-Za-z0-9._-]"), "_")
            ?.takeIf { it.isNotBlank() && !it.startsWith(".") }
        if (base != null && '.' in base) return base
        val stem = base ?: "${defaultPrefix}_${System.currentTimeMillis()}"
        return "$stem.$fallbackExt"
    }

    private fun replaceExtension(filename: String, newExt: String): String {
        val stem = filename.substringBeforeLast('.', filename).ifBlank { "post" }
        return "$stem.$newExt"
    }

    fun encodeAvatar(context: Context, uri: Uri): EncodedImage? =
        encodeResizedWebp(
            context = context,
            uri = uri,
            targetWidth = AVATAR_SIZE,
            targetHeight = AVATAR_SIZE,
            quality = AVATAR_QUALITY,
        )

    fun encodeBanner(context: Context, uri: Uri): EncodedImage? =
        encodeResizedWebp(
            context = context,
            uri = uri,
            targetWidth = BANNER_WIDTH,
            targetHeight = BANNER_HEIGHT,
            quality = BANNER_QUALITY,
        )

    fun encodeAvatarBase64(context: Context, uri: Uri): String? =
        encodeAvatar(context, uri)?.base64

    fun encodeBannerBase64(context: Context, uri: Uri): String? =
        encodeBanner(context, uri)?.base64

    fun encodeResizedWebp(
        context: Context,
        uri: Uri,
        targetWidth: Int,
        targetHeight: Int,
        quality: Int,
    ): EncodedImage? {
        return try {
            val rawBytes = readBoundedBytes(context, uri, MAX_RAW_MEDIA_BYTES + 1) ?: return null
            if (rawBytes.isEmpty() || rawBytes.size > MAX_RAW_MEDIA_BYTES) return null

            val oriented: Bitmap = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                runCatching {
                    ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(rawBytes))) { decoder, info, _ ->
                        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                        val sample = calculateInSampleSize(info.size.width, info.size.height, targetWidth, targetHeight)
                        if (sample > 1) decoder.setTargetSampleSize(sample)
                    }
                }.getOrNull()
            } else {
                null
            } ?: run {
                val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, bounds)
                if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
                val decodeOpts = BitmapFactory.Options().apply {
                    inSampleSize = calculateInSampleSize(bounds.outWidth, bounds.outHeight, targetWidth, targetHeight)
                    inPreferredConfig = Bitmap.Config.ARGB_8888
                }
                val decoded = BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, decodeOpts) ?: return null
                applyExifOrientationBytes(rawBytes, decoded).also {
                    if (it !== decoded) decoded.recycle()
                }
            }

            val cropped = centerCropToAspect(oriented, targetWidth, targetHeight)
            if (cropped !== oriented) {
                oriented.recycle()
            }

            val scaled = if (cropped.width != targetWidth || cropped.height != targetHeight) {
                Bitmap.createScaledBitmap(cropped, targetWidth, targetHeight, true).also {
                    if (it !== cropped) cropped.recycle()
                }
            } else {
                cropped
            }

            val compressFormat = if (Build.VERSION.SDK_INT >= 30) {
                Bitmap.CompressFormat.WEBP_LOSSY
            } else {
                @Suppress("DEPRECATION")
                Bitmap.CompressFormat.WEBP
            }
            val out = ByteArrayOutputStream()
            scaled.compress(compressFormat, quality, out)
            scaled.recycle()

            EncodedImage(
                base64 = Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP),
                mime = WEBP_MIME,
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun calculateInSampleSize(
        srcWidth: Int,
        srcHeight: Int,
        reqWidth: Int,
        reqHeight: Int,
    ): Int {
        var inSampleSize = 1
        if (srcHeight > reqHeight || srcWidth > reqWidth) {
            val halfHeight = srcHeight / 2
            val halfWidth = srcWidth / 2
            while (
                (halfHeight / inSampleSize) >= reqHeight &&
                (halfWidth / inSampleSize) >= reqWidth
            ) {
                inSampleSize *= 2
            }
        }
        return inSampleSize.coerceAtLeast(1)
    }

    private fun applyExifOrientationBytes(rawBytes: ByteArray, bitmap: Bitmap): Bitmap {
        val orientation = try {
            ByteArrayInputStream(rawBytes).use { stream ->
                ExifInterface(stream).getAttributeInt(
                    ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL,
                )
            }
        } catch (_: Exception) {
            ExifInterface.ORIENTATION_NORMAL
        }
        return rotateBitmapByExif(bitmap, orientation)
    }

    private fun applyExifOrientation(context: Context, uri: Uri, bitmap: Bitmap): Bitmap {
        val orientation = try {
            context.contentResolver.openInputStream(uri)?.use { stream ->
                ExifInterface(stream).getAttributeInt(
                    ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL,
                )
            } ?: ExifInterface.ORIENTATION_NORMAL
        } catch (_: Exception) {
            ExifInterface.ORIENTATION_NORMAL
        }
        return rotateBitmapByExif(bitmap, orientation)
    }

    private fun rotateBitmapByExif(bitmap: Bitmap, orientation: Int): Bitmap {

        val matrix = Matrix()
        when (orientation) {
            ExifInterface.ORIENTATION_ROTATE_90 -> matrix.postRotate(90f)
            ExifInterface.ORIENTATION_ROTATE_180 -> matrix.postRotate(180f)
            ExifInterface.ORIENTATION_ROTATE_270 -> matrix.postRotate(270f)
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.preScale(-1f, 1f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> matrix.preScale(1f, -1f)
            ExifInterface.ORIENTATION_TRANSPOSE -> {
                matrix.postRotate(90f)
                matrix.preScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_TRANSVERSE -> {
                matrix.postRotate(270f)
                matrix.preScale(-1f, 1f)
            }
            else -> return bitmap
        }

        return try {
            Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, matrix, true)
        } catch (_: Exception) {
            bitmap
        }
    }

    private fun centerCropToAspect(
        source: Bitmap,
        targetWidth: Int,
        targetHeight: Int,
    ): Bitmap {
        val srcW = source.width
        val srcH = source.height
        if (srcW <= 0 || srcH <= 0) return source

        val targetRatio = targetWidth.toFloat() / targetHeight.toFloat()
        val srcRatio = srcW.toFloat() / srcH.toFloat()

        return if (srcRatio > targetRatio) {
            val cropW = (srcH * targetRatio).toInt().coerceIn(1, srcW)
            val xOffset = ((srcW - cropW) / 2).coerceAtLeast(0)
            Bitmap.createBitmap(source, xOffset, 0, cropW, srcH)
        } else if (srcRatio < targetRatio) {
            val cropH = (srcW / targetRatio).toInt().coerceIn(1, srcH)
            val yOffset = ((srcH - cropH) / 2).coerceAtLeast(0)
            Bitmap.createBitmap(source, 0, yOffset, srcW, cropH)
        } else {
            source
        }
    }
}

fun decodeBase64MediaBytes(dataUrlOrBase64: String?): ByteArray? {
    val raw = dataUrlOrBase64?.trim()
    if (raw.isNullOrEmpty()) return null
    val cleanBase64 = if (raw.startsWith("data:", ignoreCase = true)) {
        raw.substringAfter("base64,", missingDelimiterValue = "")
    } else {
        raw
    }
    if (cleanBase64.isBlank()) return null

    return try {
        Base64.decode(cleanBase64, Base64.DEFAULT).takeIf { it.isNotEmpty() }
    } catch (_: Exception) {
        null
    }
}

fun decodeDataUrlOrBase64ToBitmap(dataUrlOrBase64: String?): ImageBitmap? {
    val bytes = decodeBase64MediaBytes(dataUrlOrBase64) ?: return null
    return try {
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
    } catch (_: Exception) {
        null
    }
}

internal fun fastMediaCacheKey(raw: String): String {
    val len = raw.length
    if (len <= 96) return raw
    val prefix = raw.substring(0, 32)
    val midStart = len / 2 - 16
    val mid = raw.substring(midStart, midStart + 32)
    val suffix = raw.substring(len - 32, len)
    var h = len * 31
    val step = (len / 64).coerceAtLeast(1)
    var i = 0
    while (i < len) {
        h = h * 31 + raw[i].code
        i += step
    }
    return "$len:$h:$prefix:$mid:$suffix"
}

internal object BitmapMemoryCache {
    private const val MAX_CACHE_BYTES = 32 * 1024 * 1024

    private val cache = object : LruCache<String, ImageBitmap>(MAX_CACHE_BYTES) {
        override fun sizeOf(key: String, value: ImageBitmap): Int {
            val bytes = value.width.toLong() * value.height.toLong() * 4L
            return bytes.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
        }
    }

    fun get(key: String): ImageBitmap? = cache.get(key)

    fun put(key: String, bitmap: ImageBitmap) {
        cache.put(key, bitmap)
    }
}

sealed interface DecodedPostMedia {
    data class Animated(val drawable: Drawable) : DecodedPostMedia
    data class Still(val bitmap: ImageBitmap) : DecodedPostMedia
}

fun formatByteSize(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    return when {
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
        else -> String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0))
    }
}

fun resolveMediaKind(
    mediaDataUrl: String?,
    mediaMime: String? = null,
    mediaFilename: String? = null,
    mediaKind: String? = null,
): String {
    val explicit = mediaKind?.trim()?.lowercase()
    if (explicit == "image" || explicit == "video" || explicit == "file") return explicit
    val cleanMime = mediaMime?.trim()?.lowercase().orEmpty()
    val urlMime = mediaDataUrl?.trim()?.lowercase()?.takeIf { it.startsWith("data:") }
        ?.substringAfter("data:")?.substringBefore(';')?.substringBefore(',')
        .orEmpty()
    val effectiveMime = cleanMime.ifBlank { urlMime }
    if (ImagePickerUtil.isVideoMimeOrExtension(effectiveMime, mediaFilename)) return "video"
    if (effectiveMime.startsWith("image/") && !effectiveMime.contains("svg")) return "image"
    if (!mediaFilename.isNullOrBlank()) {
        return if (ImagePickerUtil.isImageMimeOrExtension(effectiveMime, mediaFilename)) "image" else "file"
    }
    return "image"
}

private fun sha256ShortHex(raw: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
    return digest.take(12).joinToString("") { "%02x".format(it) }
}

private fun inferExtensionFromMedia(mediaMime: String?, mediaFilename: String?, fallback: String): String {
    val fnExt = mediaFilename?.substringAfterLast('.', "")?.trim()?.lowercase()
        ?.replace(Regex("[^a-z0-9]"), "")
        ?.takeIf { it.isNotBlank() && it.length <= 10 }
    if (fnExt != null) return fnExt
    val cleanMime = mediaMime?.trim()?.lowercase()?.substringBefore(';').orEmpty()
    return when {
        cleanMime == "video/mp4" -> "mp4"
        cleanMime == "video/quicktime" -> "mov"
        cleanMime == "video/webm" -> "webm"
        cleanMime == "video/x-matroska" -> "mkv"
        cleanMime == "video/3gpp" -> "3gp"
        cleanMime.startsWith("video/") -> "mp4"
        cleanMime == "application/pdf" -> "pdf"
        cleanMime == "application/zip" -> "zip"
        cleanMime == "text/plain" -> "txt"
        else -> MimeTypeMap.getSingleton().getExtensionFromMimeType(cleanMime)?.takeIf { it.isNotBlank() } ?: fallback
    }
}

private fun ensureCachedMediaFile(
    context: Context,
    dirName: String,
    dataUrlOrBase64: String,
    filename: String?,
    mime: String?,
    preserveFilename: Boolean = false,
): File? {
    val dir = File(context.cacheDir, dirName).apply { mkdirs() }
    val hash = sha256ShortHex(dataUrlOrBase64)
    val ext = inferExtensionFromMedia(mime, filename, if (dirName == "media_preview") "mp4" else "bin")
    val targetName = if (preserveFilename && !filename.isNullOrBlank()) {
        val clean = filename.substringAfterLast('/').substringAfterLast('\\').replace(Regex("[^A-Za-z0-9._-]"), "_")
            .takeIf { it.isNotBlank() } ?: "attachment.$ext"
        "${hash.take(12)}_$clean"
    } else {
        "$hash.$ext"
    }
    val target = File(dir, targetName)
    if (target.exists() && target.length() > 0L) return target
    val bytes = decodeBase64MediaBytes(dataUrlOrBase64) ?: return null
    val tmp = File(dir, "$targetName.tmp")
    return runCatching {
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(target)) {
            target.writeBytes(bytes)
            tmp.delete()
        }
        target
    }.getOrNull()
}

private fun extractVideoFrameBitmap(file: File): ImageBitmap? {
    val retriever = MediaMetadataRetriever()
    return try {
        retriever.setDataSource(file.absolutePath)
        retriever.getFrameAtTime(0L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)?.asImageBitmap()
    } catch (_: Exception) {
        null
    } finally {
        runCatching { retriever.release() }
    }
}

@Composable
fun WithheldMediaCard(
    isOnDarkBubble: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    val bg = if (isOnDarkBubble) Color.White.copy(alpha = 0.14f) else colors.subtle
    val border = if (isOnDarkBubble) Color.White.copy(alpha = 0.24f) else colors.hairline
    val ink = if (isOnDarkBubble) Color.White.copy(alpha = 0.90f) else colors.inkSecondary
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = bg,
        modifier = modifier
            .fillMaxWidth()
            .border(1.dp, border, RoundedCornerShape(14.dp)),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(
                imageVector = Icons.Outlined.Shield,
                contentDescription = null,
                tint = ink,
                modifier = Modifier.size(18.dp),
            )
            Text(
                text = "Withheld media — safety policy",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                color = ink,
            )
        }
    }
}

@Composable
private fun MatureMediaGateBox(
    gateKey: Any?,
    modifier: Modifier = Modifier,
    content: @Composable (isTapRevealed: Boolean) -> Unit,
) {
    var pressRevealed by remember(gateKey) { mutableStateOf(false) }
    var toggleRevealed by remember(gateKey) { mutableStateOf(false) }
    val revealed = pressRevealed || toggleRevealed
    val frostedOverlayColor = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        Color(0xBD0F172A)
    } else {
        Color(0xF50F172A)
    }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 128.dp)
            .clipToBounds(),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .then(if (!revealed) Modifier.blur(24.dp) else Modifier),
        ) {
            content(toggleRevealed)
        }
        if (!toggleRevealed) {
            Box(
                modifier = Modifier
                    .matchParentSize()
                    .background(if (pressRevealed) Color.Transparent else frostedOverlayColor)
                    .semantics {
                        role = Role.Button
                        onClick(label = "Sensitive media · Hold to view") {
                            toggleRevealed = true
                            true
                        }
                    }
                    .pointerInput(gateKey) {
                        detectTapGestures(
                            onPress = {
                                val downMs = System.currentTimeMillis()
                                pressRevealed = true
                                val released = try {
                                    tryAwaitRelease()
                                } finally {
                                    pressRevealed = false
                                }
                                if (released && (System.currentTimeMillis() - downMs) < 240L) {
                                    toggleRevealed = true
                                }
                            },
                        )
                    },
                contentAlignment = Alignment.Center,
            ) {
                if (!pressRevealed) {
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = Color.Black.copy(alpha = 0.68f),
                        modifier = Modifier
                            .padding(16.dp)
                            .border(1.dp, Color.White.copy(alpha = 0.25f), RoundedCornerShape(999.dp)),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.VisibilityOff,
                                contentDescription = null,
                                tint = Color.White,
                                modifier = Modifier.size(16.dp),
                            )
                            Text(
                                text = "Sensitive media · Hold to view",
                                color = Color.White,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                }
            }
        } else {
            Surface(
                shape = RoundedCornerShape(999.dp),
                color = Color.Black.copy(alpha = 0.64f),
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .padding(10.dp)
                    .clip(RoundedCornerShape(999.dp))
                    .clickable { toggleRevealed = false },
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.VisibilityOff,
                        contentDescription = "Hide sensitive media",
                        tint = Color.White,
                        modifier = Modifier.size(14.dp),
                    )
                    Text(
                        text = "Hide",
                        color = Color.White,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}

@Composable
fun PostMediaView(
    mediaDataUrl: String?,
    modifier: Modifier = Modifier,
    contentDescription: String = "Post media",
    mediaMime: String? = null,
    mediaFilename: String? = null,
    mediaKind: String? = null,
    mediaLabel: String = "normal",
    maxHeight: Dp = 360.dp,
    contentScale: ContentScale = ContentScale.Crop,
) {
    val cleanLabel = mediaLabel.trim().lowercase()
    if (cleanLabel == "withheld") {
        WithheldMediaCard(isOnDarkBubble = false, modifier = modifier)
        return
    }
    val urlHead = mediaDataUrl?.take(64)
    val kind = remember(urlHead, mediaMime, mediaFilename, mediaKind) {
        resolveMediaKind(mediaDataUrl, mediaMime, mediaFilename, mediaKind)
    }
    val renderContent: @Composable () -> Unit = {
        when (kind) {
            "video" -> VideoMediaThumbnailView(
                mediaDataUrl = mediaDataUrl,
                mediaMime = mediaMime,
                mediaFilename = mediaFilename,
                modifier = if (cleanLabel == "mature") Modifier.fillMaxWidth() else modifier,
                maxHeight = maxHeight,
            )
            "file" -> FileAttachmentCard(
                mediaDataUrl = mediaDataUrl,
                mediaMime = mediaMime,
                mediaFilename = mediaFilename,
                mediaSizeBytes = 0L,
                isOnDarkBubble = false,
                modifier = if (cleanLabel == "mature") Modifier.fillMaxWidth() else modifier,
            )
            else -> {
                val baseMod = if (cleanLabel == "mature") Modifier else modifier
                val sizedMod = if (maxHeight != Dp.Unspecified) {
                    baseMod.fillMaxWidth().heightIn(max = maxHeight).clipToBounds()
                } else {
                    baseMod.fillMaxWidth()
                }
                PostImageOnlyView(
                    mediaDataUrl = mediaDataUrl,
                    modifier = sizedMod,
                    contentDescription = contentDescription,
                    contentScale = contentScale,
                    cropAnimated = maxHeight != Dp.Unspecified,
                )
            }
        }
    }
    if (cleanLabel == "mature") {
        MatureMediaGateBox(
            gateKey = urlHead ?: mediaFilename ?: "mature",
            modifier = modifier,
        ) {
            renderContent()
        }
    } else {
        renderContent()
    }
}

@Composable
fun AttachmentMediaView(
    mediaDataUrl: String?,
    mediaMime: String? = null,
    mediaFilename: String? = null,
    mediaKind: String? = null,
    mediaSizeBytes: Long = 0L,
    mediaLabel: String = "normal",
    modifier: Modifier = Modifier,
    contentDescription: String = "Media attachment",
    onOpenImage: ((String) -> Unit)? = null,
    isOnDarkBubble: Boolean = false,
    maxHeight: Dp = 360.dp,
) {
    val cleanLabel = mediaLabel.trim().lowercase()
    if (cleanLabel == "withheld") {
        WithheldMediaCard(isOnDarkBubble = isOnDarkBubble, modifier = modifier)
        return
    }
    val urlHead = mediaDataUrl?.take(64)
    val kind = remember(urlHead, mediaMime, mediaFilename, mediaKind) {
        resolveMediaKind(mediaDataUrl, mediaMime, mediaFilename, mediaKind)
    }
    val renderInner: @Composable (Boolean, Modifier) -> Unit = { allowClick, innerMod ->
        when (kind) {
            "video" -> VideoMediaThumbnailView(
                mediaDataUrl = mediaDataUrl,
                mediaMime = mediaMime,
                mediaFilename = mediaFilename,
                modifier = innerMod,
                maxHeight = maxHeight,
            )
            "file" -> FileAttachmentCard(
                mediaDataUrl = mediaDataUrl,
                mediaMime = mediaMime,
                mediaFilename = mediaFilename,
                mediaSizeBytes = mediaSizeBytes,
                isOnDarkBubble = isOnDarkBubble,
                modifier = innerMod,
            )
            else -> {
                if (!mediaDataUrl.isNullOrBlank()) {
                    val sizedMod = if (maxHeight != Dp.Unspecified) {
                        innerMod.fillMaxWidth().heightIn(max = maxHeight).clipToBounds()
                    } else {
                        innerMod.fillMaxWidth()
                    }
                    val clickMod = if (allowClick && onOpenImage != null) sizedMod.clickable { onOpenImage(mediaDataUrl) } else sizedMod
                    PostImageOnlyView(
                        mediaDataUrl = mediaDataUrl,
                        modifier = clickMod,
                        contentDescription = contentDescription,
                        contentScale = if (maxHeight != Dp.Unspecified) ContentScale.Crop else ContentScale.Fit,
                        cropAnimated = maxHeight != Dp.Unspecified,
                    )
                }
            }
        }
    }
    if (cleanLabel == "mature") {
        MatureMediaGateBox(
            gateKey = urlHead ?: mediaFilename ?: "mature",
            modifier = modifier,
        ) { isTapRevealed ->
            renderInner(isTapRevealed, Modifier.fillMaxWidth())
        }
    } else {
        renderInner(true, modifier)
    }
}

@Composable
private fun PostImageOnlyView(
    mediaDataUrl: String?,
    modifier: Modifier = Modifier,
    contentDescription: String = "Post media",
    contentScale: ContentScale = ContentScale.Crop,
    cropAnimated: Boolean = true,
) {
    val cacheKey = mediaDataUrl?.takeIf { it.isNotBlank() }?.let(::fastMediaCacheKey)
    val initialStill = cacheKey?.let { BitmapMemoryCache.get(it)?.let(DecodedPostMedia::Still) }
    var decoded by remember(cacheKey) { mutableStateOf<DecodedPostMedia?>(initialStill) }

    LaunchedEffect(cacheKey) {
        if (cacheKey == null || mediaDataUrl.isNullOrBlank()) {
            decoded = null
            return@LaunchedEffect
        }
        val cached = BitmapMemoryCache.get(cacheKey)
        if (cached != null) {
            decoded = DecodedPostMedia.Still(cached)
            return@LaunchedEffect
        }
        val result = withContext(Dispatchers.Default) {
            val bytes = decodeBase64MediaBytes(mediaDataUrl) ?: return@withContext null
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val drawable = runCatching {
                    ImageDecoder.decodeDrawable(ImageDecoder.createSource(ByteBuffer.wrap(bytes)))
                }.getOrNull()
                if (drawable is AnimatedImageDrawable) {
                    drawable.repeatCount = AnimatedImageDrawable.REPEAT_INFINITE
                    return@withContext DecodedPostMedia.Animated(drawable)
                }
                if (drawable is BitmapDrawable && drawable.bitmap != null) {
                    return@withContext DecodedPostMedia.Still(drawable.bitmap.asImageBitmap())
                }
            }
            val bmp = runCatching {
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
            }.getOrNull()
            bmp?.let { DecodedPostMedia.Still(it) }
        }
        if (result is DecodedPostMedia.Still) {
            BitmapMemoryCache.put(cacheKey, result.bitmap)
        }
        decoded = result
    }

    when (val item = decoded) {
        is DecodedPostMedia.Animated -> {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val animDrawable = item.drawable as? AnimatedImageDrawable
                DisposableEffect(animDrawable) {
                    animDrawable?.start()
                    onDispose {
                        animDrawable?.stop()
                    }
                }
                AndroidView(
                    factory = { ctx ->
                        ImageView(ctx).apply {
                            adjustViewBounds = true
                            scaleType = if (cropAnimated) ImageView.ScaleType.CENTER_CROP else ImageView.ScaleType.FIT_CENTER
                        }
                    },
                    update = { iv ->
                        iv.contentDescription = contentDescription
                        iv.scaleType = if (cropAnimated) ImageView.ScaleType.CENTER_CROP else ImageView.ScaleType.FIT_CENTER
                        iv.setImageDrawable(item.drawable)
                        animDrawable?.start()
                    },
                    modifier = modifier,
                )
            }
        }
        is DecodedPostMedia.Still -> {
            Image(
                bitmap = item.bitmap,
                contentDescription = contentDescription,
                contentScale = contentScale,
                modifier = modifier,
            )
        }
        null -> Unit
    }
}

@Composable
private fun VideoMediaThumbnailView(
    mediaDataUrl: String?,
    mediaMime: String?,
    mediaFilename: String?,
    modifier: Modifier = Modifier,
    maxHeight: Dp = 360.dp,
) {
    val context = LocalContext.current
    val colors = LocalMyceliumColors.current
    val cacheKey = mediaDataUrl?.takeIf { it.isNotBlank() }?.let { "vid:${fastMediaCacheKey(it)}" }
    var videoFile by remember(cacheKey) { mutableStateOf<File?>(null) }
    var thumbnail by remember(cacheKey) { mutableStateOf(cacheKey?.let(BitmapMemoryCache::get)) }
    var showPlayer by remember(cacheKey) { mutableStateOf(false) }

    LaunchedEffect(cacheKey) {
        if (cacheKey == null || mediaDataUrl.isNullOrBlank()) {
            videoFile = null
            thumbnail = null
            return@LaunchedEffect
        }
        val prepared = withContext(Dispatchers.IO) {
            val file = ensureCachedMediaFile(
                context = context,
                dirName = "media_preview",
                dataUrlOrBase64 = mediaDataUrl,
                filename = mediaFilename,
                mime = mediaMime,
            )
            val thumb = BitmapMemoryCache.get(cacheKey) ?: file?.let(::extractVideoFrameBitmap)?.also {
                BitmapMemoryCache.put(cacheKey, it)
            }
            file to thumb
        }
        videoFile = prepared.first
        thumbnail = prepared.second
    }

    val aspectRatio = remember(thumbnail) {
        val bmp = thumbnail
        if (bmp != null && bmp.width > 0 && bmp.height > 0) {
            (bmp.width.toFloat() / bmp.height.toFloat()).coerceIn(0.65f, 2.0f)
        } else {
            16f / 9f
        }
    }

    val effectiveMaxHeight = if (maxHeight != Dp.Unspecified) maxHeight else 320.dp
    Box(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(max = effectiveMaxHeight)
            .aspectRatio(aspectRatio)
            .background(Color(0xFF0F172A))
            .clickable(enabled = videoFile != null) { showPlayer = true },
        contentAlignment = Alignment.Center,
    ) {
        val bmp = thumbnail
        if (bmp != null) {
            Image(
                bitmap = bmp,
                contentDescription = mediaFilename ?: "Video thumbnail",
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize(),
            )
        } else {
            Icon(
                imageVector = Icons.Rounded.Videocam,
                contentDescription = "Video",
                tint = Color.White.copy(alpha = 0.45f),
                modifier = Modifier.size(44.dp),
            )
        }
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = 0.22f)),
        )
        Surface(
            shape = CircleShape,
            color = Color.Black.copy(alpha = 0.68f),
            modifier = Modifier
                .size(56.dp)
                .border(1.5.dp, Color.White.copy(alpha = 0.85f), CircleShape),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = Icons.Rounded.PlayArrow,
                    contentDescription = "Play video",
                    tint = Color.White,
                    modifier = Modifier.size(32.dp),
                )
            }
        }
        if (!mediaFilename.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(999.dp),
                color = Color.Black.copy(alpha = 0.56f),
                modifier = Modifier
                    .align(Alignment.BottomStart)
                    .padding(10.dp),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Icon(Icons.Rounded.Videocam, null, tint = Color.White, modifier = Modifier.size(13.dp))
                    Text(
                        text = mediaFilename,
                        color = Color.White,
                        fontSize = 11.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
        if (videoFile == null && mediaDataUrl.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(999.dp),
                color = colors.elevated.copy(alpha = 0.9f),
                modifier = Modifier.align(Alignment.BottomEnd).padding(10.dp),
            ) {
                Text(
                    text = "Video",
                    color = colors.inkPrimary,
                    fontSize = 11.sp,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                )
            }
        }
    }

    val activeFile = videoFile
    if (showPlayer && activeFile != null) {
        VideoPlayerDialog(
            videoFile = activeFile,
            title = mediaFilename ?: "Video",
            onDismiss = { showPlayer = false },
        )
    }
}

@Composable
fun VideoPlayerDialog(
    videoFile: File,
    title: String = "Video",
    onDismiss: () -> Unit,
) {
    var videoViewRef by remember { mutableStateOf<VideoView?>(null) }
    DisposableEffect(videoFile) {
        onDispose {
            runCatching { videoViewRef?.stopPlayback() }
        }
    }
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        SyncModalSheetSystemBars(forceDarkContent = false)
        Box(modifier = Modifier.fillMaxSize().background(Color.Black)) {
            AndroidView(
                factory = { ctx ->
                    VideoView(ctx).apply {
                        val controller = MediaController(ctx)
                        controller.setAnchorView(this)
                        setMediaController(controller)
                        setVideoURI(Uri.fromFile(videoFile))
                        setOnPreparedListener { mp ->
                            mp.isLooping = false
                            start()
                        }
                        setOnErrorListener { _, _, _ -> true }
                        videoViewRef = this
                    }
                },
                modifier = Modifier.fillMaxWidth().align(Alignment.Center),
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .align(Alignment.TopCenter)
                    .statusBarsPadding()
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = title,
                    color = Color.White,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 15.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f).padding(end = 12.dp),
                )
                Surface(
                    shape = CircleShape,
                    color = Color.Black.copy(alpha = 0.6f),
                    modifier = Modifier
                        .size(42.dp)
                        .clip(CircleShape)
                        .clickable(onClick = onDismiss),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(Icons.Rounded.Close, "Close video", tint = Color.White, modifier = Modifier.size(22.dp))
                    }
                }
            }
        }
    }
}

@Composable
private fun FileAttachmentCard(
    mediaDataUrl: String?,
    mediaMime: String?,
    mediaFilename: String?,
    mediaSizeBytes: Long,
    isOnDarkBubble: Boolean,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val colors = LocalMyceliumColors.current
    val scope = rememberCoroutineScope()
    val safeName = remember(mediaFilename, mediaMime) {
        mediaFilename?.takeIf { it.isNotBlank() } ?: "Attachment"
    }
    val urlHead = mediaDataUrl?.take(64)
    val resolvedMime = remember(mediaMime, urlHead) {
        mediaMime?.takeIf { it.isNotBlank() }
            ?: mediaDataUrl?.trim()?.lowercase()?.takeIf { it.startsWith("data:") }
                ?.substringAfter("data:")?.substringBefore(';')?.substringBefore(',')
                ?.takeIf { it.isNotBlank() }
            ?: "application/octet-stream"
    }
    val urlSizeKey = if (mediaSizeBytes > 0L) null else mediaDataUrl?.takeIf { it.isNotBlank() }?.let(::fastMediaCacheKey)
    val displayBytes = remember(mediaSizeBytes, urlSizeKey) {
        if (mediaSizeBytes > 0L) mediaSizeBytes
        else decodeBase64MediaBytes(mediaDataUrl)?.size?.toLong() ?: 0L
    }
    val cardBg = if (isOnDarkBubble) Color.White.copy(alpha = 0.16f) else colors.canvas
    val cardBorder = if (isOnDarkBubble) Color.White.copy(alpha = 0.25f) else colors.hairline
    val primaryText = if (isOnDarkBubble) Color.White else colors.inkPrimary
    val secondaryText = if (isOnDarkBubble) Color.White.copy(alpha = 0.82f) else colors.inkSecondary
    val iconTint = if (isOnDarkBubble) Color.White else colors.brandPrimary
    val iconBg = if (isOnDarkBubble) Color.White.copy(alpha = 0.20f) else colors.brandTint

    val saveLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument(resolvedMime),
    ) { destUri ->
        val raw = mediaDataUrl ?: return@rememberLauncherForActivityResult
        if (destUri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val savedOk = withContext(Dispatchers.IO) {
                val bytes = decodeBase64MediaBytes(raw) ?: return@withContext false
                runCatching {
                    context.contentResolver.openOutputStream(destUri)?.use { out ->
                        out.write(bytes)
                        out.flush()
                    } != null
                }.getOrDefault(false)
            }
            Toast.makeText(
                context,
                if (savedOk) "Saved $safeName" else "Couldn't save file.",
                Toast.LENGTH_SHORT,
            ).show()
        }
    }

    val fileIcon = remember(resolvedMime, safeName) {
        val lower = safeName.lowercase()
        when {
            resolvedMime.contains("pdf") || lower.endsWith(".pdf") -> Icons.Rounded.PictureAsPdf
            resolvedMime.startsWith("audio/") -> Icons.Rounded.AudioFile
            resolvedMime.contains("zip") || lower.endsWith(".zip") || lower.endsWith(".tar") || lower.endsWith(".gz") -> Icons.Rounded.FolderZip
            resolvedMime.startsWith("text/") || lower.endsWith(".txt") || lower.endsWith(".md") || lower.endsWith(".doc") || lower.endsWith(".docx") -> Icons.Rounded.Description
            else -> Icons.AutoMirrored.Rounded.InsertDriveFile
        }
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = cardBg,
        modifier = modifier
            .fillMaxWidth()
            .border(1.dp, cardBorder, RoundedCornerShape(14.dp)),
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Surface(shape = RoundedCornerShape(10.dp), color = iconBg, modifier = Modifier.size(38.dp)) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(fileIcon, contentDescription = null, tint = iconTint, modifier = Modifier.size(20.dp))
                    }
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = safeName,
                        color = primaryText,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.5.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    val meta = buildString {
                        if (displayBytes > 0L) append(formatByteSize(displayBytes))
                        val ext = safeName.substringAfterLast('.', "").uppercase()
                        if (ext.isNotBlank() && ext.length <= 6) {
                            if (isNotEmpty()) append(" · ")
                            append(ext)
                        }
                    }.ifBlank { "File" }
                    Text(
                        text = meta,
                        color = secondaryText,
                        fontSize = 11.5.sp,
                        maxLines = 1,
                    )
                }
            }
            if (!mediaDataUrl.isNullOrBlank()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    val btnBorder = androidx.compose.foundation.BorderStroke(1.dp, cardBorder)
                    val btnColors = ButtonDefaults.outlinedButtonColors(contentColor = primaryText)
                    OutlinedButton(
                        onClick = { saveLauncher.launch(safeName) },
                        shape = RoundedCornerShape(999.dp),
                        border = btnBorder,
                        colors = btnColors,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Rounded.Download, null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("Save", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val file = withContext(Dispatchers.IO) {
                                    ensureCachedMediaFile(
                                        context = context,
                                        dirName = "shared_posts",
                                        dataUrlOrBase64 = mediaDataUrl,
                                        filename = safeName,
                                        mime = resolvedMime,
                                        preserveFilename = true,
                                    )
                                }
                                if (file == null) {
                                    Toast.makeText(context, "Couldn't open file.", Toast.LENGTH_SHORT).show()
                                    return@launch
                                }
                                val contentUri = FileProvider.getUriForFile(
                                    context,
                                    "${context.packageName}.fileprovider",
                                    file,
                                )
                                val viewIntent = Intent(Intent.ACTION_VIEW).apply {
                                    setDataAndType(contentUri, resolvedMime)
                                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                }
                                val opened = runCatching { context.startActivity(viewIntent) }.isSuccess
                                if (!opened) {
                                    val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                        type = resolvedMime
                                        putExtra(Intent.EXTRA_STREAM, contentUri)
                                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                    }
                                    runCatching {
                                        context.startActivity(Intent.createChooser(shareIntent, "Open $safeName"))
                                    }.onFailure {
                                        Toast.makeText(context, "No app available to open this file.", Toast.LENGTH_SHORT).show()
                                    }
                                }
                            }
                        },
                        shape = RoundedCornerShape(999.dp),
                        border = btnBorder,
                        colors = btnColors,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.AutoMirrored.Rounded.OpenInNew, null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("Open", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

@Composable
fun rememberDecodedBitmap(dataUrlOrBase64: String?): ImageBitmap? {
    if (dataUrlOrBase64.isNullOrBlank()) return null
    val cacheKey = fastMediaCacheKey(dataUrlOrBase64)
    val cached = BitmapMemoryCache.get(cacheKey)
    var bitmap by remember(cacheKey) { mutableStateOf(cached) }

    LaunchedEffect(cacheKey) {
        val hit = BitmapMemoryCache.get(cacheKey)
        if (hit != null) {
            bitmap = hit
            return@LaunchedEffect
        }
        val decoded = withContext(Dispatchers.Default) {
            decodeDataUrlOrBase64ToBitmap(dataUrlOrBase64)
        }
        if (decoded != null) {
            BitmapMemoryCache.put(cacheKey, decoded)
            bitmap = decoded
        }
    }

    return cached ?: bitmap
}

@Composable
fun rememberUriPreviewBitmap(uri: Uri?, isVideo: Boolean = false): ImageBitmap? {
    val context = LocalContext.current
    val bitmap by produceState<ImageBitmap?>(initialValue = null, uri, isVideo) {
        value = if (uri == null) {
            null
        } else {
            withContext(Dispatchers.IO) {
                if (isVideo) {
                    ImagePickerUtil.inspectUriAttachmentPreview(context, uri).thumbnail
                } else {
                    val b64 = ImagePickerUtil.encodeAvatarBase64(context, uri)
                    decodeDataUrlOrBase64ToBitmap(b64)
                }
            }
        }
    }
    return bitmap
}

@Composable
fun rememberUriAttachmentPreview(uri: Uri?): UriAttachmentPreview? {
    val context = LocalContext.current
    val preview by produceState<UriAttachmentPreview?>(initialValue = null, uri) {
        value = if (uri == null) {
            null
        } else {
            withContext(Dispatchers.IO) {
                ImagePickerUtil.inspectUriAttachmentPreview(context, uri)
            }
        }
    }
    return preview
}

package com.mycelium.app.ui.util

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import java.io.File

/**
 * Copies the installed base APK to cache as `Mycelium-Universal.apk` and launches
 * the Android share sheet so users can pass the installer to a friend nearby.
 */
fun shareMyceliumApk(context: Context) {
    runCatching {
        val srcApk = File(context.applicationInfo.sourceDir)
        val shareDir = File(context.cacheDir, "shared_apk").apply { mkdirs() }
        val dstApk = File(shareDir, "Mycelium-Universal.apk")
        srcApk.copyTo(dstApk, overwrite = true)
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            dstApk,
        )
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "application/vnd.android.package-archive"
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(
            Intent.createChooser(sendIntent, "Send Mycelium App Installer"),
        )
    }
}

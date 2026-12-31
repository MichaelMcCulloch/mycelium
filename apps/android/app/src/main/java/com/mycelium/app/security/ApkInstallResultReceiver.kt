package com.mycelium.app.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Receives non-exported PackageInstaller commit callbacks and post-replacement notifications.
 */
class ApkInstallResultReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        when (action) {
            ACTION_APK_INSTALL_STATUS -> handleInstallStatus(context, intent)
            Intent.ACTION_MY_PACKAGE_REPLACED -> {
                val pendingResult = goAsync()
                val appContext = context.applicationContext
                receiverScope.launch {
                    try {
                        ApkUpdateManager.onPackageReplaced(appContext)
                    } finally {
                        pendingResult.finish()
                    }
                }
            }
        }
    }

    private fun handleInstallStatus(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -1)
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirmIntent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_INTENT)
                }
                if (confirmIntent == null) {
                    ApkInstallStatusBus.transitionTo(ApkInstallPhase.Failed("Missing installer confirmation intent."))
                    return
                }
                confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                runCatching {
                    context.startActivity(confirmIntent)
                }.onSuccess {
                    ApkInstallStatusBus.transitionTo(ApkInstallPhase.InstallerLaunched)
                }.onFailure { err ->
                    ApkInstallStatusBus.transitionTo(ApkInstallPhase.Failed(err.message))
                }
            }
            PackageInstaller.STATUS_SUCCESS -> {
                ApkInstallStatusBus.transitionTo(ApkInstallPhase.Installed)
            }
            PackageInstaller.STATUS_FAILURE_ABORTED -> {
                ApkInstallStatusBus.transitionTo(ApkInstallPhase.Cancelled)
            }
            else -> {
                val detail = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                ApkInstallStatusBus.transitionTo(ApkInstallPhase.Failed(detail))
            }
        }
    }

    companion object {
        const val ACTION_APK_INSTALL_STATUS = "com.mycelium.app.ACTION_APK_INSTALL_STATUS"
        private val receiverScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }
}

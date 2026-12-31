package com.mycelium.app.security

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.pm.PackageInfoCompat
import com.mycelium.app.BuildConfig
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONObject

sealed interface ApkInstallPhase {
    val isPreparingActive: Boolean
        get() = this is Preparing || this is CommittingSession

    data object Idle : ApkInstallPhase
    data object Preparing : ApkInstallPhase
    data object CommittingSession : ApkInstallPhase
    data object InstallerLaunched : ApkInstallPhase
    data object Installed : ApkInstallPhase
    data object Cancelled : ApkInstallPhase
    data class Failed(val detail: String? = null) : ApkInstallPhase
}

object ApkInstallStatusBus {
    private val _phase = MutableStateFlow<ApkInstallPhase>(ApkInstallPhase.Idle)
    val phase: StateFlow<ApkInstallPhase> = _phase.asStateFlow()

    internal fun transitionTo(next: ApkInstallPhase) {
        _phase.value = next
    }

    internal fun resetToIdle() {
        _phase.value = ApkInstallPhase.Idle
    }
}

class InstallPermissionRequiredException :
    SecurityException("Install permission from unknown sources is required.")

/**
 * Coordinates Universal APK self-seeding registration, OS-level pinned signing-certificate
 * verification, anti-downgrade validation, and user-consented `PackageInstaller.Session` commits.
 */
object ApkUpdateManager {

    private const val MAX_UNIVERSAL_APK_BYTES = 96L * 1024L * 1024L
    private const val STREAM_BUFFER_BYTES = 64 * 1024
    private const val SEED_CACHE_PREFS = "mycelium_apk_seed_cache"
    private const val KEY_VERSION_CODE = "version_code"
    private const val KEY_APK_LENGTH = "apk_length"
    private const val KEY_APK_LAST_MODIFIED = "apk_last_modified"
    private const val KEY_CERT_SHA256 = "cert_sha256"

    private data class ApkSeedRegistrationKey(
        val versionCode: Long,
        val apkLength: Long,
        val apkLastModified: Long,
        val certSha256Hex: String,
    )

    private val seedCacheLock = Any()
    @Volatile private var cachedSeedRegistration: ApkSeedRegistrationKey? = null

    fun getInstalledVersionCode(context: Context): Long {
        val pkgInfo = getPackageInfoCompat(context, 0) ?: return BuildConfig.VERSION_CODE.toLong()
        return PackageInfoCompat.getLongVersionCode(pkgInfo)
    }

    fun getInstalledSigningCertSha256Hex(context: Context): String {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val pkgInfo = getPackageInfoCompat(context, PackageManager.GET_SIGNING_CERTIFICATES)
                    ?: return ""
                val signingInfo = pkgInfo.signingInfo ?: return ""
                if (signingInfo.hasMultipleSigners()) return ""
                val certBytes = signingInfo.apkContentsSigners?.firstOrNull()?.toByteArray()
                    ?: return ""
                sha256Hex(certBytes)
            } else {
                @Suppress("DEPRECATION")
                val pkgInfo = getPackageInfoCompat(context, PackageManager.GET_SIGNATURES)
                    ?: return ""
                @Suppress("DEPRECATION")
                val sigs = pkgInfo.signatures
                if (sigs == null || sigs.size != 1) return ""
                sha256Hex(sigs.first().toByteArray())
            }
        } catch (_: Throwable) {
            ""
        }
    }

    suspend fun registerInstalledUniversalApkForSocialSeeding(context: Context): JSONObject? =
        withContext(Dispatchers.IO) {
            if (!MyceliumNativeBridge.isNativeLoaded) return@withContext null
            val appCtx = context.applicationContext ?: context
            val baseApkPath = appCtx.applicationInfo?.sourceDir.orEmpty()
            val apkFile = File(baseApkPath)
            if (baseApkPath.isBlank() || !apkFile.isFile) return@withContext null
            val certSha256Hex = getInstalledSigningCertSha256Hex(appCtx)
            if (certSha256Hex.length != 64) return@withContext null

            val installedVersionCode = getInstalledVersionCode(appCtx)
            val key = ApkSeedRegistrationKey(
                versionCode = installedVersionCode,
                apkLength = apkFile.length(),
                apkLastModified = apkFile.lastModified(),
                certSha256Hex = certSha256Hex,
            )
            val dataDir = File(appCtx.filesDir, "mycelium_node").absolutePath
            if (!MyceliumNativeBridge.isNodeActive(dataDir)) {
                return@withContext null
            }
            if (isApkSeedAlreadyRegistered(appCtx, key)) {
                return@withContext null
            }

            val payload = JSONObject()
                .put("apkPath", baseApkPath)
                .put("versionCode", installedVersionCode)
                .put("signingCertSha256Hex", certSha256Hex)

            val resp = MyceliumNativeBridge.dispatchIpc(
                windowLabel = "vault-admin",
                command = "apk_register_installed",
                payloadJson = payload.toString(),
            )
            if (resp.optBoolean("ok", true)) {
                persistApkSeedRegistration(appCtx, key)
            }
            resp
        }

    private fun isApkSeedAlreadyRegistered(context: Context, key: ApkSeedRegistrationKey): Boolean {
        synchronized(seedCacheLock) {
            if (cachedSeedRegistration == key) return true
            val prefs = runCatching {
                context.getSharedPreferences(SEED_CACHE_PREFS, Context.MODE_PRIVATE)
            }.getOrNull() ?: return false
            val matches = prefs.getLong(KEY_VERSION_CODE, -1L) == key.versionCode &&
                prefs.getLong(KEY_APK_LENGTH, -1L) == key.apkLength &&
                prefs.getLong(KEY_APK_LAST_MODIFIED, -1L) == key.apkLastModified &&
                prefs.getString(KEY_CERT_SHA256, null) == key.certSha256Hex
            if (matches) {
                cachedSeedRegistration = key
            }
            return matches
        }
    }

    private fun persistApkSeedRegistration(context: Context, key: ApkSeedRegistrationKey) {
        synchronized(seedCacheLock) {
            cachedSeedRegistration = key
            runCatching {
                context.getSharedPreferences(SEED_CACHE_PREFS, Context.MODE_PRIVATE)
                    .edit()
                    .putLong(KEY_VERSION_CODE, key.versionCode)
                    .putLong(KEY_APK_LENGTH, key.apkLength)
                    .putLong(KEY_APK_LAST_MODIFIED, key.apkLastModified)
                    .putString(KEY_CERT_SHA256, key.certSha256Hex)
                    .apply()
            }
        }
    }

    suspend fun onPackageReplaced(context: Context) = withContext(Dispatchers.IO) {
        if (!MyceliumNativeBridge.isNativeLoaded) return@withContext
        val snapshot = PolymorphicKeystore(context).probeAndEnsureKeys()
        val dataDir = File(context.filesDir, "mycelium_node").absolutePath

        val initResp = MyceliumNativeBridge.initNode(
            dataDir = dataDir,
            handle = "",
            apiLevel = snapshot.apiLevel,
            hasStrongBox = snapshot.hasStrongBox,
            isTeeHardwareBacked = snapshot.isTeeHardwareBacked,
            udpBindAddr = "[::]:0",
        )
        if (!initResp.optBoolean("ok", false) || initResp.optString("state", "") != "active") {
            return@withContext
        }
        registerInstalledUniversalApkForSocialSeeding(context)
    }

    fun verifyStagedApkArchiveOsLevel(
        context: Context,
        stagedApkFile: File,
        expectedVersionCode: Long,
        expectedSha256Hex: String? = null,
    ): Result<Unit> {
        if (!stagedApkFile.isFile ||
            stagedApkFile.length() <= 0L ||
            stagedApkFile.length() > MAX_UNIVERSAL_APK_BYTES
        ) {
            return Result.failure(SecurityException("Staged APK missing or exceeds size bounds."))
        }

        if (!expectedSha256Hex.isNullOrBlank()) {
            val expectedDigest = hexToBytes(expectedSha256Hex)
                ?: return Result.failure(SecurityException("Invalid expected SHA-256 digest."))
            val actualDigest = runCatching { sha256File(stagedApkFile) }.getOrNull()
                ?: return Result.failure(SecurityException("Unable to digest staged APK."))
            if (!MessageDigest.isEqual(actualDigest, expectedDigest)) {
                return Result.failure(SecurityException("Staged APK digest mismatch."))
            }
        }

        val pinnedCertHex = getInstalledSigningCertSha256Hex(context)
        val pinnedCertBytes = hexToBytes(pinnedCertHex)
        if (pinnedCertBytes == null || pinnedCertBytes.size != 32) {
            return Result.failure(SecurityException("Unable to read pinned signing certificate."))
        }

        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_SIGNATURES
        }

        val archiveInfo = getPackageArchiveInfoCompat(
            packageManager = context.packageManager,
            archiveFilePath = stagedApkFile.absolutePath,
            flags = flags,
        ) ?: return Result.failure(SecurityException("Unable to parse staged APK archive."))

        if (archiveInfo.packageName != context.packageName) {
            return Result.failure(SecurityException("Staged APK package name mismatch."))
        }

        val installedVersionCode = getInstalledVersionCode(context)
        val archiveVersionCode = PackageInfoCompat.getLongVersionCode(archiveInfo)
        if (archiveVersionCode != expectedVersionCode || archiveVersionCode <= installedVersionCode) {
            return Result.failure(
                SecurityException("Staged APK version failed anti-downgrade verification."),
            )
        }

        val archiveCertBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = archiveInfo.signingInfo
                ?: return Result.failure(SecurityException("Staged APK missing signing info."))
            if (signingInfo.hasMultipleSigners()) {
                return Result.failure(SecurityException("Staged APK has multiple signers."))
            }
            signingInfo.apkContentsSigners?.firstOrNull()?.toByteArray()
                ?: return Result.failure(SecurityException("Staged APK missing signer certificate."))
        } else {
            @Suppress("DEPRECATION")
            val sigs = archiveInfo.signatures
            if (sigs == null || sigs.size != 1) {
                return Result.failure(
                    SecurityException("Staged APK must have exactly one signing certificate."),
                )
            }
            sigs.first().toByteArray()
        }

        val archiveCertDigest = MessageDigest.getInstance("SHA-256").digest(archiveCertBytes)
        if (!MessageDigest.isEqual(archiveCertDigest, pinnedCertBytes)) {
            return Result.failure(SecurityException("Staged APK signing certificate mismatch."))
        }

        return Result.success(Unit)
    }

    fun installVerifiedStagedApk(
        context: Context,
        stagedApkFile: File,
        expectedVersionCode: Long,
        expectedSha256Hex: String? = null,
    ): Result<Unit> {
        verifyStagedApkArchiveOsLevel(
            context = context,
            stagedApkFile = stagedApkFile,
            expectedVersionCode = expectedVersionCode,
            expectedSha256Hex = expectedSha256Hex,
        ).onFailure { return Result.failure(it) }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            val manageIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}"),
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            runCatching { context.startActivity(manageIntent) }
            return Result.failure(InstallPermissionRequiredException())
        }

        val packageInstaller = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(
            PackageInstaller.SessionParams.MODE_FULL_INSTALL,
        ).apply {
            setAppPackageName(context.packageName)
            setSize(stagedApkFile.length())
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
            }
        }

        var sessionId = -1
        return try {
            sessionId = packageInstaller.createSession(params)
            packageInstaller.openSession(sessionId).use { session ->
                session.openWrite("mycelium_verified_update", 0, stagedApkFile.length()).use { out ->
                    FileInputStream(stagedApkFile).use { input ->
                        val buffer = ByteArray(STREAM_BUFFER_BYTES)
                        while (true) {
                            val read = input.read(buffer)
                            if (read <= 0) break
                            out.write(buffer, 0, read)
                        }
                    }
                    session.fsync(out)
                }

                val callbackIntent = Intent(context, ApkInstallResultReceiver::class.java).apply {
                    action = ApkInstallResultReceiver.ACTION_APK_INSTALL_STATUS
                }
                val pendingFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
                } else {
                    PendingIntent.FLAG_UPDATE_CURRENT
                }
                val statusIntent = PendingIntent.getBroadcast(
                    context,
                    sessionId,
                    callbackIntent,
                    pendingFlags,
                )
                session.commit(statusIntent.intentSender)
            }
            Result.success(Unit)
        } catch (t: Throwable) {
            if (sessionId != -1) {
                runCatching { packageInstaller.abandonSession(sessionId) }
            }
            Result.failure(t)
        }
    }

    private fun getPackageInfoCompat(context: Context, flags: Int): PackageInfo? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.PackageInfoFlags.of(flags.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(context.packageName, flags)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun getPackageArchiveInfoCompat(
        packageManager: PackageManager,
        archiveFilePath: String,
        flags: Int,
    ): PackageInfo? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageArchiveInfo(
                    archiveFilePath,
                    PackageManager.PackageInfoFlags.of(flags.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageArchiveInfo(archiveFilePath, flags)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun sha256File(file: File): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(STREAM_BUFFER_BYTES)
        FileInputStream(file).use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest()
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun hexToBytes(hex: String): ByteArray? {
        val clean = hex.trim()
        if (clean.length != 64 || clean.length % 2 != 0) return null
        val out = ByteArray(32)
        for (i in 0 until 32) {
            val hi = Character.digit(clean[i * 2], 16)
            val lo = Character.digit(clean[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}

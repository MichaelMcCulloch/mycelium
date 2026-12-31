package com.mycelium.app.security

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator

enum class HardwareSecurityTier {
    STRONGBOX,
    TEE,
    SOFTWARE_MISSING_SELF,
    UNSUPPORTED,
}

data class DeviceSecuritySnapshot(
    val apiLevel: Int,
    val tier: HardwareSecurityTier,
    val hasStrongBox: Boolean,
    val isTeeHardwareBacked: Boolean,
    val attestationChainCount: Int,
)

internal enum class PersistedKeyBacking {
    STRONGBOX,
    NON_STRONGBOX,
    UNKNOWN,
}

internal sealed interface KeystoreProbeOutcome {
    data class Definitive(val snapshot: DeviceSecuritySnapshot) : KeystoreProbeOutcome
    data class TransientFailure(val fallbackSnapshot: DeviceSecuritySnapshot) : KeystoreProbeOutcome
}

/**
 * Pure classification helper used both by runtime Android keystore probing and JVM unit tests.
 */
fun classifyHardwareTier(
    apiLevel: Int,
    hasStrongBox: Boolean,
    isTeeBacked: Boolean,
): HardwareSecurityTier {
    return when {
        apiLevel < Build.VERSION_CODES.N -> HardwareSecurityTier.UNSUPPORTED
        apiLevel >= Build.VERSION_CODES.P && hasStrongBox -> HardwareSecurityTier.STRONGBOX
        apiLevel >= Build.VERSION_CODES.N && isTeeBacked -> HardwareSecurityTier.TEE
        else -> HardwareSecurityTier.SOFTWARE_MISSING_SELF
    }
}

internal fun resolvePreExistingKeyBacking(
    storedBackingRaw: String?,
    storedCertDigestHex: String?,
    liveCertDigestHex: String?,
): PersistedKeyBacking {
    if (liveCertDigestHex.isNullOrBlank() ||
        storedCertDigestHex.isNullOrBlank() ||
        !liveCertDigestHex.equals(storedCertDigestHex, ignoreCase = true)
    ) {
        return PersistedKeyBacking.UNKNOWN
    }
    return when (storedBackingRaw?.trim()?.uppercase()) {
        "STRONGBOX" -> PersistedKeyBacking.STRONGBOX
        "NON_STRONGBOX" -> PersistedKeyBacking.NON_STRONGBOX
        else -> PersistedKeyBacking.UNKNOWN
    }
}

internal fun resolveKeyHardwareBacking(
    apiLevel: Int,
    securityLevel: Int?,
    isInsideSecureHardware: Boolean,
    persistedBacking: PersistedKeyBacking,
): Pair<Boolean, Boolean> {
    return if (apiLevel >= Build.VERSION_CODES.S && securityLevel != null) {
        val strongBox = securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
        val tee = strongBox || securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        strongBox to tee
    } else {
        // On API 28-30, KeyInfo lacks securityLevel: never assume StrongBox unless generation metadata confirmed it.
        val strongBox = apiLevel >= Build.VERSION_CODES.P &&
            isInsideSecureHardware &&
            persistedBacking == PersistedKeyBacking.STRONGBOX
        strongBox to isInsideSecureHardware
    }
}

internal fun evaluateCacheableProbe(
    currentCache: DeviceSecuritySnapshot?,
    probe: () -> KeystoreProbeOutcome,
): Pair<DeviceSecuritySnapshot, DeviceSecuritySnapshot?> {
    if (currentCache != null) return currentCache to currentCache
    return when (val outcome = probe()) {
        is KeystoreProbeOutcome.Definitive -> {
            val nextCache = if (outcome.snapshot.tier != HardwareSecurityTier.UNSUPPORTED) {
                outcome.snapshot
            } else {
                null
            }
            outcome.snapshot to nextCache
        }
        is KeystoreProbeOutcome.TransientFailure -> {
            // Never cache transient KeyStore / KeyFactory failures as permanent SOFTWARE_MISSING_SELF.
            outcome.fallbackSnapshot to null
        }
    }
}

/**
 * Polymorphic Android Keystore probe (`minSdk = 29`) that adapts gracefully across TEE,
 * API 28–30 StrongBox with persisted key-backing verification, and API 31+ `KeyInfo.securityLevel`,
 * while never crashing on software-only emulators or caching transient KeyStore errors.
 */
class PolymorphicKeystore(private val context: Context) {

    fun probeAndEnsureKeys(): DeviceSecuritySnapshot {
        cachedProbe?.let { return it }
        synchronized(probeLock) {
            val (result, updatedCache) = evaluateCacheableProbe(cachedProbe, ::probeAndEnsureKeysUncached)
            if (updatedCache != null) {
                cachedProbe = updatedCache
            }
            return result
        }
    }

    private fun probeAndEnsureKeysUncached(): KeystoreProbeOutcome {
        val apiLevel = Build.VERSION.SDK_INT
        if (apiLevel < Build.VERSION_CODES.N) {
            return KeystoreProbeOutcome.Definitive(
                DeviceSecuritySnapshot(
                    apiLevel = apiLevel,
                    tier = HardwareSecurityTier.UNSUPPORTED,
                    hasStrongBox = false,
                    isTeeHardwareBacked = false,
                    attestationChainCount = 0,
                ),
            )
        }

        val hasStrongBoxFeature = apiLevel >= Build.VERSION_CODES.P &&
            runCatching {
                context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
            }.getOrDefault(false)

        val keyguardManager = runCatching {
            context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        }.getOrNull()
        val isDeviceSecure = keyguardManager?.isDeviceSecure == true

        val keyStore = try {
            KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        } catch (_: Throwable) {
            return KeystoreProbeOutcome.TransientFailure(
                DeviceSecuritySnapshot(
                    apiLevel = apiLevel,
                    tier = HardwareSecurityTier.SOFTWARE_MISSING_SELF,
                    hasStrongBox = false,
                    isTeeHardwareBacked = false,
                    attestationChainCount = 0,
                ),
            )
        }

        val (attestPrivateKey, persistedBacking) = ensureAttestationKey(
            keyStore = keyStore,
            apiLevel = apiLevel,
            tryStrongBox = hasStrongBoxFeature,
            isDeviceSecure = isDeviceSecure,
        )

        ensureWrappingKey(
            keyStore = keyStore,
            apiLevel = apiLevel,
            tryStrongBox = hasStrongBoxFeature,
            isDeviceSecure = isDeviceSecure,
        )

        if (attestPrivateKey == null) {
            return KeystoreProbeOutcome.TransientFailure(
                DeviceSecuritySnapshot(
                    apiLevel = apiLevel,
                    tier = HardwareSecurityTier.SOFTWARE_MISSING_SELF,
                    hasStrongBox = false,
                    isTeeHardwareBacked = false,
                    attestationChainCount = 0,
                ),
            )
        }

        val inspected = inspectKeyHardwareBacking(
            keyStore = keyStore,
            privateKey = attestPrivateKey,
            apiLevel = apiLevel,
            persistedBacking = persistedBacking,
        ) ?: return KeystoreProbeOutcome.TransientFailure(
            DeviceSecuritySnapshot(
                apiLevel = apiLevel,
                tier = HardwareSecurityTier.SOFTWARE_MISSING_SELF,
                hasStrongBox = false,
                isTeeHardwareBacked = false,
                attestationChainCount = 0,
            ),
        )

        val (strongBoxActive, teeActive) = inspected
        val chainCount = try {
            keyStore.getCertificateChain(ATTEST_KEY_ALIAS)?.size ?: 0
        } catch (_: Throwable) {
            0
        }

        val effectiveHasStrongBox = hasStrongBoxFeature && strongBoxActive
        val tier = classifyHardwareTier(
            apiLevel = apiLevel,
            hasStrongBox = effectiveHasStrongBox,
            isTeeBacked = teeActive,
        )

        return KeystoreProbeOutcome.Definitive(
            DeviceSecuritySnapshot(
                apiLevel = apiLevel,
                tier = tier,
                hasStrongBox = effectiveHasStrongBox,
                isTeeHardwareBacked = teeActive || effectiveHasStrongBox,
                attestationChainCount = chainCount,
            ),
        )
    }

    private fun computeLeafCertDigestHex(keyStore: KeyStore, alias: String): String? =
        runCatching {
            val certBytes = keyStore.getCertificateChain(alias)?.firstOrNull()?.encoded ?: return null
            val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
            digest.joinToString("") { "%02x".format(it) }
        }.getOrNull()

    private fun readPersistedAttestationKeyBacking(keyStore: KeyStore): PersistedKeyBacking {
        val liveDigest = computeLeafCertDigestHex(keyStore, ATTEST_KEY_ALIAS) ?: return PersistedKeyBacking.UNKNOWN
        val prefs = runCatching {
            context.getSharedPreferences(KEYSTORE_META_PREFS, Context.MODE_PRIVATE)
        }.getOrNull() ?: return PersistedKeyBacking.UNKNOWN
        val rawBacking = prefs.getString(KEY_ATTEST_BACKING, null)
        val storedDigest = prefs.getString(KEY_ATTEST_CERT_SHA256, null)
        return resolvePreExistingKeyBacking(rawBacking, storedDigest, liveDigest)
    }

    private fun persistAttestationKeyBacking(keyStore: KeyStore, backing: PersistedKeyBacking) {
        if (backing == PersistedKeyBacking.UNKNOWN) return
        val liveDigest = computeLeafCertDigestHex(keyStore, ATTEST_KEY_ALIAS) ?: return
        runCatching {
            context.getSharedPreferences(KEYSTORE_META_PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_ATTEST_BACKING, backing.name)
                .putString(KEY_ATTEST_CERT_SHA256, liveDigest)
                .apply()
        }
    }

    private fun ensureAttestationKey(
        keyStore: KeyStore,
        apiLevel: Int,
        tryStrongBox: Boolean,
        isDeviceSecure: Boolean,
    ): Pair<PrivateKey?, PersistedKeyBacking> {
        try {
            if (keyStore.containsAlias(ATTEST_KEY_ALIAS)) {
                val existing = keyStore.getKey(ATTEST_KEY_ALIAS, null) as? PrivateKey
                if (existing != null) {
                    return existing to readPersistedAttestationKeyBacking(keyStore)
                }
            }
        } catch (_: Throwable) {
            // Re-generate below if keystore entry was invalidated.
        }

        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }

        if (tryStrongBox && apiLevel >= Build.VERSION_CODES.P) {
            try {
                val priv = generateEcKeyPair(
                    apiLevel = apiLevel,
                    useStrongBox = true,
                    withAttestation = true,
                    isDeviceSecure = isDeviceSecure,
                    challenge = challenge,
                ).private
                persistAttestationKeyBacking(keyStore, PersistedKeyBacking.STRONGBOX)
                return priv to PersistedKeyBacking.STRONGBOX
            } catch (_: StrongBoxUnavailableException) {
                // Fall back to TEE below.
            } catch (_: Throwable) {
                // Fall back to TEE / non-StrongBox below.
            }
        }

        try {
            val priv = generateEcKeyPair(
                apiLevel = apiLevel,
                useStrongBox = false,
                withAttestation = true,
                isDeviceSecure = isDeviceSecure,
                challenge = challenge,
            ).private
            persistAttestationKeyBacking(keyStore, PersistedKeyBacking.NON_STRONGBOX)
            return priv to PersistedKeyBacking.NON_STRONGBOX
        } catch (_: Throwable) {
            // Some software emulators reject setAttestationChallenge; retry without attestation.
        }

        return try {
            val priv = generateEcKeyPair(
                apiLevel = apiLevel,
                useStrongBox = false,
                withAttestation = false,
                isDeviceSecure = false,
                challenge = challenge,
            ).private
            persistAttestationKeyBacking(keyStore, PersistedKeyBacking.NON_STRONGBOX)
            priv to PersistedKeyBacking.NON_STRONGBOX
        } catch (_: Throwable) {
            null to PersistedKeyBacking.UNKNOWN
        }
    }

    private fun generateEcKeyPair(
        apiLevel: Int,
        useStrongBox: Boolean,
        withAttestation: Boolean,
        isDeviceSecure: Boolean,
        challenge: ByteArray,
    ): KeyPair {
        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            ANDROID_KEYSTORE,
        )
        val builder = KeyGenParameterSpec.Builder(
            ATTEST_KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)

        if (withAttestation) {
            builder.setAttestationChallenge(challenge)
        }
        if (apiLevel >= Build.VERSION_CODES.P && useStrongBox) {
            builder.setIsStrongBoxBacked(true)
            builder.setUnlockedDeviceRequired(true)
        }
        if (apiLevel >= Build.VERSION_CODES.R && isDeviceSecure) {
            try {
                builder.setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                )
            } catch (_: Throwable) {
                // Biometrics may not be enrolled on this device; continue without auth gate.
            }
        }

        generator.initialize(builder.build())
        return generator.generateKeyPair()
    }

    private fun ensureWrappingKey(
        keyStore: KeyStore,
        apiLevel: Int,
        tryStrongBox: Boolean,
        isDeviceSecure: Boolean,
    ) {
        try {
            if (keyStore.containsAlias(VAULT_WRAP_KEY_ALIAS)) return
        } catch (_: Throwable) {
            // Proceed to generate.
        }

        if (tryStrongBox && apiLevel >= Build.VERSION_CODES.P) {
            try {
                generateAesKey(apiLevel, useStrongBox = true, isDeviceSecure = isDeviceSecure)
                return
            } catch (_: StrongBoxUnavailableException) {
                // Fall back to TEE / software.
            } catch (_: Throwable) {
                // Fall back below.
            }
        }

        try {
            generateAesKey(apiLevel, useStrongBox = false, isDeviceSecure = isDeviceSecure)
        } catch (_: Throwable) {
            // Ignore cleanly on software-only emulators.
        }
    }

    private fun generateAesKey(
        apiLevel: Int,
        useStrongBox: Boolean,
        isDeviceSecure: Boolean,
    ) {
        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE,
        )
        val builder = KeyGenParameterSpec.Builder(
            VAULT_WRAP_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)

        if (apiLevel >= Build.VERSION_CODES.P && useStrongBox) {
            builder.setIsStrongBoxBacked(true)
            builder.setUnlockedDeviceRequired(true)
        }
        if (apiLevel >= Build.VERSION_CODES.R && isDeviceSecure) {
            try {
                builder.setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                )
            } catch (_: Throwable) {
                // Continue without biometric lock if none enrolled.
            }
        }

        generator.init(builder.build())
        generator.generateKey()
    }

    private fun inspectKeyHardwareBacking(
        keyStore: KeyStore,
        privateKey: PrivateKey,
        apiLevel: Int,
        persistedBacking: PersistedKeyBacking,
    ): Pair<Boolean, Boolean>? {
        return try {
            val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(privateKey, KeyInfo::class.java)
            val securityLevel = if (apiLevel >= Build.VERSION_CODES.S) {
                keyInfo.securityLevel
            } else {
                null
            }
            @Suppress("DEPRECATION")
            val insideSecureHw = if (apiLevel >= Build.VERSION_CODES.S) {
                securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                    securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
            } else {
                keyInfo.isInsideSecureHardware
            }
            val resolved = resolveKeyHardwareBacking(
                apiLevel = apiLevel,
                securityLevel = securityLevel,
                isInsideSecureHardware = insideSecureHw,
                persistedBacking = persistedBacking,
            )
            if (apiLevel >= Build.VERSION_CODES.S && persistedBacking == PersistedKeyBacking.UNKNOWN) {
                persistAttestationKeyBacking(
                    keyStore,
                    if (resolved.first) PersistedKeyBacking.STRONGBOX else PersistedKeyBacking.NON_STRONGBOX,
                )
            }
            resolved
        } catch (_: Throwable) {
            null
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ATTEST_KEY_ALIAS = "mycelium_device_attest_v1"
        private const val VAULT_WRAP_KEY_ALIAS = "mycelium_vault_wrap_v1"
        private const val KEYSTORE_META_PREFS = "mycelium_keystore_meta"
        private const val KEY_ATTEST_BACKING = "attest_key_backing_v1"
        private const val KEY_ATTEST_CERT_SHA256 = "attest_key_cert_sha256_v1"

        private val probeLock = Any()

        @Volatile
        private var cachedProbe: DeviceSecuritySnapshot? = null

        internal fun resetCachedProbeForTest() {
            synchronized(probeLock) {
                cachedProbe = null
            }
        }
    }
}

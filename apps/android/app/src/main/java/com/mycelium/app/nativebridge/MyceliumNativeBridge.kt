package com.mycelium.app.nativebridge

import org.json.JSONException
import org.json.JSONObject

/**
 * Panic-safe JNI bridge to `libmycelium_android.so`.
 *
 * Loads the native library lazily inside a guarded `UnsatisfiedLinkError` block so
 * local JVM unit tests and Compose previews execute cleanly without a device `.so`.
 */
object MyceliumNativeBridge {

    @Volatile
    var isNativeLoaded: Boolean = false
        private set

    init {
        isNativeLoaded = try {
            System.loadLibrary("mycelium_android")
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    private external fun nativeInitNode(
        dataDir: String,
        handle: String,
        apiLevel: Int,
        hasStrongBox: Boolean,
        isTeeHardwareBacked: Boolean,
        udpBindAddr: String,
    ): String

    private external fun nativeNodeLifecycleStatus(dataDir: String): String

    private external fun nativeDispatchIpc(
        windowLabel: String,
        command: String,
        payloadJson: String,
    ): String

    private external fun nativePeripheralCommandJson(
        op: String,
        payloadJson: String,
    ): String

    private external fun nativeBleFragmentDatagram(
        payload: ByteArray,
        msgId: Int,
        maxChunkBytes: Int,
    ): Array<ByteArray>?

    private external fun nativeBleFragmentGattDatagram(
        payload: ByteArray,
        msgId: Int,
        senderBleLinkId: ByteArray,
        maxPayloadBytes: Int,
    ): Array<ByteArray>?

    private external fun nativeBleIngestFragment(
        peerKey: Long,
        fragment: ByteArray,
        nowMs: Long,
    ): ByteArray?

    private external fun nativeBleIngestGattWireFrame(
        gattFrame: ByteArray,
        nowMs: Long,
    ): ByteArray?

    private external fun nativeL2capEncodeFrame(payload: ByteArray): ByteArray?

    private external fun nativeL2capPushPeerBytes(
        peerKey: Long,
        chunk: ByteArray,
    ): Array<ByteArray>?

    private external fun nativeL2capRemovePeer(peerKey: Long)

    private external fun nativeSonicIngestPcm16Le(
        generation: Long,
        pcm16Le: ByteArray,
        sampleRateHz: Int,
    ): String

    private external fun nativeEncodeQrMatrix(text: String): String

    private external fun nativeClassifySecurityTier(
        apiLevel: Int,
        hasStrongBox: Boolean,
        isTeeHardwareBacked: Boolean,
    ): String

    private external fun nativeHandleUnifiedPushWake(payload: ByteArray): String

    private external fun nativeDecodeQrLuminance(
        yPlane: ByteArray,
        width: Int,
        height: Int,
        rowStride: Int,
    ): String

    private external fun nativeGetSonicPairPcm(overrideText: String): ByteArray?

    private external fun nativeDecodeSonicPairPcm(
        pcm16Le: ByteArray,
        sampleRateHz: Int,
    ): String

    private external fun nativeGetUdpSocketFds(): IntArray?

    private external fun nativeEnableBleBearer(): String

    private external fun nativeInjectBlePacket(
        bleLinkIdHex: String,
        packet: ByteArray,
    ): String

    private external fun nativeDrainBlePackets(maxPackets: Int): String

    private external fun nativeWaitBlePackets(maxPackets: Int, timeoutMs: Long): String

    private external fun nativeNotifyBlePeerDisconnected(bleLinkIdHex: String): Boolean

    private external fun nativeNotifyBleBearerReset(): Boolean

    private external fun nativePollEvents(maxEvents: Int): String

    private external fun nativeWaitEvents(maxEvents: Int, timeoutMs: Long): String

    fun initNode(
        dataDir: String,
        handle: String,
        apiLevel: Int,
        hasStrongBox: Boolean,
        isTeeHardwareBacked: Boolean,
        udpBindAddr: String = "[::]:0",
    ): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeInitNode(
                dataDir,
                handle,
                apiLevel,
                hasStrongBox,
                isTeeHardwareBacked,
                udpBindAddr,
            )
        }
    }

    fun nodeLifecycleStatus(dataDir: String = ""): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeNodeLifecycleStatus(dataDir)
        }
    }

    fun isNodeActive(dataDir: String = ""): Boolean {
        if (!isNativeLoaded) return false
        val status = nodeLifecycleStatus(dataDir)
        return status.optBoolean("ok", false) && status.optString("state", "") == "active"
    }

    fun dispatchIpc(
        windowLabel: String,
        command: String,
        payloadJson: String = "{}",
    ): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeDispatchIpc(windowLabel, command, payloadJson)
        }
    }

    fun dispatchIpcRaw(
        windowLabel: String,
        command: String,
        payloadJson: String = "{}",
    ): String? {
        if (!isNativeLoaded) {
            return null
        }
        return try {
            nativeDispatchIpc(windowLabel, command, payloadJson)
        } catch (_: UnsatisfiedLinkError) {
            isNativeLoaded = false
            null
        } catch (_: Throwable) {
            null
        }
    }

    fun peripheralCommandJson(
        op: String,
        payloadJson: String = "{}",
    ): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativePeripheralCommandJson(op, payloadJson)
        }
    }

    fun bleFragmentDatagram(
        payload: ByteArray,
        msgId: Int = -1,
        maxChunkBytes: Int = 180,
    ): Array<ByteArray> {
        if (!isNativeLoaded) {
            return emptyArray()
        }
        return try {
            nativeBleFragmentDatagram(payload, msgId, maxChunkBytes) ?: emptyArray()
        } catch (_: UnsatisfiedLinkError) {
            isNativeLoaded = false
            emptyArray()
        } catch (_: Throwable) {
            emptyArray()
        }
    }

    fun bleFragmentGattDatagram(
        payload: ByteArray,
        msgId: Int = -1,
        senderBleLinkId: ByteArray,
        maxPayloadBytes: Int = 180,
    ): Array<ByteArray> {
        if (!isNativeLoaded || senderBleLinkId.size != 8) {
            return emptyArray()
        }
        return try {
            nativeBleFragmentGattDatagram(payload, msgId, senderBleLinkId, maxPayloadBytes)
                ?: emptyArray()
        } catch (_: UnsatisfiedLinkError) {
            isNativeLoaded = false
            emptyArray()
        } catch (_: Throwable) {
            emptyArray()
        }
    }

    fun bleIngestFragment(
        peerKey: Long,
        fragment: ByteArray,
        nowMs: Long,
    ): ByteArray? {
        if (!isNativeLoaded) {
            return null
        }
        return try {
            nativeBleIngestFragment(peerKey, fragment, nowMs)
        } catch (_: UnsatisfiedLinkError) {
            isNativeLoaded = false
            null
        } catch (_: Throwable) {
            null
        }
    }

    fun bleIngestGattWireFrame(
        gattFrame: ByteArray,
        nowMs: Long,
    ): ByteArray? {
        if (!isNativeLoaded) {
            return null
        }
        return try {
            nativeBleIngestGattWireFrame(gattFrame, nowMs)
        } catch (_: UnsatisfiedLinkError) {
            isNativeLoaded = false
            null
        } catch (_: Throwable) {
            null
        }
    }

    fun l2capEncodeFrame(payload: ByteArray): ByteArray {
        if (!isNativeLoaded || payload.isEmpty() || payload.size > MAX_L2CAP_FRAME_BYTES) {
            return ByteArray(0)
        }
        return try {
            nativeL2capEncodeFrame(payload) ?: ByteArray(0)
        } catch (_: UnsatisfiedLinkError) {
            isNativeLoaded = false
            ByteArray(0)
        } catch (_: Throwable) {
            ByteArray(0)
        }
    }

    fun l2capPushPeerBytes(
        peerKey: Long,
        chunk: ByteArray,
    ): Array<ByteArray>? {
        if (!isNativeLoaded) {
            return null
        }
        return try {
            nativeL2capPushPeerBytes(peerKey, chunk)
        } catch (_: UnsatisfiedLinkError) {
            isNativeLoaded = false
            null
        } catch (_: Throwable) {
            null
        }
    }

    fun l2capRemovePeer(peerKey: Long) {
        if (!isNativeLoaded) {
            return
        }
        try {
            nativeL2capRemovePeer(peerKey)
        } catch (_: UnsatisfiedLinkError) {
            isNativeLoaded = false
        } catch (_: Throwable) {
            // Safe no-op on JNI teardown.
        }
    }

    fun sonicIngestPcm16Le(
        generation: Long,
        pcm16Le: ByteArray,
        sampleRateHz: Int = 48_000,
    ): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeSonicIngestPcm16Le(generation, pcm16Le, sampleRateHz)
        }
    }

    fun encodeQrMatrix(text: String): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeEncodeQrMatrix(text)
        }
    }

    fun classifySecurityTier(
        apiLevel: Int,
        hasStrongBox: Boolean,
        isTeeHardwareBacked: Boolean,
    ): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeClassifySecurityTier(apiLevel, hasStrongBox, isTeeHardwareBacked)
        }
    }

    fun handleUnifiedPushWake(payload: ByteArray): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeHandleUnifiedPushWake(payload)
        }
    }

    fun decodeQrLuminance(
        yPlane: ByteArray,
        width: Int,
        height: Int,
        rowStride: Int,
    ): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeDecodeQrLuminance(yPlane, width, height, rowStride)
        }
    }

    fun getSonicPairPcm(overrideText: String = ""): ByteArray? {
        if (!isNativeLoaded) {
            return null
        }
        return runCatching {
            nativeGetSonicPairPcm(overrideText)
        }.getOrNull()?.takeIf { it.isNotEmpty() }
    }

    fun decodeSonicPairPcm(
        pcm16Le: ByteArray,
        sampleRateHz: Int = 48000,
    ): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeDecodeSonicPairPcm(pcm16Le, sampleRateHz)
        }
    }

    /**
     * Returns all 3 bindable native UDP socket file descriptors as a 3-element [IntArray]:
     * `[primaryV4Fd, primaryV6Fd, lanV4Fd]` (with `-1` for any absent socket, never exposing
     * kernel-only sockets).
     */
    fun getUdpSocketFds(): IntArray {
        if (!isNativeLoaded) {
            return intArrayOf(-1, -1, -1)
        }
        return try {
            val raw = nativeGetUdpSocketFds() ?: return intArrayOf(-1, -1, -1)
            when {
                raw.size >= 3 -> intArrayOf(raw[0], raw[1], raw[2])
                raw.size == 2 -> intArrayOf(raw[0], -1, raw[1])
                raw.size == 1 -> intArrayOf(raw[0], -1, -1)
                else -> intArrayOf(-1, -1, -1)
            }
        } catch (_: UnsatisfiedLinkError) {
            isNativeLoaded = false
            intArrayOf(-1, -1, -1)
        } catch (_: Throwable) {
            intArrayOf(-1, -1, -1)
        }
    }

    fun enableBleBearer(): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeEnableBleBearer()
        }
    }

    fun injectBlePacket(bleLinkIdHex: String, packet: ByteArray): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeInjectBlePacket(bleLinkIdHex, packet)
        }
    }

    fun drainBlePackets(maxPackets: Int = 16): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativeDrainBlePackets(maxPackets)
        }
    }

    fun waitBlePackets(maxPackets: Int = 16, timeoutMs: Long = 30_000L): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        val (clampedPackets, clampedTimeout) = clampWaitBlePacketsArgs(maxPackets, timeoutMs)
        return parseSafeJson {
            nativeWaitBlePackets(clampedPackets, clampedTimeout)
        }
    }

    fun notifyBlePeerDisconnected(bleLinkIdHex: String): Boolean {
        if (!isNativeLoaded) {
            return false
        }
        return try {
            nativeNotifyBlePeerDisconnected(bleLinkIdHex)
        } catch (_: UnsatisfiedLinkError) {
            isNativeLoaded = false
            false
        } catch (_: Throwable) {
            false
        }
    }

    fun notifyBleBearerReset(): Boolean {
        if (!isNativeLoaded) {
            return false
        }
        return try {
            nativeNotifyBleBearerReset()
        } catch (_: UnsatisfiedLinkError) {
            isNativeLoaded = false
            false
        } catch (_: Throwable) {
            false
        }
    }

    fun pollEvents(maxEvents: Int = 32): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        return parseSafeJson {
            nativePollEvents(maxEvents.coerceIn(1, 128))
        }
    }

    fun waitEvents(maxEvents: Int = 32, timeoutMs: Long = 30_000L): JSONObject {
        if (!isNativeLoaded) {
            return offlineFallbackError("native_unavailable")
        }
        val (clampedEvents, clampedTimeout) = clampWaitEventsArgs(maxEvents, timeoutMs)
        return parseSafeJson {
            nativeWaitEvents(clampedEvents, clampedTimeout)
        }
    }

    const val MAX_L2CAP_FRAME_BYTES: Int = 65_536

    internal fun clampWaitEventsArgs(maxEvents: Int, timeoutMs: Long): Pair<Int, Long> =
        maxEvents.coerceIn(1, 128) to timeoutMs.coerceIn(0L, 60_000L)

    internal fun clampWaitBlePacketsArgs(maxPackets: Int, timeoutMs: Long): Pair<Int, Long> =
        maxPackets.coerceIn(1, 64) to timeoutMs.coerceIn(0L, 60_000L)

    private inline fun parseSafeJson(call: () -> String): JSONObject {
        return try {
            val raw = call()
            JSONObject(raw)
        } catch (e: UnsatisfiedLinkError) {
            isNativeLoaded = false
            offlineFallbackError(e.message ?: "native_link_error")
        } catch (e: JSONException) {
            offlineFallbackError(e.message ?: "invalid_native_json")
        } catch (t: Throwable) {
            offlineFallbackError(t.message ?: "native_call_failed")
        }
    }

    private fun offlineFallbackError(reason: String): JSONObject =
        JSONObject().apply {
            put("ok", false)
            put("error", reason)
        }
}

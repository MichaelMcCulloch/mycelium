package com.mycelium.app.net

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.net.wifi.aware.WifiAwareManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.content.ContextCompat
import com.mycelium.app.model.AirShareBearerHint
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import java.io.Closeable
import java.io.InputStream
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import kotlin.coroutines.resume

data class EphemeralHotspotCredentials(
    val ssid: String,
    val passphrase: String,
    val gatewayAddr: String,
)

data class AirSharePhyCapabilities(
    val wifiAwareSupported: Boolean,
    val wifiAwareAvailable: Boolean,
    val localOnlyHotspotSupported: Boolean,
    val bleL2capSupported: Boolean,
)

class AirShareL2capServerHandle internal constructor(
    val psm: Int,
    private val serverSocket: BluetoothServerSocket?,
) : Closeable {
    private val closedFlag = AtomicBoolean(false)

    internal val isClosedForTest: Boolean
        get() = closedFlag.get()

    fun accept(): BluetoothSocket? = runCatching { serverSocket?.accept() }.getOrNull()

    fun accept(timeoutMs: Int): BluetoothSocket? =
        runCatching { serverSocket?.accept(timeoutMs) }.getOrNull()

    override fun close() {
        if (closedFlag.compareAndSet(false, true)) {
            runCatching { serverSocket?.close() }
        }
    }
}

/**
 * Native Android PHY transport helper for AirShare:
 * - Wi-Fi Aware (NAN) capability/availability probe (API 26+)
 * - Ephemeral LocalOnlyHotspot start/stop returning `(ssid, passphrase, gatewayAddr)` (API 26+)
 * - BLE 5 L2CAP CoC insecure server/client channel helpers (API 29+)
 */
class AirSharePhyManager(context: Context) : Closeable {

    internal sealed interface HotspotState {
        data object Stopped : HotspotState
        data class Starting(val gen: Long) : HotspotState
        data class Active(
            val gen: Long,
            val reservation: AutoCloseable,
            val credentials: EphemeralHotspotCredentials,
        ) : HotspotState
        data object Closed : HotspotState
    }

    internal sealed interface L2capServerState {
        data object Stopped : L2capServerState
        data class Listening(
            val gen: Long,
            val handle: AirShareL2capServerHandle,
            val acceptJob: Job,
        ) : L2capServerState
        data object Closed : L2capServerState
    }

    private val appContext = context.applicationContext ?: context
    private val mainLooper = Looper.getMainLooper()
    private val mainHandler: Handler? = if (mainLooper != null) Handler(mainLooper) else null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    internal val lock = Any()
    private val acceptedL2capSockets = ConcurrentHashMap.newKeySet<BluetoothSocket>()

    private var hotspotGen: Long = 0L
    @Volatile internal var hotspotState: HotspotState = HotspotState.Stopped
        private set

    private var l2capGen: Long = 0L
    @Volatile internal var l2capState: L2capServerState = L2capServerState.Stopped
        private set

    private inline fun syncNativePhy(op: String, payloadJson: () -> String = { "{}" }): JSONObject? {
        if (!MyceliumNativeBridge.isNativeLoaded) return null
        return runCatching {
            MyceliumNativeBridge.peripheralCommandJson(op, payloadJson())
        }.getOrNull()
    }

    fun probeCapabilities(): AirSharePhyCapabilities {
        val pm = appContext.packageManager
        val wifiAwareSupported = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            pm.hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE)
        val wifiAwareAvailable = if (wifiAwareSupported && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            runCatching {
                val mgr = appContext.getSystemService(Context.WIFI_AWARE_SERVICE) as? WifiAwareManager
                mgr?.isAvailable == true
            }.getOrDefault(false)
        } else {
            false
        }
        val localOnlyHotspotSupported = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            pm.hasSystemFeature(PackageManager.FEATURE_WIFI)
        val bleL2capSupported = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)
        return AirSharePhyCapabilities(
            wifiAwareSupported = wifiAwareSupported,
            wifiAwareAvailable = wifiAwareAvailable,
            localOnlyHotspotSupported = localOnlyHotspotSupported,
            bleL2capSupported = bleL2capSupported,
        )
    }

    fun isWifiAwareAvailable(): Boolean = probeCapabilities().wifiAwareAvailable

    fun hasHotspotPermission(): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return ContextCompat.checkSelfPermission(
                appContext,
                Manifest.permission.NEARBY_WIFI_DEVICES,
            ) == PackageManager.PERMISSION_GRANTED
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            return ContextCompat.checkSelfPermission(
                appContext,
                Manifest.permission.ACCESS_FINE_LOCATION,
            ) == PackageManager.PERMISSION_GRANTED
        }
        return false
    }

    fun currentHotspotCredentials(): EphemeralHotspotCredentials? =
        synchronized(lock) {
            (hotspotState as? HotspotState.Active)?.credentials
        }

    internal val activeL2capServerHandle: AirShareL2capServerHandle?
        get() = synchronized(lock) {
            (l2capState as? L2capServerState.Listening)?.handle
        }

    internal fun beginHotspotStartForTest(): Long? = synchronized(lock) {
        if (hotspotState is HotspotState.Closed) return null
        val nativeGen = syncNativePhy("airshare_phy_begin_hotspot")
            ?.takeIf { it.optBoolean("ok", false) }
            ?.let { resp -> if (resp.isNull("generation")) -1L else resp.optLong("generation", 0L) }
        if (nativeGen == -1L) return null
        val myGen = if (nativeGen != null && nativeGen > 0L) {
            hotspotGen = maxOf(hotspotGen + 1L, nativeGen)
            nativeGen
        } else {
            ++hotspotGen
        }
        hotspotState = HotspotState.Starting(myGen)
        myGen
    }

    internal fun abortHotspotStartingIfGen(expectedGen: Long) {
        synchronized(lock) {
            val cur = hotspotState
            if (cur is HotspotState.Starting && cur.gen == expectedGen) {
                syncNativePhy("airshare_phy_fail_or_stop_hotspot") { """{"generation":$expectedGen}""" }
                hotspotState = HotspotState.Stopped
            }
        }
    }

    /**
     * Commits a started hotspot reservation only if [expectedGen] is still actively [HotspotState.Starting];
     * if the start timed out, was stopped, or the PHY manager closed, immediately closes [reservation].
     */
    internal fun commitHotspotStarted(
        expectedGen: Long,
        reservation: AutoCloseable,
        creds: EphemeralHotspotCredentials,
    ): Boolean {
        val accepted = synchronized(lock) {
            val cur = hotspotState
            if (cur is HotspotState.Starting && cur.gen == expectedGen) {
                val nativeResp = syncNativePhy("airshare_phy_commit_hotspot") { """{"generation":$expectedGen}""" }
                val nativeAccepted = nativeResp == null ||
                    (nativeResp.optBoolean("ok", false) && nativeResp.optBoolean("accepted", false))
                if (nativeAccepted) {
                    hotspotState = HotspotState.Active(
                        gen = expectedGen,
                        reservation = reservation,
                        credentials = creds,
                    )
                    true
                } else {
                    hotspotState = HotspotState.Stopped
                    false
                }
            } else {
                false
            }
        }
        if (!accepted) {
            runCatching { reservation.close() }
        }
        return accepted
    }

    internal fun handleHotspotStoppedOrFailed(expectedGen: Long) {
        val staleRes: AutoCloseable?
        synchronized(lock) {
            val cur = hotspotState
            when {
                cur is HotspotState.Starting && cur.gen == expectedGen -> {
                    staleRes = null
                    syncNativePhy("airshare_phy_fail_or_stop_hotspot") { """{"generation":$expectedGen}""" }
                    hotspotState = HotspotState.Stopped
                }
                cur is HotspotState.Active && cur.gen == expectedGen -> {
                    staleRes = cur.reservation
                    syncNativePhy("airshare_phy_fail_or_stop_hotspot") { """{"generation":$expectedGen}""" }
                    hotspotState = HotspotState.Stopped
                }
                else -> {
                    staleRes = null
                }
            }
        }
        runCatching { staleRes?.close() }
    }

    @SuppressLint("MissingPermission")
    suspend fun startLocalOnlyHotspot(timeoutMs: Long = 10_000L): Result<EphemeralHotspotCredentials> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return Result.failure(UnsupportedOperationException("Local-only hotspot requires Android 8.0 or newer"))
        }
        synchronized(lock) {
            when (val cur = hotspotState) {
                is HotspotState.Closed ->
                    return Result.failure(IllegalStateException("AirShare PHY manager is closed"))
                is HotspotState.Active ->
                    return Result.success(cur.credentials)
                else -> Unit
            }
        }
        if (!hasHotspotPermission()) {
            return Result.failure(SecurityException("Nearby Wi-Fi permission is required for direct transfer"))
        }
        val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: return Result.failure(IllegalStateException("Wi-Fi service unavailable"))

        val myGen = synchronized(lock) {
            when (val cur = hotspotState) {
                is HotspotState.Closed ->
                    return Result.failure(IllegalStateException("AirShare PHY manager is closed"))
                is HotspotState.Active ->
                    return Result.success(cur.credentials)
                else -> {
                    val nativeGen = syncNativePhy("airshare_phy_begin_hotspot")
                        ?.takeIf { it.optBoolean("ok", false) && !it.isNull("generation") }
                        ?.optLong("generation", 0L)
                        ?.takeIf { it > 0L }
                    val g = if (nativeGen != null) {
                        hotspotGen = maxOf(hotspotGen + 1L, nativeGen)
                        nativeGen
                    } else {
                        ++hotspotGen
                    }
                    hotspotState = HotspotState.Starting(g)
                    g
                }
            }
        }

        val result = try {
            withTimeoutOrNull(timeoutMs) {
                suspendCancellableCoroutine { cont ->
                    try {
                        wifiManager.startLocalOnlyHotspot(
                            object : WifiManager.LocalOnlyHotspotCallback() {
                                override fun onStarted(reservation: WifiManager.LocalOnlyHotspotReservation?) {
                                    if (reservation == null) {
                                        abortHotspotStartingIfGen(myGen)
                                        if (cont.isActive) {
                                            cont.resume(Result.failure(IllegalStateException("Hotspot reservation missing")))
                                        }
                                        return
                                    }
                                    val creds = extractHotspotCredentials(reservation)
                                    if (creds == null) {
                                        runCatching { reservation.close() }
                                        abortHotspotStartingIfGen(myGen)
                                        if (cont.isActive) {
                                            cont.resume(Result.failure(IllegalStateException("Could not read hotspot credentials")))
                                        }
                                        return
                                    }
                                    val committed = commitHotspotStarted(myGen, reservation, creds)
                                    if (cont.isActive) {
                                        if (committed) {
                                            cont.resume(Result.success(creds))
                                        } else {
                                            cont.resume(Result.failure(IllegalStateException("Hotspot start cancelled")))
                                        }
                                    }
                                }

                                override fun onStopped() {
                                    handleHotspotStoppedOrFailed(myGen)
                                }

                                override fun onFailed(reason: Int) {
                                    handleHotspotStoppedOrFailed(myGen)
                                    if (cont.isActive) {
                                        cont.resume(Result.failure(IllegalStateException("Could not start local hotspot ($reason)")))
                                    }
                                }
                            },
                            mainHandler,
                        )
                    } catch (sec: SecurityException) {
                        abortHotspotStartingIfGen(myGen)
                        if (cont.isActive) cont.resume(Result.failure(sec))
                    } catch (t: Throwable) {
                        abortHotspotStartingIfGen(myGen)
                        if (cont.isActive) cont.resume(Result.failure(t))
                    }
                }
            }
        } finally {
            // If timed out or cancelled while still in Starting(myGen), transition cleanly to Stopped
            // so any late onStarted(reservation) immediately closes reservation.
            abortHotspotStartingIfGen(myGen)
        }
        return result ?: Result.failure(IllegalStateException("Timed out starting local hotspot"))
    }

    fun stopLocalOnlyHotspot() {
        val reservationToClose: AutoCloseable?
        synchronized(lock) {
            if (hotspotState is HotspotState.Closed) return
            hotspotGen++
            syncNativePhy("airshare_phy_stop_hotspot")
            reservationToClose = (hotspotState as? HotspotState.Active)?.reservation
            hotspotState = HotspotState.Stopped
        }
        runCatching { reservationToClose?.close() }
    }

    @SuppressLint("MissingPermission")
    fun openInsecureL2capChannelServer(
        onEnvelopeReceived: ((String) -> Unit)? = null,
    ): AirShareL2capServerHandle? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        if (!BleProximityMeshManager.hasBlePermissions(appContext)) return null
        synchronized(lock) {
            when (val cur = l2capState) {
                is L2capServerState.Closed -> return null
                is L2capServerState.Listening -> {
                    if (cur.acceptJob.isActive) {
                        return cur.handle
                    }
                    val nextGen = ++l2capGen
                    val job = launchL2capAcceptLoop(nextGen, cur.handle, onEnvelopeReceived)
                    l2capState = L2capServerState.Listening(nextGen, cur.handle, job)
                    return cur.handle
                }
                L2capServerState.Stopped -> Unit
            }
            val adapter = getBluetoothAdapter() ?: return null
            if (!adapter.isEnabled) return null
            return runCatching {
                val serverSocket = adapter.listenUsingInsecureL2capChannel()
                val psm = serverSocket.psm
                if (psm <= 0) {
                    runCatching { serverSocket.close() }
                    return@runCatching null
                }
                val nativeGen = syncNativePhy("airshare_phy_begin_l2cap")
                    ?.takeIf { it.optBoolean("ok", false) && !it.isNull("generation") }
                    ?.optLong("generation", 0L)
                    ?.takeIf { it > 0L }
                val nextGen = if (nativeGen != null) {
                    l2capGen = maxOf(l2capGen + 1L, nativeGen)
                    nativeGen
                } else {
                    ++l2capGen
                }
                syncNativePhy("airshare_phy_commit_l2cap") {
                    """{"generation":$nextGen,"psm":$psm}"""
                }
                val handle = AirShareL2capServerHandle(psm = psm, serverSocket = serverSocket)
                val job = launchL2capAcceptLoop(nextGen, handle, onEnvelopeReceived)
                l2capState = L2capServerState.Listening(nextGen, handle, job)
                handle
            }.getOrNull()
        }
    }

    internal fun installL2capServerForTest(
        handle: AirShareL2capServerHandle,
        acceptLoopBody: suspend () -> Unit = {},
    ): Job {
        synchronized(lock) {
            val nativeGen = syncNativePhy("airshare_phy_begin_l2cap")
                ?.takeIf { it.optBoolean("ok", false) && !it.isNull("generation") }
                ?.optLong("generation", 0L)
                ?.takeIf { it > 0L }
            val nextGen = if (nativeGen != null) {
                l2capGen = maxOf(l2capGen + 1L, nativeGen)
                nativeGen
            } else {
                ++l2capGen
            }
            syncNativePhy("airshare_phy_commit_l2cap") {
                """{"generation":$nextGen,"psm":${handle.psm.coerceAtLeast(1)}}"""
            }
            val job = scope.launch {
                try {
                    acceptLoopBody()
                } finally {
                    onL2capAcceptLoopExited(handle)
                }
            }
            l2capState = L2capServerState.Listening(nextGen, handle, job)
            return job
        }
    }

    internal fun onL2capAcceptLoopExited(handle: AirShareL2capServerHandle) {
        runCatching { handle.close() }
        synchronized(lock) {
            val cur = l2capState
            if (cur is L2capServerState.Listening && cur.handle === handle) {
                syncNativePhy("airshare_phy_l2cap_exited") { """{"generation":${cur.gen}}""" }
                l2capState = L2capServerState.Stopped
            }
        }
    }

    private fun isListeningHandle(expectedGen: Long, handle: AirShareL2capServerHandle): Boolean =
        synchronized(lock) {
            val cur = l2capState
            cur is L2capServerState.Listening && cur.gen == expectedGen && cur.handle === handle
        }

    private fun launchL2capAcceptLoop(
        expectedGen: Long,
        handle: AirShareL2capServerHandle,
        onEnvelopeReceived: ((String) -> Unit)?,
    ): Job = scope.launch {
        try {
            while (isActive && isListeningHandle(expectedGen, handle)) {
                val client = handle.accept() ?: break
                if (!isActive || !isListeningHandle(expectedGen, handle)) {
                    runCatching { client.close() }
                    break
                }
                acceptedL2capSockets.add(client)
                launch {
                    try {
                        val envelope = runCatching {
                            readLengthPrefixedUtf8Frame(client.inputStream)
                        }.getOrNull()
                        if (!envelope.isNullOrBlank()) {
                            onEnvelopeReceived?.invoke(envelope)
                        }
                    } finally {
                        acceptedL2capSockets.remove(client)
                        runCatching { client.close() }
                    }
                }
            }
        } finally {
            onL2capAcceptLoopExited(handle)
        }
    }

    @SuppressLint("MissingPermission")
    suspend fun connectInsecureL2capChannel(
        device: BluetoothDevice,
        psm: Int,
        timeoutMs: Long = L2CAP_CONNECT_TIMEOUT_MS,
    ): BluetoothSocket? = withContext(Dispatchers.IO) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return@withContext null
        if (psm <= 0 || !BleProximityMeshManager.hasBlePermissions(appContext)) return@withContext null
        val socket = runCatching { device.createInsecureL2capChannel(psm) }.getOrNull()
            ?: return@withContext null
        val connectDone = AtomicBoolean(false)
        val watchdog = scope.launch {
            delay(timeoutMs)
            if (connectDone.compareAndSet(false, true)) {
                runCatching { socket.close() }
            }
        }
        try {
            val ok = runCatching {
                socket.connect()
                true
            }.getOrDefault(false)
            if (connectDone.compareAndSet(false, true) && ok) {
                socket
            } else {
                runCatching { socket.close() }
                null
            }
        } finally {
            watchdog.cancel()
        }
    }

    fun closeL2capServer() {
        val jobToCancel: Job?
        val serverToClose: AirShareL2capServerHandle?
        synchronized(lock) {
            if (l2capState is L2capServerState.Closed) return
            l2capGen++
            syncNativePhy("airshare_phy_stop_l2cap")
            val cur = l2capState as? L2capServerState.Listening
            jobToCancel = cur?.acceptJob
            serverToClose = cur?.handle
            l2capState = L2capServerState.Stopped
        }
        jobToCancel?.cancel()
        serverToClose?.close()
        acceptedL2capSockets.forEach { sock -> runCatching { sock.close() } }
        acceptedL2capSockets.clear()
    }

    fun collectActiveBearerHints(bleLinkId: Long? = null): List<AirShareBearerHint> {
        val hints = ArrayList<AirShareBearerHint>(4)
        val hotspotCreds: EphemeralHotspotCredentials?
        val l2capServer: AirShareL2capServerHandle?
        synchronized(lock) {
            hotspotCreds = (hotspotState as? HotspotState.Active)?.credentials
            l2capServer = (l2capState as? L2capServerState.Listening)?.handle
        }
        hotspotCreds?.let { hotspot ->
            hints += AirShareBearerHint(
                kind = "ephemeral_hotspot",
                ssid = hotspot.ssid,
                passphrase = hotspot.passphrase,
                gatewayAddr = hotspot.gatewayAddr,
            )
        }
        l2capServer?.let { server ->
            hints += AirShareBearerHint(
                kind = "ble_l2cap",
                psm = server.psm,
                bleId = bleLinkId,
            )
        }
        return hints
    }

    fun onTransferCompletedOrCancelled() {
        stopLocalOnlyHotspot()
        closeL2capServer()
    }

    override fun close() {
        val hotspotRes: AutoCloseable?
        val l2capJob: Job?
        val l2capHandle: AirShareL2capServerHandle?
        synchronized(lock) {
            hotspotGen++
            l2capGen++
            syncNativePhy("airshare_phy_close")
            hotspotRes = (hotspotState as? HotspotState.Active)?.reservation
            hotspotState = HotspotState.Closed
            val curL2cap = l2capState as? L2capServerState.Listening
            l2capJob = curL2cap?.acceptJob
            l2capHandle = curL2cap?.handle
            l2capState = L2capServerState.Closed
        }
        runCatching { hotspotRes?.close() }
        l2capJob?.cancel()
        runCatching { l2capHandle?.close() }
        acceptedL2capSockets.forEach { sock -> runCatching { sock.close() } }
        acceptedL2capSockets.clear()
        scope.cancel()
    }

    private fun getBluetoothAdapter(): BluetoothAdapter? =
        (appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter

    private fun extractHotspotCredentials(
        reservation: WifiManager.LocalOnlyHotspotReservation,
    ): EphemeralHotspotCredentials? {
        val (ssid, passphrase) = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val cfg = reservation.softApConfiguration ?: return null
            val rawSsid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                cfg.wifiSsid?.toString()?.trim('"').orEmpty()
            } else {
                @Suppress("DEPRECATION")
                cfg.ssid.orEmpty()
            }
            val pass = cfg.passphrase.orEmpty()
            rawSsid to pass
        } else {
            @Suppress("DEPRECATION")
            val cfg = reservation.wifiConfiguration ?: return null
            cfg.SSID.orEmpty().trim('"') to cfg.preSharedKey.orEmpty().trim('"')
        }
        if (ssid.isBlank() || passphrase.isBlank()) return null
        val gateway = resolveLocalHotspotGatewayIp() ?: DEFAULT_HOTSPOT_GATEWAY_IP
        return EphemeralHotspotCredentials(
            ssid = ssid,
            passphrase = passphrase,
            gatewayAddr = gateway,
        )
    }

    private fun resolveLocalHotspotGatewayIp(): String? = runCatching {
        val interfaces = NetworkInterface.getNetworkInterfaces() ?: return null
        val candidates = ArrayList<Pair<String, String>>()
        while (interfaces.hasMoreElements()) {
            val iface = interfaces.nextElement()
            if (!iface.isUp || iface.isLoopback) continue
            val name = iface.name.lowercase()
            if (!name.contains("ap") && !name.contains("wlan") && !name.contains("swlan")) continue
            val addrs = iface.inetAddresses
            while (addrs.hasMoreElements()) {
                val addr = addrs.nextElement()
                if (addr is Inet4Address && !addr.isLoopbackAddress) {
                    val host = addr.hostAddress ?: continue
                    candidates += name to host
                }
            }
        }
        candidates.firstOrNull { (name, _) -> name.contains("ap") || name.contains("swlan") }?.second
            ?: candidates.firstOrNull()?.second
    }.getOrNull()

    companion object {
        private const val DEFAULT_HOTSPOT_GATEWAY_IP = "192.168.43.1"
        internal const val L2CAP_CONNECT_TIMEOUT_MS = 2_500L
        internal const val MAX_AIRSHARE_L2CAP_FRAME_BYTES = MyceliumNativeBridge.MAX_L2CAP_FRAME_BYTES
        private val l2capStreamKeySeq = AtomicLong(0x41495253_00000001L)

        internal fun readLengthPrefixedUtf8Frame(
            input: InputStream,
            maxBytes: Int = MAX_AIRSHARE_L2CAP_FRAME_BYTES,
        ): String? {
            val boundedMax = maxBytes.coerceIn(1, MAX_AIRSHARE_L2CAP_FRAME_BYTES)
            if (MyceliumNativeBridge.isNativeLoaded && boundedMax == MAX_AIRSHARE_L2CAP_FRAME_BYTES) {
                val streamKey = l2capStreamKeySeq.incrementAndGet()
                val buf = ByteArray(4_096)
                try {
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) return null
                        val slice = if (n == buf.size) buf else buf.copyOf(n)
                        val frames = MyceliumNativeBridge.l2capPushPeerBytes(streamKey, slice) ?: return null
                        if (frames.isNotEmpty()) {
                            return String(frames[0], Charsets.UTF_8).trim().takeIf { it.isNotEmpty() }
                        }
                    }
                } finally {
                    MyceliumNativeBridge.l2capRemovePeer(streamKey)
                }
            }
            val lenBuf = ByteArray(4)
            var headerOff = 0
            while (headerOff < 4) {
                val n = input.read(lenBuf, headerOff, 4 - headerOff)
                if (n <= 0) return null
                headerOff += n
            }
            val payloadLen = ((lenBuf[0].toInt() and 0xFF) shl 24) or
                ((lenBuf[1].toInt() and 0xFF) shl 16) or
                ((lenBuf[2].toInt() and 0xFF) shl 8) or
                (lenBuf[3].toInt() and 0xFF)
            if (payloadLen <= 0 || payloadLen > boundedMax) return null
            val payload = ByteArray(payloadLen)
            var off = 0
            while (off < payloadLen) {
                val n = input.read(payload, off, payloadLen - off)
                if (n <= 0) return null
                off += n
            }
            return String(payload, Charsets.UTF_8).trim().takeIf { it.isNotEmpty() }
        }
    }
}

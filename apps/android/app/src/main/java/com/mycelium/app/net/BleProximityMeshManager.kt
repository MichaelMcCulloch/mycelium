package com.mycelium.app.net

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.*
import android.bluetooth.le.*
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.DeadObjectException
import android.os.ParcelUuid
import android.os.RemoteException
import android.os.SystemClock
import android.util.Base64
import androidx.core.content.ContextCompat
import com.mycelium.app.model.PureJson
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject

data class NearbyBleFriend(
    val bleLinkIdHex: String,
    val handle: String,
    val pairUri: String,
    val rssi: Int,
    val shortTag: String = "",
)

class BleProximityMeshManager(
    context: Context,
    private val elapsedRealtimeMs: () -> Long = SystemClock::elapsedRealtime,
) {

    private val appContext = context.applicationContext ?: context
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _nearbyFriends = MutableStateFlow<List<NearbyBleFriend>>(emptyList())
    val nearbyFriends: StateFlow<List<NearbyBleFriend>> = _nearbyFriends.asStateFlow()

    internal sealed interface AdvertisingPhase {
        data object Inactive : AdvertisingPhase
        data class Starting(
            val callback: AdvertiseCallback,
            val retriedWithoutScanResp: Boolean = false,
        ) : AdvertisingPhase
        data class Running(
            val callback: AdvertiseCallback,
            val withoutScanResp: Boolean = false,
        ) : AdvertisingPhase
    }

    internal sealed interface ScanningPhase {
        data object Inactive : ScanningPhase
        data class Running(val callback: ScanCallback) : ScanningPhase
    }

    internal sealed interface RadioState {
        data object Stopped : RadioState

        data class WaitingAdapterOn(
            val gen: Long,
            val handle: String,
            val pairUri: String,
            val shortTag: String,
        ) : RadioState

        data class Cooldown(
            val untilMs: Long,
            val gen: Long,
            val shouldAutoRestart: Boolean = false,
            val handle: String = "",
            val pairUri: String = "",
            val shortTag: String = "",
        ) : RadioState

        data class Active(
            val gen: Long,
            val adapter: BluetoothAdapter?,
            var advertiser: BluetoothLeAdvertiser? = null,
            var scanner: BluetoothLeScanner? = null,
            var gattServer: BluetoothGattServer? = null,
            var wireCharacteristic: BluetoothGattCharacteristic? = null,
            var l2capServerSocket: BluetoothServerSocket? = null,
            var l2capPsm: Int = 0,
            var l2capAcceptJob: Job? = null,
            var drainJob: Job? = null,
            var advertising: AdvertisingPhase = AdvertisingPhase.Inactive,
            var scanning: ScanningPhase = ScanningPhase.Inactive,
        ) : RadioState
    }

    internal enum class GattClientPhase {
        Disconnected,
        Connecting,
        Discovering,
        ReadingInfo,
        EnablingCccd,
        Ready,
        Failed,
    }

    internal class ClientSession(
        val gatt: BluetoothGatt?,
        val writeMutex: Mutex = Mutex(),
        @Volatile var phase: GattClientPhase = GattClientPhase.Connecting,
        @Volatile var mtu: Int? = null,
        @Volatile var wireChar: BluetoothGattCharacteristic? = null,
        @Volatile var pendingWriteAck: CompletableDeferred<Boolean>? = null,
        @Volatile var consecutiveFailures: Int = 0,
        @Volatile var binderDead: Boolean = false,
        val closed: AtomicBoolean = AtomicBoolean(false),
    ) {
        val readyForWire: Boolean
            get() = phase == GattClientPhase.Ready && !binderDead && !closed.get()
    }

    internal class ServerPeerSession(
        val device: BluetoothDevice?,
        val notifyMutex: Mutex = Mutex(),
        @Volatile var mtu: Int? = null,
        @Volatile var notificationsEnabled: Boolean = false,
        @Volatile var pendingNotifyAck: CompletableDeferred<Boolean>? = null,
        @Volatile var consecutiveFailures: Int = 0,
    )

    internal data class L2capClientChannel(
        val psm: Int,
        val socket: BluetoothSocket,
        val writeMutex: Mutex = Mutex(),
        val readerJob: Job? = null,
    )

    internal class PeerLinkEntry(
        val address: String,
    ) {
        val stateLock = Any()
        // Permanent per-address L2CAP connect mutex: never deleted while held.
        val l2capConnectMutex = Mutex()

        @Volatile var clientPhase: GattClientPhase = GattClientPhase.Disconnected
        @Volatile var clientSession: ClientSession? = null
        @Volatile var serverSession: ServerPeerSession? = null
        @Volatile var l2capChannel: L2capClientChannel? = null
        @Volatile var peerL2capPsm: Int = 0
        @Volatile var bleLinkHex: String? = null
        @Volatile var rssi: Int = -65
        @Volatile var firstSeenMs: Long = 0L
        @Volatile var lastConnectAttemptMs: Long = 0L
        @Volatile var retryPausedUntilMs: Long = 0L
        @Volatile var failureCount: Int = 0
        @Volatile var lastScanPokeMs: Long = 0L
        @Volatile var discoveredFriend: NearbyBleFriend? = null
    }

    internal data class ParsedBleInfoPayload(
        val bleLinkIdHex: String,
        val l2capPsm: Int,
        val handle: String? = null,
        val pairUri: String? = null,
        val shortTag: String = "",
    )

    internal enum class GattIoOutcome { SUCCESS, FAILED, DEAD }

    internal val radioLock = Any()
    private val radioGenCounter = AtomicLong(0L)
    @Volatile internal var radioState: RadioState = RadioState.Stopped

    @Volatile private var highPowerDiscovery = false
    @Volatile private var localBleLinkIdHex = ""
    @Volatile private var localBleLinkBytes = ByteArray(8)
    @Volatile private var localHandle = "@you"
    @Volatile private var localShortTag = ""
    @Volatile private var standingPairUri = ""
    @Volatile internal var localL2capPsm = 0
    @Volatile private var localInfoBytes = ByteArray(0)
    internal val consecutiveServerNotifyFailures = AtomicInteger(0)
    @Volatile private var adapterStateReceiverRegistered = false

    // Consolidated per-address peer link table (replaces 14 scattered ConcurrentHashMaps)
    internal val peersByAddress = ConcurrentHashMap<String, PeerLinkEntry>()
    private val l2capServerClientSockets = ConcurrentHashMap.newKeySet<BluetoothSocket>()

    internal val cooldownUntilElapsedMs: Long
        get() = synchronized(radioLock) {
            (radioState as? RadioState.Cooldown)?.untilMs ?: 0L
        }

    internal var activeDrainJobForTest: Job?
        get() = synchronized(radioLock) { (radioState as? RadioState.Active)?.drainJob }
        set(value) {
            synchronized(radioLock) {
                val cur = radioState
                if (cur is RadioState.Active) {
                    cur.drainJob = value
                } else if (value != null) {
                    val gen = radioGenCounter.incrementAndGet()
                    radioState = RadioState.Active(gen = gen, adapter = null, drainJob = value)
                }
            }
        }

    internal fun peerEntry(address: String): PeerLinkEntry =
        peersByAddress.computeIfAbsent(address) { PeerLinkEntry(it) }

    internal fun bindPeerBleLinkHex(address: String, rawHex: String) {
        val cleanHex = rawHex.trim().lowercase()
        if (cleanHex.length != 16 || cleanHex == localBleLinkIdHex) return
        for (other in peersByAddress.values) {
            if (other.address != address && other.bleLinkHex == cleanHex) {
                synchronized(other.stateLock) {
                    if (other.bleLinkHex == cleanHex) {
                        other.bleLinkHex = null
                        other.discoveredFriend = null
                    }
                }
            }
        }
        val entry = peerEntry(address)
        synchronized(entry.stateLock) {
            entry.bleLinkHex = cleanHex
        }
    }

    internal fun resolveAddressForBleLinkHex(bleLinkHex: String): String? {
        val clean = bleLinkHex.trim().lowercase()
        if (clean.isEmpty()) return null
        return peersByAddress.values.firstOrNull { it.bleLinkHex == clean }?.address
    }

    internal fun resolveBleLinkHexForAddress(address: String): String? =
        peersByAddress[address]?.bleLinkHex

    private fun currentActiveState(): RadioState.Active? =
        radioState as? RadioState.Active

    private fun currentAdapter(): BluetoothAdapter? =
        (radioState as? RadioState.Active)?.adapter

    private val adapterStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
            when (intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)) {
                BluetoothAdapter.STATE_TURNING_OFF,
                BluetoothAdapter.STATE_OFF,
                -> tripDeadAdapterCircuitBreaker()
                BluetoothAdapter.STATE_ON -> {
                    val waiting = prepareAdapterStateOnRestart()
                    notifyNativeBleBearerReset()
                    if (waiting != null) {
                        val expectedGen = waiting.gen
                        scope.launch {
                            startFromQueuedAdapterOn(expectedGen)
                        }
                    }
                }
            }
        }
    }

    internal fun prepareAdapterStateOnRestart(): RadioState.WaitingAdapterOn? {
        synchronized(radioLock) {
            return when (val cur = radioState) {
                is RadioState.WaitingAdapterOn -> cur
                is RadioState.Cooldown -> {
                    if (cur.shouldAutoRestart) {
                        val nextGen = radioGenCounter.incrementAndGet()
                        RadioState.WaitingAdapterOn(
                            gen = nextGen,
                            handle = cur.handle.ifBlank { localHandle },
                            pairUri = cur.pairUri.ifBlank { standingPairUri },
                            shortTag = cur.shortTag.ifBlank { localShortTag },
                        ).also { radioState = it }
                    } else {
                        radioState = RadioState.Stopped
                        null
                    }
                }
                else -> null
            }
        }
    }

    internal fun shouldProceedWithQueuedAdapterOnStart(expectedGen: Long): Boolean =
        synchronized(radioLock) {
            (radioState as? RadioState.WaitingAdapterOn)?.gen == expectedGen
        }

    private fun startFromQueuedAdapterOn(expectedGen: Long): Boolean {
        synchronized(radioLock) {
            val waiting = radioState as? RadioState.WaitingAdapterOn ?: return false
            if (waiting.gen != expectedGen) return false
            syncNativeBleCommand("ble_radio_adapter_on") {
                """{"generation":$expectedGen,"nowMs":${elapsedRealtimeMs().coerceAtLeast(0L)}}"""
            }
            return startLocked(waiting.handle, waiting.pairUri, waiting.shortTag)
        }
    }

    private inline fun syncNativeBleCommand(op: String, payloadJson: () -> String = { "{}" }): JSONObject? {
        if (!MyceliumNativeBridge.isNativeLoaded) return null
        return runCatching {
            MyceliumNativeBridge.peripheralCommandJson(op, payloadJson())
        }.getOrNull()
    }

    private fun registerAdapterStateReceiverLocked() {
        if (adapterStateReceiverRegistered) return
        runCatching {
            ContextCompat.registerReceiver(
                appContext,
                adapterStateReceiver,
                IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            adapterStateReceiverRegistered = true
        }
    }

    private fun unregisterAdapterStateReceiverLocked() {
        if (!adapterStateReceiverRegistered) return
        adapterStateReceiverRegistered = false
        runCatching { appContext.unregisterReceiver(adapterStateReceiver) }
    }

    private fun notifyNativeBlePeerDisconnected(peerHex: String?) {
        val hex = peerHex?.trim()?.lowercase() ?: return
        if (hex.length != 16 || hex == localBleLinkIdHex) return
        try {
            MyceliumNativeBridge.notifyBlePeerDisconnected(hex)
        } catch (_: UnsatisfiedLinkError) {
            // Safe no-op in JVM unit tests without libmycelium_android.so.
        } catch (_: Throwable) {
            // Keep BLE callbacks panic-safe.
        }
    }

    private fun notifyNativeBleBearerReset() {
        try {
            MyceliumNativeBridge.notifyBleBearerReset()
        } catch (_: UnsatisfiedLinkError) {
            // Safe no-op in JVM unit tests without libmycelium_android.so.
        } catch (_: Throwable) {
            // Keep BLE callbacks panic-safe.
        }
    }

    fun updateLocalInfo(handle: String, pairUri: String, shortTag: String = localShortTag) {
        synchronized(radioLock) {
            updateLocalInfoLocked(handle, pairUri, shortTag)
        }
    }

    private fun updateLocalInfoLocked(handle: String, pairUri: String, shortTag: String = localShortTag) {
        if (handle.isNotBlank()) localHandle = handle
        if (pairUri.isNotBlank()) standingPairUri = pairUri
        if (shortTag.isNotBlank()) localShortTag = normalizeShortTag(shortTag)
        rebuildLocalInfoBytesLocked()
    }

    private fun rebuildLocalInfoBytesLocked() {
        localInfoBytes = encodeInfoCharacteristicPayload(
            bleLinkBytes = localBleLinkBytes,
            l2capPsm = localL2capPsm,
            handle = localHandle,
            pairUri = standingPairUri,
            shortTag = localShortTag,
        )
    }

    private fun closeL2capForEntry(entry: PeerLinkEntry) {
        val ch: L2capClientChannel?
        synchronized(entry.stateLock) {
            entry.peerL2capPsm = 0
            ch = entry.l2capChannel
            entry.l2capChannel = null
        }
        ch?.readerJob?.cancel()
        runCatching { ch?.socket?.close() }
    }

    private fun stopL2capAllLocked(active: RadioState.Active?) {
        localL2capPsm = 0
        if (active != null) {
            active.l2capPsm = 0
            active.l2capAcceptJob?.cancel()
            active.l2capAcceptJob = null
            val srv = active.l2capServerSocket
            active.l2capServerSocket = null
            runCatching { srv?.close() }
        }
        rebuildLocalInfoBytesLocked()
        l2capServerClientSockets.forEach { sock -> runCatching { sock.close() } }
        l2capServerClientSockets.clear()
        peersByAddress.values.forEach(::closeL2capForEntry)
    }

    @SuppressLint("MissingPermission")
    private fun startL2capServerLocked(active: RadioState.Active) {
        val adapter = active.adapter ?: return
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            localL2capPsm = 0
            active.l2capPsm = 0
            rebuildLocalInfoBytesLocked()
            return
        }
        if (active.l2capServerSocket != null && active.l2capPsm in 1..0xFFFF) return
        val serverSock = try {
            adapter.listenUsingInsecureL2capChannel()
        } catch (_: DeadObjectException) {
            tripDeadAdapterCircuitBreaker()
            null
        } catch (_: Throwable) {
            null
        }
        if ((radioState as? RadioState.Active)?.gen != active.gen) {
            runCatching { serverSock?.close() }
            return
        }
        val psm = runCatching { serverSock?.psm ?: 0 }.getOrDefault(0)
        if (serverSock == null || psm !in 1..0xFFFF) {
            runCatching { serverSock?.close() }
            localL2capPsm = 0
            active.l2capPsm = 0
            rebuildLocalInfoBytesLocked()
            return
        }
        active.l2capServerSocket = serverSock
        active.l2capPsm = psm
        localL2capPsm = psm
        rebuildLocalInfoBytesLocked()
        active.l2capAcceptJob?.cancel()
        val expectedGen = active.gen
        active.l2capAcceptJob = scope.launch {
            try {
                while (isActive && isActiveGeneration(expectedGen) && active.l2capServerSocket === serverSock) {
                    val accepted = try {
                        serverSock.accept()
                    } catch (_: Throwable) {
                        break
                    } ?: break
                    if (!isActiveGeneration(expectedGen)) {
                        runCatching { accepted.close() }
                        break
                    }
                    l2capServerClientSockets.add(accepted)
                    val readerJob = launch {
                        readIncomingL2capSocketLoop(accepted, expectedGen)
                    }
                    val remoteAddress = runCatching { accepted.remoteDevice?.address }.getOrNull().orEmpty()
                    if (remoteAddress.isNotEmpty()) {
                        attachAcceptedL2capSocketForAddress(remoteAddress, psm, accepted, readerJob)
                    }
                }
            } finally {
                runCatching { serverSock.close() }
            }
        }
    }

    private fun isActiveGeneration(expectedGen: Long): Boolean =
        synchronized(radioLock) {
            (radioState as? RadioState.Active)?.gen == expectedGen
        }

    private suspend fun readIncomingL2capSocketLoop(socket: BluetoothSocket, expectedGen: Long) {
        val remoteAddress = runCatching { socket.remoteDevice?.address }.getOrNull().orEmpty()
        val peerKey = l2capPeerKeyForSocket(remoteAddress, System.identityHashCode(socket))
        try {
            val input = socket.inputStream
            val chunkBuf = ByteArray(4_096)
            while (currentCoroutineContext().isActive && isActiveGeneration(expectedGen)) {
                val readBytes = input.read(chunkBuf)
                if (readBytes <= 0) break
                val slice = if (readBytes == chunkBuf.size) chunkBuf else chunkBuf.copyOf(readBytes)
                val frames = MyceliumNativeBridge.l2capPushPeerBytes(peerKey, slice) ?: break
                if (!isActiveGeneration(expectedGen)) break
                val peerHex = resolveBleLinkHexForAddress(remoteAddress)
                if (peerHex != null && peerHex.length == 16 && peerHex != localBleLinkIdHex) {
                    for (payload in frames) {
                        if (payload.isNotEmpty()) {
                            MyceliumNativeBridge.injectBlePacket(peerHex, payload)
                        } else {
                            pokeNativeIfReady(remoteAddress, peerHex)
                        }
                    }
                }
            }
        } catch (_: Throwable) {
            // Fall back cleanly to GATT if the L2CAP CoC stream closes or exceeds the 64 KiB cap.
        } finally {
            MyceliumNativeBridge.l2capRemovePeer(peerKey)
            l2capServerClientSockets.remove(socket)
            if (remoteAddress.isNotEmpty()) {
                peersByAddress[remoteAddress]?.let { entry ->
                    synchronized(entry.stateLock) {
                        if (entry.l2capChannel?.socket === socket) {
                            entry.l2capChannel = null
                        }
                    }
                }
            }
            runCatching { socket.close() }
        }
    }

    private fun isInCooldownLocked(nowElapsedMs: Long = elapsedRealtimeMs()): Boolean {
        val cd = radioState as? RadioState.Cooldown ?: return false
        return nowElapsedMs < cd.untilMs
    }

    private fun isAdapterHealthy(adapter: BluetoothAdapter?): Boolean {
        if (adapter == null) return false
        synchronized(radioLock) {
            if (isInCooldownLocked()) return false
        }
        return try {
            adapter.isEnabled && adapter.state == BluetoothAdapter.STATE_ON
        } catch (_: Exception) {
            false
        }
    }

    @SuppressLint("MissingPermission")
    internal fun tripDeadAdapterCircuitBreaker() {
        var shouldResetNative = false
        synchronized(radioLock) {
            val prev = radioState
            val now = elapsedRealtimeMs()
            val nextGen = radioGenCounter.incrementAndGet()
            val autoRestart = prev is RadioState.Active ||
                prev is RadioState.WaitingAdapterOn ||
                (prev is RadioState.Cooldown && prev.shouldAutoRestart)
            val prevActive = prev as? RadioState.Active

            consecutiveServerNotifyFailures.set(0)
            prevActive?.drainJob?.cancel()
            prevActive?.drainJob = null
            stopL2capAllLocked(prevActive)

            // Drop dead binder references cleanly without calling disconnect()/close() on GATT handles.
            prevActive?.advertising = AdvertisingPhase.Inactive
            prevActive?.scanning = ScanningPhase.Inactive
            prevActive?.advertiser = null
            prevActive?.scanner = null
            prevActive?.gattServer = null
            prevActive?.wireCharacteristic = null

            radioState = RadioState.Cooldown(
                untilMs = now + DEAD_ADAPTER_COOLDOWN_MS,
                gen = nextGen,
                shouldAutoRestart = autoRestart,
                handle = localHandle,
                pairUri = standingPairUri,
                shortTag = localShortTag,
            )

            clearAllPeersLocked(closeGattHandles = false, markBinderDead = true)
            syncNativeBleCommand("ble_radio_trip_dead") {
                """{"nowMs":${now.coerceAtLeast(0L)},"autoRestart":$autoRestart}"""
            }
            publishNearbyFriends()
            shouldResetNative = true
        }
        if (shouldResetNative) {
            notifyNativeBleBearerReset()
        }
    }

    private fun clearAllPeersLocked(closeGattHandles: Boolean, markBinderDead: Boolean, adapterForClose: BluetoothAdapter? = null) {
        val adapterHealthy = closeGattHandles && hasBlePermissions(appContext) && isAdapterHealthy(adapterForClose)
        for (entry in peersByAddress.values) {
            var client: ClientSession?
            var server: ServerPeerSession?
            var l2cap: L2capClientChannel?
            synchronized(entry.stateLock) {
                client = entry.clientSession
                entry.clientSession = null
                entry.clientPhase = GattClientPhase.Disconnected
                server = entry.serverSession
                entry.serverSession = null
                l2cap = entry.l2capChannel
                entry.l2capChannel = null
                entry.peerL2capPsm = 0
                entry.bleLinkHex = null
                entry.discoveredFriend = null
            }
            l2cap?.readerJob?.cancel()
            runCatching { l2cap?.socket?.close() }
            if (client != null) {
                if (markBinderDead) client.binderDead = true
                val wasOpen = client.closed.compareAndSet(false, true)
                client.pendingWriteAck?.complete(false)
                if (adapterHealthy && wasOpen && !client.binderDead) {
                    client.gatt?.let(::safeCloseGatt)
                }
            }
            server?.pendingNotifyAck?.complete(false)
        }
        peersByAddress.clear()
    }

    fun start(handle: String, pairUri: String, shortTag: String = localShortTag): Boolean {
        synchronized(radioLock) {
            return startLocked(handle, pairUri, shortTag)
        }
    }

    @SuppressLint("MissingPermission")
    private fun startLocked(handle: String, pairUri: String, shortTag: String = localShortTag): Boolean {
        updateLocalInfoLocked(handle, pairUri, shortTag)
        if (!hasBlePermissions(appContext) || !MyceliumNativeBridge.isNativeLoaded) return false

        val nowElapsed = elapsedRealtimeMs()
        val cur = radioState
        if (cur is RadioState.Cooldown && nowElapsed < cur.untilMs) {
            radioState = cur.copy(
                shouldAutoRestart = true,
                handle = localHandle,
                pairUri = standingPairUri,
                shortTag = localShortTag,
            )
            registerAdapterStateReceiverLocked()
            return false
        }
        if (cur is RadioState.Active) {
            if (isAdapterHealthy(cur.adapter)) {
                return true
            }
            teardownActiveHandlesLocked(cur, closeGattHandles = false)
        }

        registerAdapterStateReceiverLocked()
        val manager = appContext.getSystemService(BluetoothManager::class.java)
        val adapter = manager?.adapter?.takeIf { isAdapterHealthy(it) }
        if (manager == null || adapter == null) {
            val nativeSnap = syncNativeBleCommand("ble_radio_request_start") {
                """{"adapterOn":false,"nowMs":${nowElapsed.coerceAtLeast(0L)}}"""
            }?.optJSONObject("radio")
            val waitGen = nativeSnap?.optLong("generation", 0L)?.takeIf { it > 0L }
                ?: radioGenCounter.incrementAndGet()
            radioGenCounter.updateAndGet { curGen -> maxOf(curGen, waitGen) }
            radioState = RadioState.WaitingAdapterOn(
                gen = waitGen,
                handle = localHandle,
                pairUri = standingPairUri,
                shortTag = localShortTag,
            )
            return false
        }

        val bearerResp = MyceliumNativeBridge.enableBleBearer()
        val linkHex = if (bearerResp.optBoolean("ok", false)) {
            bearerResp.optString("bleLinkIdHex").lowercase()
        } else {
            ""
        }
        val linkBytes = hexToBytes8(linkHex)
        if (linkBytes == null) {
            val waitGen = radioGenCounter.incrementAndGet()
            radioState = RadioState.WaitingAdapterOn(
                gen = waitGen,
                handle = localHandle,
                pairUri = standingPairUri,
                shortTag = localShortTag,
            )
            return false
        }

        localBleLinkIdHex = linkHex
        localBleLinkBytes = linkBytes
        bearerResp.optString("uri").takeIf { it.isNotBlank() }?.let { standingPairUri = it }
        bearerResp.optString("shortTag").takeIf { it.isNotBlank() }?.let { localShortTag = normalizeShortTag(it) }
        updateLocalInfoLocked(localHandle, standingPairUri, localShortTag)

        val nativeSnap = syncNativeBleCommand("ble_radio_request_start") {
            """{"adapterOn":true,"nowMs":${nowElapsed.coerceAtLeast(0L)}}"""
        }?.optJSONObject("radio")
        val myGen = nativeSnap?.optLong("generation", 0L)?.takeIf { it > 0L }
            ?: radioGenCounter.incrementAndGet()
        radioGenCounter.updateAndGet { curGen -> maxOf(curGen, myGen) }
        val active = RadioState.Active(gen = myGen, adapter = adapter)
        radioState = active
        consecutiveServerNotifyFailures.set(0)

        startL2capServerLocked(active)
        if ((radioState as? RadioState.Active)?.gen != myGen) return false

        startGattServerLocked(manager, active)
        if ((radioState as? RadioState.Active)?.gen != myGen || !isAdapterHealthy(adapter)) {
            if ((radioState as? RadioState.Active)?.gen == myGen) {
                teardownActiveHandlesLocked(active, closeGattHandles = false)
                radioState = RadioState.WaitingAdapterOn(myGen, localHandle, standingPairUri, localShortTag)
            }
            return false
        }

        startAdvertisingLocked(active)
        val allowScan = nativeSnap?.optBoolean("activeScanAllowed", true) ?: true
        if (allowScan) {
            startScanningLocked(active)
        }
        syncNativeBleCommand("ble_radio_update_subphases") {
            """{"generation":$myGen,"servicePublished":${active.gattServer != null},"advertising":${active.advertising !is AdvertisingPhase.Inactive},"scanning":${active.scanning is ScanningPhase.Running},"psm":${active.l2capPsm}}"""
        }
        if ((radioState as? RadioState.Active)?.gen != myGen || !isAdapterHealthy(adapter)) {
            if ((radioState as? RadioState.Active)?.gen == myGen) {
                teardownActiveHandlesLocked(active, closeGattHandles = false)
                radioState = RadioState.WaitingAdapterOn(myGen, localHandle, standingPairUri, localShortTag)
            }
            return false
        }

        startDrainLoopLocked(active)
        return true
    }

    @SuppressLint("MissingPermission")
    private fun teardownActiveHandlesLocked(active: RadioState.Active, closeGattHandles: Boolean) {
        active.drainJob?.cancel()
        active.drainJob = null
        stopL2capAllLocked(active)
        stopAdvertisingAndScanningLocked(active)
        val adapterHealthy = closeGattHandles && hasBlePermissions(appContext) && isAdapterHealthy(active.adapter)
        if (adapterHealthy) {
            safeBleCall { active.gattServer?.close() }
        }
        active.advertiser = null
        active.scanner = null
        active.gattServer = null
        active.wireCharacteristic = null
    }

    fun resetForAccountSwitch() {
        synchronized(radioLock) {
            stopLocked()
            localBleLinkIdHex = ""
            localBleLinkBytes = ByteArray(8)
            localHandle = "@you"
            localShortTag = ""
            standingPairUri = ""
            localInfoBytes = ByteArray(0)
        }
    }

    @SuppressLint("MissingPermission")
    fun setHighPowerDiscovery(active: Boolean) {
        synchronized(radioLock) {
            val radioSnap = syncNativeBleCommand("ble_radio_set_visibility") {
                """{"fgVisible":$active,"triggerImpulse":$active}"""
            }?.optJSONObject("radio")
            val activeScanAllowed = radioSnap?.optBoolean("activeScanAllowed", active) ?: true
            val cur = radioState as? RadioState.Active
            val advActiveOrPending = cur != null && cur.advertising !is AdvertisingPhase.Inactive
            if (highPowerDiscovery == active && (cur == null || advActiveOrPending) && activeScanAllowed) return
            highPowerDiscovery = active
            if (cur == null || !hasBlePermissions(appContext)) return
            val adapter = cur.adapter?.takeIf { isAdapterHealthy(it) } ?: return
            stopScanningLocked(cur)
            if (activeScanAllowed) {
                startScanningLocked(cur)
            }
            if ((radioState as? RadioState.Active)?.gen == cur.gen && cur.advertising is AdvertisingPhase.Inactive) {
                startAdvertisingLocked(cur)
            }
            syncNativeBleCommand("ble_radio_update_subphases") {
                """{"generation":${cur.gen},"servicePublished":${cur.gattServer != null},"advertising":${cur.advertising !is AdvertisingPhase.Inactive},"scanning":${cur.scanning is ScanningPhase.Running},"psm":${cur.l2capPsm}}"""
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopScanningLocked(active: RadioState.Active) {
        val scPhase = active.scanning
        active.scanning = ScanningPhase.Inactive
        if (scPhase is ScanningPhase.Running && hasBlePermissions(appContext) && isAdapterHealthy(active.adapter)) {
            safeBleCall { active.scanner?.stopScan(scPhase.callback) }
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopAdvertisingAndScanningLocked(active: RadioState.Active) {
        val advPhase = active.advertising
        active.advertising = AdvertisingPhase.Inactive
        val advCb = when (advPhase) {
            is AdvertisingPhase.Starting -> advPhase.callback
            is AdvertisingPhase.Running -> advPhase.callback
            AdvertisingPhase.Inactive -> null
        }
        if (advCb != null && hasBlePermissions(appContext) && isAdapterHealthy(active.adapter)) {
            safeBleCall { active.advertiser?.stopAdvertising(advCb) }
        }
        stopScanningLocked(active)
    }

    fun stop() {
        val shouldResetNative = synchronized(radioLock) {
            stopLocked()
        }
        if (shouldResetNative) {
            notifyNativeBleBearerReset()
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopLocked(): Boolean {
        val prev = radioState
        val prevActive = prev as? RadioState.Active
        val hadActiveState = prevActive != null || peersByAddress.values.any {
            it.clientSession != null || it.serverSession != null || it.l2capChannel != null
        }
        // Bump generation so all queued/in-flight callbacks become stale no-ops.
        radioGenCounter.incrementAndGet()
        radioState = RadioState.Stopped
        unregisterAdapterStateReceiverLocked()
        consecutiveServerNotifyFailures.set(0)
        if (prevActive != null) {
            teardownActiveHandlesLocked(prevActive, closeGattHandles = true)
        } else {
            stopL2capAllLocked(null)
        }
        clearAllPeersLocked(
            closeGattHandles = true,
            markBinderDead = false,
            adapterForClose = prevActive?.adapter,
        )
        syncNativeBleCommand("ble_radio_stop")
        _nearbyFriends.value = emptyList()
        return hadActiveState
    }

    @SuppressLint("MissingPermission")
    private fun startGattServerLocked(manager: BluetoothManager, active: RadioState.Active) {
        if (!hasBlePermissions(appContext) || !isAdapterHealthy(active.adapter)) return
        safeBleCall {
            val server = manager.openGattServer(appContext, gattServerCallback) ?: return@safeBleCall
            if ((radioState as? RadioState.Active)?.gen != active.gen) {
                runCatching { server.close() }
                return@safeBleCall
            }
            val service = BluetoothGattService(SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY)
            val infoChar = BluetoothGattCharacteristic(
                INFO_CHAR_UUID,
                BluetoothGattCharacteristic.PROPERTY_READ,
                BluetoothGattCharacteristic.PERMISSION_READ,
            )
            val wireChar = BluetoothGattCharacteristic(
                WIRE_CHAR_UUID,
                BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE or
                    BluetoothGattCharacteristic.PROPERTY_WRITE or
                    BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                BluetoothGattCharacteristic.PERMISSION_WRITE,
            ).apply {
                addDescriptor(
                    BluetoothGattDescriptor(
                        CCCD_UUID,
                        BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
                    ),
                )
            }
            service.addCharacteristic(infoChar)
            service.addCharacteristic(wireChar)
            server.addService(service)
            active.gattServer = server
            active.wireCharacteristic = wireChar
        }
    }

    internal fun handleAdvertiseStartSuccess(expectedGen: Long, callback: AdvertiseCallback): Boolean {
        synchronized(radioLock) {
            val cur = radioState as? RadioState.Active ?: return false
            if (cur.gen != expectedGen) return false
            val starting = cur.advertising as? AdvertisingPhase.Starting ?: return false
            if (starting.callback !== callback) return false
            cur.advertising = AdvertisingPhase.Running(
                callback = callback,
                withoutScanResp = starting.retriedWithoutScanResp,
            )
            return true
        }
    }

    internal fun handleAdvertiseStartFailure(
        expectedGen: Long,
        callback: AdvertiseCallback,
        errorCode: Int,
        canRetryFallback: () -> Boolean,
        startFallback: (AdvertiseCallback) -> Boolean,
    ): Boolean {
        synchronized(radioLock) {
            val cur = radioState as? RadioState.Active ?: return false
            if (cur.gen != expectedGen) return false
            val starting = cur.advertising as? AdvertisingPhase.Starting ?: return false
            if (starting.callback !== callback) return false

            return when {
                errorCode == AdvertiseCallback.ADVERTISE_FAILED_ALREADY_STARTED -> {
                    cur.advertising = AdvertisingPhase.Running(
                        callback = callback,
                        withoutScanResp = starting.retriedWithoutScanResp,
                    )
                    true
                }
                errorCode == AdvertiseCallback.ADVERTISE_FAILED_DATA_TOO_LARGE &&
                    !starting.retriedWithoutScanResp &&
                    canRetryFallback() -> {
                    val fallbackCb = object : AdvertiseCallback() {
                        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
                            handleAdvertiseStartSuccess(expectedGen, this)
                        }

                        override fun onStartFailure(fallbackErr: Int) {
                            handleAdvertiseStartFailure(
                                expectedGen = expectedGen,
                                callback = this,
                                errorCode = fallbackErr,
                                canRetryFallback = { false },
                                startFallback = { false },
                            )
                        }
                    }
                    cur.advertising = AdvertisingPhase.Starting(
                        callback = fallbackCb,
                        retriedWithoutScanResp = true,
                    )
                    val launched = startFallback(fallbackCb)
                    if (!launched && (radioState as? RadioState.Active)?.gen == expectedGen) {
                        val after = cur.advertising
                        if (after is AdvertisingPhase.Starting && after.callback === fallbackCb) {
                            cur.advertising = AdvertisingPhase.Inactive
                        }
                    }
                    launched
                }
                else -> {
                    cur.advertising = AdvertisingPhase.Inactive
                    false
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun startAdvertisingLocked(active: RadioState.Active) {
        val adapter = active.adapter ?: return
        if (active.advertising !is AdvertisingPhase.Inactive ||
            !hasBlePermissions(appContext) ||
            !isAdapterHealthy(adapter)
        ) {
            return
        }
        val adv = safeBleCall { adapter.bluetoothLeAdvertiser } ?: return
        if ((radioState as? RadioState.Active)?.gen != active.gen) return
        active.advertiser = adv
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(resolveAdvertiseMode(highPowerDiscovery))
            .setTxPowerLevel(resolveAdvertiseTxPower(highPowerDiscovery))
            .setConnectable(true)
            .build()
        val advData = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(SERVICE_UUID))
            .build()
        val scanResp = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceData(ParcelUuid(SERVICE_UUID), localBleLinkBytes)
            .build()
        val expectedGen = active.gen
        val cb = object : AdvertiseCallback() {
            override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
                handleAdvertiseStartSuccess(expectedGen, this)
            }

            override fun onStartFailure(errorCode: Int) {
                handleAdvertiseStartFailure(
                    expectedGen = expectedGen,
                    callback = this,
                    errorCode = errorCode,
                    canRetryFallback = { hasBlePermissions(appContext) && isAdapterHealthy(adapter) },
                    startFallback = { fallbackCb ->
                        safeBleCall { adv.startAdvertising(settings, advData, fallbackCb); true } == true
                    },
                )
            }
        }
        active.advertising = AdvertisingPhase.Starting(callback = cb, retriedWithoutScanResp = false)
        val launched = safeBleCall { adv.startAdvertising(settings, advData, scanResp, cb); true } == true
        if (!launched && (radioState as? RadioState.Active)?.gen == expectedGen) {
            val after = active.advertising
            if (after is AdvertisingPhase.Starting && after.callback === cb) {
                active.advertising = AdvertisingPhase.Inactive
            }
        }
    }

    internal fun handleScanFailed(expectedGen: Long, callback: ScanCallback): Boolean {
        synchronized(radioLock) {
            val cur = radioState as? RadioState.Active ?: return false
            if (cur.gen != expectedGen) return false
            val running = cur.scanning as? ScanningPhase.Running ?: return false
            if (running.callback !== callback) return false
            cur.scanning = ScanningPhase.Inactive
            return true
        }
    }

    @SuppressLint("MissingPermission")
    private fun startScanningLocked(active: RadioState.Active) {
        val adapter = active.adapter ?: return
        if (active.scanning !is ScanningPhase.Inactive ||
            !hasBlePermissions(appContext) ||
            !isAdapterHealthy(adapter)
        ) {
            return
        }
        val sc = safeBleCall { adapter.bluetoothLeScanner } ?: return
        if ((radioState as? RadioState.Active)?.gen != active.gen) return
        active.scanner = sc
        val filters = buildScanFilters()
        require(filters.isNotEmpty()) { "BLE scans must pass a non-empty ScanFilter list for hardware APCF offload" }
        val supportsExtendedAds = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            safeBleCall { adapter.isLeExtendedAdvertisingSupported } == true
        if ((radioState as? RadioState.Active)?.gen != active.gen) return
        val settings = buildScanSettings(highPowerDiscovery, supportsExtendedAds)
        val expectedGen = active.gen
        val cb = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) =
                handleScanResult(expectedGen, result)

            override fun onBatchScanResults(results: MutableList<ScanResult>) {
                results.forEach { handleScanResult(expectedGen, it) }
            }

            override fun onScanFailed(errorCode: Int) {
                handleScanFailed(expectedGen, this)
            }
        }
        active.scanning = ScanningPhase.Running(cb)
        val launched = safeBleCall { sc.startScan(filters, settings, cb); true } == true
        if (!launched && (radioState as? RadioState.Active)?.gen == expectedGen) {
            val after = active.scanning
            if (after is ScanningPhase.Running && after.callback === cb) {
                active.scanning = ScanningPhase.Inactive
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun handleScanResult(expectedGen: Long, result: ScanResult) {
        val adapter = synchronized(radioLock) {
            val cur = radioState as? RadioState.Active
            if (cur == null || cur.gen != expectedGen) return
            cur.adapter
        }
        if (!hasBlePermissions(appContext) || !isAdapterHealthy(adapter)) return
        val device = result.device ?: return
        val address = device.address ?: return
        val now = System.currentTimeMillis()
        val entry = peerEntry(address)

        val scannedPeerHex = result.scanRecord
            ?.getServiceData(ParcelUuid(SERVICE_UUID))
            ?.takeIf { it.size == 8 }
            ?.let(::bytesToHex)
        if (scannedPeerHex == localBleLinkIdHex && localBleLinkIdHex.isNotEmpty()) return
        if (scannedPeerHex != null) {
            bindPeerBleLinkHex(address, scannedPeerHex)
        }

        var rssiUpdated = false
        var shouldDial = false
        synchronized(entry.stateLock) {
            if (entry.firstSeenMs == 0L) entry.firstSeenMs = now
            entry.rssi = result.rssi
            entry.discoveredFriend?.let { ex ->
                if (ex.rssi != result.rssi) {
                    entry.discoveredFriend = ex.copy(rssi = result.rssi)
                    rssiUpdated = true
                }
            }
            val peerHex = scannedPeerHex ?: entry.bleLinkHex
            if (peerHex == localBleLinkIdHex && localBleLinkIdHex.isNotEmpty()) return
            if (peerHex != null && peerHex.length == 16) {
                syncNativeBleCommand("ble_peer_discovered") {
                    """{"peerBleLinkIdHex":"$peerHex","nowMs":${now.coerceAtLeast(0L)}}"""
                }
            }
            if (entry.clientSession == null &&
                entry.clientPhase != GattClientPhase.Connecting &&
                shouldInitiateGattConnect(
                    nowMs = now,
                    pausedUntilMs = entry.retryPausedUntilMs,
                    lastAttemptMs = entry.lastConnectAttemptMs,
                    firstSeenMs = entry.firstSeenMs,
                    localBleLinkIdHex = localBleLinkIdHex,
                    peerBleLinkIdHex = peerHex,
                    serverNotificationsEnabled = entry.serverSession?.notificationsEnabled == true,
                )
            ) {
                entry.clientPhase = GattClientPhase.Connecting
                entry.lastConnectAttemptMs = now
                shouldDial = true
            }
        }
        if (rssiUpdated) {
            publishNearbyFriends()
        }
        if (!shouldDial || !isActiveGeneration(expectedGen)) {
            if (shouldDial) {
                synchronized(entry.stateLock) {
                    if (entry.clientPhase == GattClientPhase.Connecting && entry.clientSession == null) {
                        entry.clientPhase = GattClientPhase.Disconnected
                    }
                }
            }
            return
        }

        try {
            val gatt = connectGattLe(device)
            if (gatt == null) {
                synchronized(entry.stateLock) {
                    if (entry.clientSession == null) {
                        entry.clientPhase = GattClientPhase.Failed
                    }
                    pauseEntryWithBackoffLocked(entry, now)
                }
            } else if (!isActiveGeneration(expectedGen)) {
                safeCloseGatt(gatt, disconnectFirst = false)
            }
        } catch (_: DeadObjectException) {
            tripDeadAdapterCircuitBreaker()
        } catch (_: Exception) {
            synchronized(entry.stateLock) {
                if (entry.clientSession == null) {
                    entry.clientPhase = GattClientPhase.Failed
                }
                pauseEntryWithBackoffLocked(entry, now)
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun connectGattLe(device: BluetoothDevice): BluetoothGatt? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN) {
            val settings = BluetoothGattConnectionSettings.Builder()
                .setAutoConnectEnabled(false)
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .build()
            device.connectGatt(settings, appContext.mainExecutor, gattClientCallback)
        } else {
            connectGattLeLegacy(device)
        }

    @Suppress("DEPRECATION")
    @SuppressLint("MissingPermission")
    private fun connectGattLeLegacy(device: BluetoothDevice): BluetoothGatt? =
        device.connectGatt(appContext, false, gattClientCallback, BluetoothDevice.TRANSPORT_LE)

    private fun startDrainLoopLocked(active: RadioState.Active) {
        active.drainJob?.cancel()
        val expectedGen = active.gen
        active.drainJob = scope.launch {
            while (isActive && isActiveGeneration(expectedGen)) {
                try {
                    val adapter = synchronized(radioLock) {
                        val cur = radioState as? RadioState.Active
                        if (cur == null || cur.gen != expectedGen) return@launch
                        cur.adapter
                    }
                    if (!MyceliumNativeBridge.isNativeLoaded ||
                        localBleLinkIdHex.isBlank() ||
                        !isAdapterHealthy(adapter)
                    ) {
                        delay(500L)
                        continue
                    }
                    val resp = MyceliumNativeBridge.waitBlePackets(16, 30_000L)
                    if (!isActiveGeneration(expectedGen)) break
                    if (!resp.optBoolean("ok", false)) {
                        delay(500L)
                        continue
                    }
                    val packets = resp.optJSONArray("packets") ?: continue
                    for (i in 0 until packets.length()) {
                        if (!isActiveGeneration(expectedGen) || !isAdapterHealthy(currentAdapter())) break
                        val item = packets.optJSONObject(i) ?: continue
                        val peerHex = item.optString("bleLinkIdHex").lowercase()
                        val b64 = item.optString("dataBase64")
                        if (peerHex.length != 16 || b64.isBlank()) continue
                        runCatching { Base64.decode(b64, Base64.DEFAULT) }
                            .getOrNull()
                            ?.let { sendDatagramToPeer(peerHex, it, expectedGen) }
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: DeadObjectException) {
                    tripDeadAdapterCircuitBreaker()
                    break
                } catch (_: Exception) {
                    delay(500L)
                }
            }
        }
    }

    internal fun attachAcceptedL2capSocketForAddress(
        address: String,
        localServerPsm: Int,
        socket: BluetoothSocket,
        readerJob: Job,
    ): Boolean {
        if (address.isBlank() || localServerPsm !in 1..0xFFFF) return false
        val entry = peerEntry(address)
        synchronized(entry.stateLock) {
            val cur = entry.l2capChannel
            if (cur != null && runCatching { cur.socket.isConnected }.getOrDefault(false)) {
                return false
            }
            entry.l2capChannel = L2capClientChannel(
                psm = localServerPsm,
                socket = socket,
                readerJob = readerJob,
            )
            return true
        }
    }

    @SuppressLint("MissingPermission")
    private suspend fun trySendViaL2cap(
        entry: PeerLinkEntry,
        psm: Int,
        datagram: ByteArray,
        expectedGen: Long,
    ): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ||
            datagram.size > MAX_L2CAP_UNFRAGMENTED_BYTES ||
            !isActiveGeneration(expectedGen)
        ) {
            return false
        }
        val channel = entry.l2capConnectMutex.withLock {
            if (!isActiveGeneration(expectedGen)) return@withLock null
            val existing = entry.l2capChannel
            if (existing != null &&
                existing.socket.isConnected &&
                (psm !in 1..0xFFFF || existing.psm == psm || existing.psm == localL2capPsm)
            ) {
                existing
            } else if (psm !in 1..0xFFFF) {
                null
            } else {
                existing?.let { old ->
                    old.readerJob?.cancel()
                    runCatching { old.socket.close() }
                }
                synchronized(entry.stateLock) {
                    if (entry.l2capChannel === existing) {
                        entry.l2capChannel = null
                    }
                }
                val device = entry.clientSession?.gatt?.device
                    ?: entry.serverSession?.device
                    ?: runCatching { currentAdapter()?.getRemoteDevice(entry.address) }.getOrNull()
                    ?: return@withLock null
                val sock = try {
                    device.createInsecureL2capChannel(psm)
                } catch (_: DeadObjectException) {
                    tripDeadAdapterCircuitBreaker()
                    return@withLock null
                } catch (_: Throwable) {
                    return@withLock null
                }
                val connectDone = AtomicBoolean(false)
                val watchdog = scope.launch {
                    delay(2_500L)
                    if (connectDone.compareAndSet(false, true)) {
                        runCatching { sock.close() }
                    }
                }
                val connected = try {
                    val ok = runCatching {
                        sock.connect()
                        true
                    }.getOrDefault(false)
                    connectDone.compareAndSet(false, true) && ok
                } finally {
                    watchdog.cancel()
                }
                if (!connected || !isActiveGeneration(expectedGen)) {
                    runCatching { sock.close() }
                    return@withLock null
                }
                val reader = scope.launch { readIncomingL2capSocketLoop(sock, expectedGen) }
                L2capClientChannel(psm = psm, socket = sock, readerJob = reader).also { created ->
                    synchronized(entry.stateLock) {
                        entry.l2capChannel = created
                    }
                }
            }
        } ?: return false

        val framed = encodeL2capFrame(datagram)
        if (framed.isEmpty()) return false
        return channel.writeMutex.withLock {
            try {
                val out = channel.socket.outputStream
                out.write(framed)
                out.flush()
                true
            } catch (_: DeadObjectException) {
                closeL2capForEntry(entry)
                tripDeadAdapterCircuitBreaker()
                false
            } catch (_: Throwable) {
                synchronized(entry.stateLock) {
                    if (entry.l2capChannel === channel) {
                        entry.l2capChannel = null
                    }
                }
                channel.readerJob?.cancel()
                runCatching { channel.socket.close() }
                false
            }
        }
    }

    @SuppressLint("MissingPermission")
    private suspend fun sendDatagramToPeer(peerHex: String, datagram: ByteArray, expectedGen: Long) {
        val activeSnap = synchronized(radioLock) {
            (radioState as? RadioState.Active)?.takeIf { it.gen == expectedGen }
        } ?: return
        val adapter = activeSnap.adapter
        if (!hasBlePermissions(appContext) || !isAdapterHealthy(adapter) || datagram.size > MAX_DATAGRAM_BYTES) return
        val address = resolveAddressForBleLinkHex(peerHex) ?: return
        val entry = peersByAddress[address] ?: return
        if (System.currentTimeMillis() < entry.retryPausedUntilMs) return

        val peerPsm = entry.peerL2capPsm
        val hasConnectedL2cap = entry.l2capChannel?.let {
            runCatching { it.socket.isConnected }.getOrDefault(false)
        } == true
        if ((hasConnectedL2cap || peerPsm in 1..0xFFFF) && datagram.size <= MAX_L2CAP_UNFRAGMENTED_BYTES) {
            if (trySendViaL2cap(entry, peerPsm, datagram, expectedGen)) {
                consecutiveServerNotifyFailures.set(0)
                return
            }
        }

        val client = entry.clientSession
        val server = entry.serverSession
        val maxPayload = (client?.mtu ?: server?.mtu)?.let { (it - 16).coerceIn(20, 480) } ?: DEFAULT_CHUNK_PAYLOAD_BYTES
        val fragments = fragmentBleDatagram(
            msgId = -1,
            senderBleLinkId = localBleLinkBytes,
            datagram = datagram,
            maxPayloadBytes = maxPayload,
        )
        if (fragments.isEmpty()) return

        if (client?.wireChar != null && client.gatt != null) {
            val clientGatt = client.gatt
            val wireChar = client.wireChar ?: return
            if (!client.readyForWire) {
                repeat(6) {
                    if (!client.readyForWire && !client.closed.get()) delay(25L)
                }
            }
            if (!client.readyForWire) return
            client.writeMutex.withLock {
                sendFragments(
                    fragments = fragments,
                    onAttemptFailure = { dead ->
                        val actualBinderDead = dead && !isAdapterHealthy(currentAdapter())
                        if (actualBinderDead) client.binderDead = true
                        if (dead || ++client.consecutiveFailures >= MAX_CONSECUTIVE_GATT_FAILURES) {
                            evictDeadClientSession(address, pauseRetries = true, binderDead = actualBinderDead)
                        }
                    },
                    onSuccess = {
                        client.consecutiveFailures = 0
                        consecutiveServerNotifyFailures.set(0)
                    },
                    setAck = { client.pendingWriteAck = it },
                    writeOp = {
                        if (client.binderDead ||
                            client.closed.get() ||
                            entry.clientSession !== client ||
                            !isActiveGeneration(expectedGen) ||
                            !isAdapterHealthy(currentAdapter())
                        ) {
                            GattIoOutcome.DEAD
                        } else {
                            writeCharacteristicCompat(
                                clientGatt,
                                wireChar,
                                it,
                                resolveWireCharacteristicWriteType(wireChar.properties),
                            )
                        }
                    },
                    isHealthy = { isActiveGeneration(expectedGen) && isAdapterHealthy(currentAdapter()) },
                )
            }
            return
        }

        if (server != null && server.notificationsEnabled && server.device != null) {
            val serverDevice = server.device
            val (gattSrv, wireChar) = synchronized(radioLock) {
                val cur = (radioState as? RadioState.Active)?.takeIf { it.gen == expectedGen }
                cur?.gattServer to cur?.wireCharacteristic
            }
            if (gattSrv == null || wireChar == null) return
            server.notifyMutex.withLock {
                sendFragments(
                    fragments = fragments,
                    onAttemptFailure = { dead ->
                        if (dead || ++server.consecutiveFailures >= MAX_CONSECUTIVE_GATT_FAILURES) {
                            evictDeadServerSession(address, pauseRetries = true)
                        }
                        if (!dead) {
                            onServerNotifyFailure()
                        }
                    },
                    onSuccess = {
                        server.consecutiveFailures = 0
                        consecutiveServerNotifyFailures.set(0)
                        syncNativeBleCommand("ble_radio_notify_outcome") {
                            """{"generation":$expectedGen,"succeeded":true,"nowMs":${elapsedRealtimeMs().coerceAtLeast(0L)}}"""
                        }
                    },
                    setAck = { server.pendingNotifyAck = it },
                    writeOp = {
                        val stillCurrentServer = synchronized(radioLock) {
                            val cur = radioState as? RadioState.Active
                            cur != null && cur.gen == expectedGen && cur.gattServer === gattSrv
                        }
                        if (entry.serverSession !== server ||
                            !server.notificationsEnabled ||
                            !stillCurrentServer ||
                            !isAdapterHealthy(currentAdapter())
                        ) {
                            GattIoOutcome.DEAD
                        } else {
                            notifyCharacteristicChangedCompat(gattSrv, serverDevice, wireChar, false, it)
                        }
                    },
                    isHealthy = { isActiveGeneration(expectedGen) && isAdapterHealthy(currentAdapter()) },
                )
            }
        }
    }

    internal fun onServerNotifyFailure(): Boolean {
        val activeGen = (radioState as? RadioState.Active)?.gen ?: 0L
        val nativeTripped = syncNativeBleCommand("ble_radio_notify_outcome") {
            """{"generation":$activeGen,"succeeded":false,"nowMs":${elapsedRealtimeMs().coerceAtLeast(0L)}}"""
        }?.optBoolean("trippedCircuitBreaker", false) == true
        val failures = consecutiveServerNotifyFailures.incrementAndGet()
        if (nativeTripped || failures >= MAX_CONSECUTIVE_SERVER_NOTIFY_FAILURES) {
            tripDeadAdapterCircuitBreaker()
            return true
        }
        return false
    }

    internal suspend fun sendFragments(
        fragments: List<ByteArray>,
        onAttemptFailure: (dead: Boolean) -> Unit,
        onSuccess: () -> Unit,
        setAck: (CompletableDeferred<Boolean>?) -> Unit,
        writeOp: (ByteArray) -> GattIoOutcome,
        ackTimeoutMs: Long = 1_500L,
        isHealthy: () -> Boolean = { isAdapterHealthy(currentAdapter()) },
    ) {
        if (fragments.isEmpty()) return
        for (fragment in fragments) {
            if (!isHealthy()) {
                setAck(null)
                onAttemptFailure(true)
                return
            }
            val ack = CompletableDeferred<Boolean>()
            setAck(ack)
            val outcome = try {
                writeOp(fragment)
            } catch (t: Throwable) {
                setAck(null)
                throw t
            }
            if (outcome != GattIoOutcome.SUCCESS) {
                setAck(null)
                onAttemptFailure(outcome == GattIoOutcome.DEAD)
                return
            }
            val ackSucceeded = try {
                withTimeoutOrNull(ackTimeoutMs) { ack.await() } == true
            } finally {
                setAck(null)
            }
            if (!ackSucceeded) {
                onAttemptFailure(!isHealthy())
                return
            }
        }
        onSuccess()
    }

    private fun handleReassembledIncoming(deviceAddress: String, frame: ByteArray) {
        if (currentActiveState() == null) return
        val combined = MyceliumNativeBridge.bleIngestGattWireFrame(
            gattFrame = frame,
            nowMs = elapsedRealtimeMs().coerceAtLeast(0L),
        ) ?: return
        if (combined.size < 8) return
        val senderHex = bytesToHex(combined.copyOfRange(0, 8))
        if (senderHex == localBleLinkIdHex) return
        val payload = combined.copyOfRange(8, combined.size)
        bindPeerBleLinkHex(deviceAddress, senderHex)
        if (payload.isEmpty()) {
            pokeNativeIfReady(deviceAddress, senderHex)
        } else {
            scope.launch { MyceliumNativeBridge.injectBlePacket(senderHex, payload) }
        }
    }

    private fun publishNearbyFriends() {
        _nearbyFriends.value = peersByAddress.values
            .mapNotNull { it.discoveredFriend }
            .distinctBy { it.bleLinkIdHex }
            .sortedByDescending { it.rssi }
    }

    private fun pokeNativeIfReady(address: String, peerHex: String? = resolveBleLinkHexForAddress(address)) {
        val hex = peerHex?.takeIf { it.length == 16 && it != localBleLinkIdHex } ?: return
        val entry = peersByAddress[address] ?: return
        val shouldPoke = synchronized(entry.stateLock) {
            val isReady = entry.clientSession?.readyForWire == true ||
                entry.serverSession?.notificationsEnabled == true
            if (!isReady) {
                false
            } else {
                val now = System.currentTimeMillis()
                if (now - entry.lastScanPokeMs < 4_000L) {
                    false
                } else {
                    entry.lastScanPokeMs = now
                    true
                }
            }
        }
        if (shouldPoke) {
            scope.launch { MyceliumNativeBridge.injectBlePacket(hex, ByteArray(0)) }
        }
    }

    private fun handleInfoCharacteristicPayload(address: String, bytes: ByteArray) {
        if (currentActiveState() == null) return
        val parsed = parseInfoCharacteristicPayload(bytes) ?: return
        val peerHex = parsed.bleLinkIdHex
        if (peerHex.length != 16 || peerHex == localBleLinkIdHex) return
        bindPeerBleLinkHex(address, peerHex)
        val entry = peerEntry(address)
        val pairUri = parsed.pairUri?.trim().orEmpty()
        var friendUpdated = false
        synchronized(entry.stateLock) {
            entry.peerL2capPsm = if (parsed.l2capPsm in 1..0xFFFF) parsed.l2capPsm else 0
            if (pairUri.isNotEmpty()) {
                entry.discoveredFriend = NearbyBleFriend(
                    bleLinkIdHex = peerHex,
                    handle = parsed.handle?.trim()?.ifBlank { "@friend" } ?: "@friend",
                    pairUri = pairUri,
                    rssi = entry.rssi,
                    shortTag = parsed.shortTag,
                )
                friendUpdated = true
            }
        }
        if (friendUpdated) {
            publishNearbyFriends()
        }
        pokeNativeIfReady(address, peerHex)
    }

    internal fun installClientSessionForAddress(
        address: String,
        gatt: BluetoothGatt?,
        initialPhase: GattClientPhase = GattClientPhase.Discovering,
    ): ClientSession {
        val entry = peerEntry(address)
        var prevSession: ClientSession? = null
        val freshSession = ClientSession(gatt = gatt, phase = initialPhase)
        synchronized(entry.stateLock) {
            prevSession = entry.clientSession
            entry.clientSession = freshSession
            entry.clientPhase = initialPhase
        }
        prevSession?.let { old ->
            old.pendingWriteAck?.complete(false)
            if (old.closed.compareAndSet(false, true) && !old.binderDead && old.gatt != null && old.gatt !== gatt) {
                safeCloseGatt(old.gatt, binderDead = false, disconnectFirst = false)
            }
        }
        return freshSession
    }

    internal fun handleClientInfoReadInitiated(
        address: String,
        gatt: BluetoothGatt?,
        readStarted: Boolean,
    ): GattClientPhase {
        val entry = peersByAddress[address] ?: return GattClientPhase.Disconnected
        val matched = synchronized(entry.stateLock) {
            val session = entry.clientSession ?: return GattClientPhase.Disconnected
            if (gatt != null && session.gatt !== gatt) return session.phase
            if (readStarted) {
                session.phase = GattClientPhase.ReadingInfo
                entry.clientPhase = GattClientPhase.ReadingInfo
                true
            } else {
                session.phase = GattClientPhase.Failed
                entry.clientPhase = GattClientPhase.Failed
                false
            }
        }
        if (!matched) {
            evictDeadClientSession(address, pauseRetries = true, binderDead = false)
            return GattClientPhase.Failed
        }
        return GattClientPhase.ReadingInfo
    }

    internal fun handleClientDescriptorWriteStatus(
        address: String,
        gatt: BluetoothGatt?,
        status: Int,
    ): GattClientPhase {
        val entry = peersByAddress[address] ?: return GattClientPhase.Disconnected
        var activeSession: ClientSession? = null
        val succeeded = synchronized(entry.stateLock) {
            val session = entry.clientSession ?: return GattClientPhase.Disconnected
            if (gatt != null && session.gatt !== gatt) return session.phase
            if (status == BluetoothGatt.GATT_SUCCESS) {
                session.phase = GattClientPhase.Ready
                entry.clientPhase = GattClientPhase.Ready
                entry.failureCount = 0
                entry.retryPausedUntilMs = 0L
                activeSession = session
                true
            } else {
                session.phase = GattClientPhase.Failed
                entry.clientPhase = GattClientPhase.Failed
                false
            }
        }
        if (!succeeded) {
            evictDeadClientSession(address, pauseRetries = true, binderDead = false)
            return GattClientPhase.Failed
        }

        val session = activeSession
        val wireChar = session?.wireChar
        if (gatt != null && session != null && wireChar != null && localBleLinkIdHex.length == 16 && hasBlePermissions(appContext)) {
            val hello = fragmentBleDatagram(0, localBleLinkBytes, ByteArray(0)).firstOrNull()
            if (hello != null) {
                scope.launch {
                    session.writeMutex.withLock {
                        if (!session.binderDead &&
                            !session.closed.get() &&
                            session.readyForWire &&
                            isAdapterHealthy(currentAdapter())
                        ) {
                            writeCharacteristicCompat(
                                gatt,
                                wireChar,
                                hello,
                                BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE,
                            )
                        }
                    }
                }
            }
        }
        pokeNativeIfReady(address)
        return GattClientPhase.Ready
    }

    private val gattClientCallback = object : BluetoothGattCallback() {
        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            val address = gatt.device?.address ?: run {
                if (hasBlePermissions(appContext)) safeCloseGatt(gatt, disconnectFirst = false)
                return
            }
            if (!hasBlePermissions(appContext) || currentActiveState() == null) {
                safeCloseGatt(gatt, disconnectFirst = false)
                return
            }
            val entry = peerEntry(address)
            if (newState == BluetoothProfile.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS) {
                installClientSessionForAddress(address, gatt, GattClientPhase.Discovering)
                runClientIo(address) {
                    if (!gatt.requestMtu(512)) {
                        if (!gatt.discoverServices()) {
                            evictDeadClientSession(address, pauseRetries = true, binderDead = false)
                        }
                    }
                }
            } else if (status != BluetoothGatt.GATT_SUCCESS || newState == BluetoothProfile.STATE_DISCONNECTED) {
                var existing: ClientSession? = null
                var serverStillActive = false
                var disconnectedHex: String? = null
                synchronized(entry.stateLock) {
                    val cur = entry.clientSession
                    if (cur == null || cur.gatt === gatt) {
                        existing = cur
                        entry.clientSession = null
                        entry.clientPhase = GattClientPhase.Disconnected
                    }
                    pauseEntryWithBackoffLocked(entry)
                    serverStillActive = entry.serverSession != null
                    if (!serverStillActive && entry.clientSession == null) {
                        disconnectedHex = detachPeerIdentityLocked(entry)
                    }
                }
                existing?.pendingWriteAck?.complete(false)
                val disconnectFirst = newState != BluetoothProfile.STATE_DISCONNECTED
                if (existing != null && existing?.gatt === gatt) {
                    if (existing!!.closed.compareAndSet(false, true) && !existing!!.binderDead) {
                        safeCloseGatt(gatt, binderDead = false, disconnectFirst = disconnectFirst)
                    }
                } else {
                    safeCloseGatt(gatt, disconnectFirst = disconnectFirst)
                }
                if (!serverStillActive && entry.clientSession == null) {
                    closeL2capForEntry(entry)
                    if (disconnectedHex != null) {
                        publishNearbyFriends()
                        notifyNativeBlePeerDisconnected(disconnectedHex)
                    }
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            val address = gatt.device?.address ?: return
            val entry = peersByAddress[address] ?: return
            synchronized(entry.stateLock) {
                val session = entry.clientSession ?: return
                if (session.gatt !== gatt) return
                if (status == BluetoothGatt.GATT_SUCCESS && mtu > 0) {
                    session.mtu = mtu
                }
            }
            if (hasBlePermissions(appContext)) {
                runClientIo(address) {
                    if (!gatt.discoverServices()) {
                        evictDeadClientSession(address, pauseRetries = true, binderDead = false)
                    }
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            val address = gatt.device?.address ?: return
            val entry = peersByAddress[address] ?: return
            if (status != BluetoothGatt.GATT_SUCCESS || !hasBlePermissions(appContext) || currentActiveState() == null) {
                evictDeadClientSession(address, pauseRetries = true, binderDead = false)
                return
            }
            val service = gatt.getService(SERVICE_UUID) ?: run {
                evictDeadClientSession(address, pauseRetries = true, binderDead = false)
                return
            }
            val wireChar = service.getCharacteristic(WIRE_CHAR_UUID)
            val infoChar = service.getCharacteristic(INFO_CHAR_UUID)
            if (wireChar == null && infoChar == null) {
                evictDeadClientSession(address, pauseRetries = true, binderDead = false)
                return
            }
            synchronized(entry.stateLock) {
                val session = entry.clientSession ?: return
                if (session.gatt !== gatt) return
                session.wireChar = wireChar
                entry.failureCount = 0
                entry.retryPausedUntilMs = 0L
            }
            if (infoChar != null) {
                runClientIo(address) {
                    val started = gatt.readCharacteristic(infoChar)
                    handleClientInfoReadInitiated(address, gatt, started)
                }
            } else if (wireChar != null) {
                enableWireNotifications(gatt, wireChar)
            }
        }

        @Deprecated("Deprecated in API 33")
        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            @Suppress("DEPRECATION")
            onCharacteristicReadCompat(gatt, characteristic, characteristic.value ?: ByteArray(0), status)
        }

        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
            status: Int,
        ) = onCharacteristicReadCompat(gatt, characteristic, value, status)

        @SuppressLint("MissingPermission")
        private fun onCharacteristicReadCompat(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
            status: Int,
        ) {
            val address = gatt.device?.address ?: return
            val entry = peersByAddress[address] ?: return
            val wireChar = synchronized(entry.stateLock) {
                val session = entry.clientSession ?: return
                if (session.gatt !== gatt) return
                session.wireChar
            }
            if (status == BluetoothGatt.GATT_SUCCESS && characteristic.uuid == INFO_CHAR_UUID) {
                handleInfoCharacteristicPayload(address, value)
            }
            if (wireChar != null && hasBlePermissions(appContext)) {
                enableWireNotifications(gatt, wireChar)
            } else {
                evictDeadClientSession(address, pauseRetries = true, binderDead = false)
            }
        }

        @Deprecated("Deprecated in API 33")
        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            @Suppress("DEPRECATION")
            val v = characteristic.value ?: return
            onCharacteristicChangedCompat(gatt, characteristic, v)
        }

        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) = onCharacteristicChangedCompat(gatt, characteristic, value)

        private fun onCharacteristicChangedCompat(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            if (characteristic.uuid == WIRE_CHAR_UUID) {
                gatt.device?.address?.let { handleReassembledIncoming(it, value) }
            }
        }

        override fun onCharacteristicWrite(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            val address = gatt.device?.address ?: return
            val session = peersByAddress[address]?.clientSession ?: return
            if (session.gatt !== gatt) return
            session.pendingWriteAck?.complete(status == BluetoothGatt.GATT_SUCCESS)
        }

        override fun onDescriptorWrite(
            gatt: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int,
        ) {
            val address = gatt.device?.address ?: return
            handleClientDescriptorWriteStatus(address, gatt, status)
        }
    }

    @SuppressLint("MissingPermission")
    private fun enableWireNotifications(gatt: BluetoothGatt, wireChar: BluetoothGattCharacteristic) {
        if (!hasBlePermissions(appContext)) return
        val address = gatt.device?.address.orEmpty()
        if (address.isEmpty()) return
        val entry = peersByAddress[address] ?: return
        synchronized(entry.stateLock) {
            val session = entry.clientSession ?: return
            if (session.gatt !== gatt) return
            session.phase = GattClientPhase.EnablingCccd
            entry.clientPhase = GattClientPhase.EnablingCccd
        }
        runClientIo(address, evictOnGeneric = true) {
            if (!gatt.setCharacteristicNotification(wireChar, true)) {
                evictDeadClientSession(address, pauseRetries = true, binderDead = false)
                return
            }
            val cccd = wireChar.getDescriptor(CCCD_UUID) ?: run {
                handleClientDescriptorWriteStatus(address, gatt, BluetoothGatt.GATT_SUCCESS)
                return
            }
            val outcome = writeDescriptorCompat(gatt, cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
            if (outcome != GattIoOutcome.SUCCESS) {
                evictDeadClientSession(
                    address = address,
                    pauseRetries = true,
                    binderDead = outcome == GattIoOutcome.DEAD && !isAdapterHealthy(currentAdapter()),
                )
            }
        }
    }

    private val gattServerCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            val address = device.address ?: return
            if (currentActiveState() == null) return
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                val entry = peerEntry(address)
                val prevServer: ServerPeerSession?
                synchronized(entry.stateLock) {
                    entry.retryPausedUntilMs = 0L
                    prevServer = entry.serverSession
                    entry.serverSession = ServerPeerSession(device)
                }
                prevServer?.pendingNotifyAck?.complete(false)
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                evictDeadServerSession(address, pauseRetries = status != BluetoothGatt.GATT_SUCCESS)
            }
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            val address = device.address ?: return
            peersByAddress[address]?.serverSession?.pendingNotifyAck?.complete(status == BluetoothGatt.GATT_SUCCESS)
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            val address = device.address ?: return
            if (mtu > 0) {
                peersByAddress[address]?.serverSession?.mtu = mtu
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic,
        ) {
            if (!hasBlePermissions(appContext)) return
            val server = synchronized(radioLock) { (radioState as? RadioState.Active)?.gattServer } ?: return
            val address = device.address.orEmpty()
            runServerIo(address) {
                if (characteristic.uuid == INFO_CHAR_UUID) {
                    val infoSnap = localInfoBytes
                    val slice = if (offset >= infoSnap.size) ByteArray(0) else infoSnap.copyOfRange(offset, infoSnap.size)
                    server.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, slice)
                } else {
                    server.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null)
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            if (!hasBlePermissions(appContext)) return
            val server = synchronized(radioLock) { (radioState as? RadioState.Active)?.gattServer } ?: return
            val address = device.address
            var enabledNow = false
            if (descriptor.uuid == CCCD_UUID && address != null) {
                val enabled = value != null && value.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
                val entry = peerEntry(address)
                synchronized(entry.stateLock) {
                    val srvSess = entry.serverSession ?: ServerPeerSession(device).also { entry.serverSession = it }
                    srvSess.notificationsEnabled = enabled
                    if (enabled) {
                        entry.failureCount = 0
                        entry.retryPausedUntilMs = 0L
                        enabledNow = true
                    }
                }
            }
            if (enabledNow && address != null) {
                pokeNativeIfReady(address)
            }
            if (responseNeeded) {
                runServerIo(address.orEmpty()) {
                    server.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            val address = device.address
            if (characteristic.uuid == WIRE_CHAR_UUID && value != null && address != null) {
                handleReassembledIncoming(address, value)
            }
            if (responseNeeded && hasBlePermissions(appContext)) {
                val server = synchronized(radioLock) { (radioState as? RadioState.Active)?.gattServer } ?: return
                runServerIo(address.orEmpty()) {
                    server.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, null)
                }
            }
        }
    }

    private inline fun runClientIo(address: String, evictOnGeneric: Boolean = true, block: () -> Unit) {
        try {
            block()
        } catch (e: Exception) {
            if (e is DeadObjectException || e.cause is DeadObjectException) {
                if (address.isNotEmpty()) peersByAddress[address]?.clientSession?.binderDead = true
                tripDeadAdapterCircuitBreaker()
            } else if (e is RemoteException || e is SecurityException) {
                if (!isAdapterHealthy(currentAdapter())) tripDeadAdapterCircuitBreaker()
                else if (address.isNotEmpty()) evictDeadClientSession(address, pauseRetries = true, binderDead = false)
            } else if (evictOnGeneric && address.isNotEmpty()) {
                evictDeadClientSession(address, pauseRetries = true, binderDead = false)
            }
        }
    }

    private inline fun runServerIo(address: String, block: () -> Unit) {
        try {
            block()
        } catch (e: Exception) {
            if (e is DeadObjectException || e.cause is DeadObjectException) {
                tripDeadAdapterCircuitBreaker()
            } else if (e is RemoteException || e is SecurityException) {
                if (!isAdapterHealthy(currentAdapter())) tripDeadAdapterCircuitBreaker()
                else if (address.isNotEmpty()) evictDeadServerSession(address, true)
            }
        }
    }

    private inline fun <T> safeBleCall(block: () -> T): T? = try {
        block()
    } catch (_: DeadObjectException) {
        tripDeadAdapterCircuitBreaker()
        null
    } catch (_: Exception) {
        null
    }

    @SuppressLint("MissingPermission")
    internal fun safeCloseGatt(
        gatt: BluetoothGatt,
        binderDead: Boolean = false,
        disconnectFirst: Boolean = true,
    ) {
        val adapter = currentAdapter()
        if (binderDead || !hasBlePermissions(appContext) || !isAdapterHealthy(adapter)) return
        if (disconnectFirst) {
            try {
                gatt.disconnect()
            } catch (_: DeadObjectException) {
                tripDeadAdapterCircuitBreaker()
                return
            } catch (_: RemoteException) {
                if (!isAdapterHealthy(adapter)) tripDeadAdapterCircuitBreaker()
                return
            } catch (_: SecurityException) {
                if (!isAdapterHealthy(adapter)) tripDeadAdapterCircuitBreaker()
                return
            } catch (_: Exception) {
                return
            }
        }
        if (!isAdapterHealthy(adapter)) return
        try {
            gatt.close()
        } catch (_: DeadObjectException) {
            tripDeadAdapterCircuitBreaker()
        } catch (_: Exception) {
            // Ignore close failures on torn-down GATT handles.
        }
    }

    private fun pauseEntryWithBackoffLocked(entry: PeerLinkEntry, nowMs: Long = System.currentTimeMillis()) {
        val peerHex = entry.bleLinkHex
        if (peerHex != null && peerHex.length == 16 && MyceliumNativeBridge.isNativeLoaded) {
            val resp = syncNativeBleCommand("ble_peer_gatt_outcome") {
                """{"peerBleLinkIdHex":"$peerHex","succeeded":false,"nowMs":${nowMs.coerceAtLeast(0L)}}"""
            }
            if (resp != null && resp.optBoolean("ok", false)) {
                entry.failureCount = resp.optInt("consecutiveFailures", entry.failureCount + 1)
                val pausedUntil = resp.optLong("pausedUntilMs", 0L)
                entry.retryPausedUntilMs = if (pausedUntil > nowMs) {
                    pausedUntil
                } else {
                    nowMs + computeRetryBackoffMs((entry.failureCount - 1).coerceAtLeast(0))
                }
                return
            }
        }
        val nextCount = entry.failureCount + 1
        entry.failureCount = nextCount
        entry.retryPausedUntilMs = nowMs + computeRetryBackoffMs(nextCount - 1)
    }

    private fun detachPeerIdentityLocked(entry: PeerLinkEntry): String? {
        val prevHex = entry.bleLinkHex
        entry.bleLinkHex = null
        entry.discoveredFriend = null
        return prevHex
    }

    internal fun evictDeadClientSession(
        address: String,
        pauseRetries: Boolean,
        binderDead: Boolean = false,
    ) {
        val entry = peersByAddress[address] ?: return
        var evictedSession: ClientSession?
        var serverStillActive: Boolean
        var disconnectedHex: String? = null
        synchronized(entry.stateLock) {
            evictedSession = entry.clientSession
            entry.clientSession = null
            entry.clientPhase = if (pauseRetries) GattClientPhase.Failed else GattClientPhase.Disconnected
            if (pauseRetries) {
                pauseEntryWithBackoffLocked(entry)
            }
            serverStillActive = entry.serverSession != null
            if (!serverStillActive) {
                disconnectedHex = detachPeerIdentityLocked(entry)
            }
        }
        evictedSession?.let { sess ->
            sess.binderDead = sess.binderDead || binderDead
            sess.pendingWriteAck?.complete(false)
            if (sess.closed.compareAndSet(false, true) && !sess.binderDead && isAdapterHealthy(currentAdapter())) {
                sess.gatt?.let { gatt -> safeCloseGatt(gatt, binderDead = false, disconnectFirst = false) }
            }
        }
        if (!serverStillActive) {
            closeL2capForEntry(entry)
            if (disconnectedHex != null) {
                publishNearbyFriends()
                notifyNativeBlePeerDisconnected(disconnectedHex)
            }
        }
    }

    internal fun evictDeadServerSession(address: String, pauseRetries: Boolean) {
        val entry = peersByAddress[address] ?: return
        var evictedServer: ServerPeerSession?
        var clientStillActive: Boolean
        var disconnectedHex: String? = null
        synchronized(entry.stateLock) {
            evictedServer = entry.serverSession
            entry.serverSession = null
            if (pauseRetries) {
                pauseEntryWithBackoffLocked(entry)
            }
            clientStillActive = entry.clientSession != null
            if (!clientStillActive) {
                disconnectedHex = detachPeerIdentityLocked(entry)
            }
        }
        evictedServer?.pendingNotifyAck?.complete(false)
        if (!clientStillActive) {
            closeL2capForEntry(entry)
            if (disconnectedHex != null) {
                publishNearbyFriends()
                notifyNativeBlePeerDisconnected(disconnectedHex)
            }
        }
    }

    internal fun classifyApi33StatusCode(statusCode: Int): GattIoOutcome = when (statusCode) {
        BluetoothStatusCodes.SUCCESS -> GattIoOutcome.SUCCESS
        BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND,
        BluetoothStatusCodes.ERROR_BLUETOOTH_NOT_ENABLED,
        -> GattIoOutcome.DEAD
        else -> GattIoOutcome.FAILED
    }

    private fun handleApi33GattStatus(statusCode: Int): GattIoOutcome {
        val outcome = classifyApi33StatusCode(statusCode)
        if (outcome == GattIoOutcome.DEAD) {
            tripDeadAdapterCircuitBreaker()
        }
        return outcome
    }

    private inline fun runGattOutcome(op: () -> GattIoOutcome): GattIoOutcome = try {
        op()
    } catch (e: Exception) {
        if (e is DeadObjectException || e.cause is DeadObjectException) {
            tripDeadAdapterCircuitBreaker()
            GattIoOutcome.DEAD
        } else if (e is RemoteException || e is SecurityException) {
            if (!isAdapterHealthy(currentAdapter())) tripDeadAdapterCircuitBreaker()
            GattIoOutcome.DEAD
        } else {
            GattIoOutcome.FAILED
        }
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun writeCharacteristicCompat(
        gatt: BluetoothGatt,
        ch: BluetoothGattCharacteristic,
        value: ByteArray,
        writeType: Int,
    ) = runGattOutcome {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            handleApi33GattStatus(gatt.writeCharacteristic(ch, value, writeType))
        } else {
            ch.writeType = writeType
            ch.value = value
            if (gatt.writeCharacteristic(ch)) GattIoOutcome.SUCCESS else GattIoOutcome.FAILED
        }
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun writeDescriptorCompat(
        gatt: BluetoothGatt,
        desc: BluetoothGattDescriptor,
        value: ByteArray,
    ) = runGattOutcome {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            handleApi33GattStatus(gatt.writeDescriptor(desc, value))
        } else {
            desc.value = value
            if (gatt.writeDescriptor(desc)) GattIoOutcome.SUCCESS else GattIoOutcome.FAILED
        }
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun notifyCharacteristicChangedCompat(
        srv: BluetoothGattServer,
        dev: BluetoothDevice,
        ch: BluetoothGattCharacteristic,
        confirm: Boolean,
        value: ByteArray,
    ) = runGattOutcome {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            handleApi33GattStatus(srv.notifyCharacteristicChanged(dev, ch, confirm, value))
        } else {
            ch.value = value
            if (srv.notifyCharacteristicChanged(dev, ch, confirm)) GattIoOutcome.SUCCESS else GattIoOutcome.FAILED
        }
    }

    companion object {
        val SERVICE_UUID: UUID = UUID.fromString("f47ac10b-58cc-4372-a567-0e02b2c3d479")
        val INFO_CHAR_UUID: UUID = UUID.fromString("f47ac10b-58cc-4372-a567-0e02b2c3d47a")
        val WIRE_CHAR_UUID: UUID = UUID.fromString("f47ac10b-58cc-4372-a567-0e02b2c3d47b")
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        const val BLE_HEADER_BYTES = 12
        const val INFO_BINARY_PREFIX_BYTES = 10
        const val DEFAULT_CHUNK_PAYLOAD_BYTES = 180
        // Aligned 1:1 across Android & Apple via Rust UnifiedClientPeripheralEngine (`<= 64 KiB` L2CAP frame cap).
        const val MAX_L2CAP_FRAME_BYTES = MyceliumNativeBridge.MAX_L2CAP_FRAME_BYTES
        const val MAX_L2CAP_UNFRAGMENTED_BYTES = 16_384
        const val MAX_DATAGRAM_BYTES = 16_384
        const val MAX_FRAGMENT_COUNT = 64
        const val MAX_CONSECUTIVE_GATT_FAILURES = 2
        const val MAX_CONSECUTIVE_SERVER_NOTIFY_FAILURES = 3
        const val PEER_RETRY_PAUSE_MS = 10_000L
        const val MAX_PEER_RETRY_PAUSE_MS = 120_000L
        const val MIN_CONNECT_ATTEMPT_INTERVAL_MS = 10_000L
        const val ROLE_TIEBREAK_GRACE_MS = 6_000L
        const val DEAD_ADAPTER_COOLDOWN_MS = 30_000L

        private fun escapeJsonString(raw: String): String = buildString(raw.length + 4) {
            for (ch in raw) {
                when (ch) {
                    '"' -> append("\\\"")
                    '\\' -> append("\\\\")
                    '\b' -> append("\\b")
                    '\u000C' -> append("\\f")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else -> if (ch < ' ') {
                        append("\\u")
                        append(ch.code.toString(16).padStart(4, '0'))
                    } else {
                        append(ch)
                    }
                }
            }
        }

        internal fun encodeInfoCharacteristicPayload(
            bleLinkBytes: ByteArray,
            l2capPsm: Int = 0,
            handle: String = "",
            pairUri: String = "",
            shortTag: String = "",
        ): ByteArray {
            val idBytes = if (bleLinkBytes.size == 8) bleLinkBytes else ByteArray(8)
            val safePsm = if (l2capPsm in 1..0xFFFF) l2capPsm else 0
            val metaBytes = if (pairUri.isNotBlank()) {
                val cleanTag = normalizeShortTag(shortTag)
                val json = buildString {
                    append("{\"id\":\"").append(bytesToHex(idBytes)).append('"')
                    append(",\"h\":\"").append(escapeJsonString(handle)).append('"')
                    append(",\"u\":\"").append(escapeJsonString(pairUri)).append('"')
                    if (cleanTag.isNotBlank()) {
                        append(",\"t\":\"").append(escapeJsonString(cleanTag)).append('"')
                    }
                    append('}')
                }
                json.toByteArray(Charsets.UTF_8)
            } else {
                ByteArray(0)
            }
            val out = ByteArray(INFO_BINARY_PREFIX_BYTES + metaBytes.size)
            System.arraycopy(idBytes, 0, out, 0, 8)
            out[8] = ((safePsm ushr 8) and 0xFF).toByte()
            out[9] = (safePsm and 0xFF).toByte()
            if (metaBytes.isNotEmpty()) {
                System.arraycopy(metaBytes, 0, out, INFO_BINARY_PREFIX_BYTES, metaBytes.size)
            }
            return out
        }

        internal fun parseInfoCharacteristicPayload(bytes: ByteArray): ParsedBleInfoPayload? {
            if (bytes.isEmpty()) return null
            if (bytes[0] == '{'.code.toByte() && (bytes.size < INFO_BINARY_PREFIX_BYTES || bytes[INFO_BINARY_PREFIX_BYTES] != '{'.code.toByte())) {
                val legacyObj = PureJson.parseObject(bytes.toString(Charsets.UTF_8).trim())
                val legacyHex = (legacyObj?.get("id") as? String)?.trim()?.lowercase().orEmpty()
                if (legacyObj != null && legacyHex.length == 16 && hexToBytes8(legacyHex) != null) {
                    val psmNum = (legacyObj["psm"] as? Number)?.toInt() ?: 0
                    return ParsedBleInfoPayload(
                        bleLinkIdHex = legacyHex,
                        l2capPsm = psmNum.takeIf { it in 1..0xFFFF } ?: 0,
                        handle = (legacyObj["h"] as? String)?.trim()?.takeIf { it.isNotEmpty() },
                        pairUri = (legacyObj["u"] as? String)?.trim()?.takeIf { it.isNotEmpty() },
                        shortTag = normalizeShortTag((legacyObj["t"] as? String).orEmpty()),
                    )
                }
            }
            if (bytes.size < 8) return null
            val linkHex = bytesToHex(bytes.copyOfRange(0, 8))
            val psm = if (bytes.size >= INFO_BINARY_PREFIX_BYTES) {
                ((bytes[8].toInt() and 0xFF) shl 8) or (bytes[9].toInt() and 0xFF)
            } else {
                0
            }
            var handle: String? = null
            var pairUri: String? = null
            var shortTag = ""
            if (bytes.size > INFO_BINARY_PREFIX_BYTES && bytes[INFO_BINARY_PREFIX_BYTES] == '{'.code.toByte()) {
                val metaRaw = bytes.copyOfRange(INFO_BINARY_PREFIX_BYTES, bytes.size).toString(Charsets.UTF_8).trim()
                val metaObj = PureJson.parseObject(metaRaw)
                if (metaObj != null) {
                    handle = (metaObj["h"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                    pairUri = (metaObj["u"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                    shortTag = normalizeShortTag((metaObj["t"] as? String).orEmpty())
                }
            }
            return ParsedBleInfoPayload(
                bleLinkIdHex = linkHex,
                l2capPsm = psm,
                handle = handle,
                pairUri = pairUri,
                shortTag = shortTag,
            )
        }

        internal fun l2capPeerKeyForSocket(address: String, socketSalt: Int = 0): Long {
            var h = -0x340d631b7bdddcdbL
            val seed = "${address.trim().lowercase()}#$socketSalt".toByteArray(Charsets.UTF_8)
            for (b in seed) {
                h = h xor (b.toLong() and 0xFFL)
                h *= 0x00000100000001b3L
            }
            return if (h == 0L) 1L else h
        }

        internal fun encodeL2capFrame(payload: ByteArray): ByteArray {
            if (payload.isEmpty() || payload.size > MAX_L2CAP_FRAME_BYTES) {
                return ByteArray(0)
            }
            return MyceliumNativeBridge.l2capEncodeFrame(payload)
        }

        internal fun pushL2capStreamChunk(peerKey: Long, chunk: ByteArray): List<ByteArray>? =
            MyceliumNativeBridge.l2capPushPeerBytes(peerKey, chunk)?.toList()

        internal fun normalizeShortTag(raw: String): String =
            raw.trim().removePrefix("#").lowercase().take(4)

        internal fun computeRetryBackoffMs(failureCount: Int): Long =
            (PEER_RETRY_PAUSE_MS * (1L shl failureCount.coerceIn(0, 4))).coerceAtMost(MAX_PEER_RETRY_PAUSE_MS)

        internal fun shouldInitiateGattConnect(
            nowMs: Long,
            pausedUntilMs: Long,
            lastAttemptMs: Long,
            firstSeenMs: Long,
            localBleLinkIdHex: String,
            peerBleLinkIdHex: String?,
            serverNotificationsEnabled: Boolean,
        ): Boolean {
            if (MyceliumNativeBridge.isNativeLoaded &&
                localBleLinkIdHex.length == 16 &&
                peerBleLinkIdHex != null &&
                peerBleLinkIdHex.length == 16
            ) {
                val resp = runCatching {
                    MyceliumNativeBridge.peripheralCommandJson(
                        "ble_peer_should_connect",
                        """{"localBleLinkIdHex":"$localBleLinkIdHex","peerBleLinkIdHex":"$peerBleLinkIdHex","hasInboundTransport":$serverNotificationsEnabled,"nowMs":${nowMs.coerceAtLeast(0L)}}""",
                    )
                }.getOrNull()
                if (resp != null && resp.optBoolean("ok", false)) {
                    return resp.optBoolean("allow", false)
                }
            }
            if (serverNotificationsEnabled) return false
            if (nowMs < pausedUntilMs) return false
            if (lastAttemptMs > 0L && nowMs - lastAttemptMs < MIN_CONNECT_ATTEMPT_INTERVAL_MS) return false
            if (peerBleLinkIdHex != null && peerBleLinkIdHex.length == 16 &&
                localBleLinkIdHex.isNotEmpty() && localBleLinkIdHex > peerBleLinkIdHex &&
                nowMs - firstSeenMs < ROLE_TIEBREAK_GRACE_MS
            ) {
                return false
            }
            return true
        }

        internal fun resolveWireCharacteristicWriteType(characteristicProperties: Int): Int =
            if ((characteristicProperties and BluetoothGattCharacteristic.PROPERTY_WRITE) != 0) {
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            } else {
                BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
            }

        internal fun resolveScanMode(highPowerDiscovery: Boolean): Int =
            if (highPowerDiscovery) ScanSettings.SCAN_MODE_BALANCED else ScanSettings.SCAN_MODE_LOW_POWER

        internal fun buildScanFilters(): List<ScanFilter> = listOf(
            ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE_UUID)).build(),
        )

        internal fun buildScanSettings(
            highPowerDiscovery: Boolean,
            supportsExtendedAds: Boolean,
        ): ScanSettings {
            val builder = ScanSettings.Builder()
                .setScanMode(resolveScanMode(highPowerDiscovery))
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && supportsExtendedAds) {
                builder.setLegacy(false)
                builder.setPhy(ScanSettings.PHY_LE_ALL_SUPPORTED)
            }
            return builder.build()
        }

        internal fun resolveAdvertiseMode(highPowerDiscovery: Boolean): Int =
            if (highPowerDiscovery) AdvertiseSettings.ADVERTISE_MODE_BALANCED else AdvertiseSettings.ADVERTISE_MODE_LOW_POWER

        internal fun resolveAdvertiseTxPower(highPowerDiscovery: Boolean): Int =
            if (highPowerDiscovery) AdvertiseSettings.ADVERTISE_TX_POWER_HIGH else AdvertiseSettings.ADVERTISE_TX_POWER_LOW

        fun requiredBlePermissions(): Array<String> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.BLUETOOTH_CONNECT,
            )
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }

        fun hasBlePermissions(context: Context): Boolean =
            requiredBlePermissions().all {
                ContextCompat.checkSelfPermission(context, it) == PackageManager.PERMISSION_GRANTED
            }

        fun fragmentBleDatagram(
            msgId: Int,
            senderBleLinkId: ByteArray,
            datagram: ByteArray,
            maxPayloadBytes: Int = DEFAULT_CHUNK_PAYLOAD_BYTES,
        ): List<ByteArray> {
            if (senderBleLinkId.size != 8 || datagram.size > MAX_DATAGRAM_BYTES) {
                return emptyList()
            }
            return MyceliumNativeBridge.bleFragmentGattDatagram(
                payload = datagram,
                msgId = msgId,
                senderBleLinkId = senderBleLinkId,
                maxPayloadBytes = maxPayloadBytes,
            ).toList()
        }

        fun hexToBytes8(hex: String): ByteArray? {
            val clean = hex.trim()
            if (clean.length != 16) return null
            return ByteArray(8) { i ->
                val hi = Character.digit(clean[i * 2], 16)
                val lo = Character.digit(clean[i * 2 + 1], 16)
                if (hi < 0 || lo < 0) return null
                ((hi shl 4) or lo).toByte()
            }
        }

        fun bytesToHex(bytes: ByteArray): String = buildString(bytes.size * 2) {
            for (b in bytes) {
                val v = b.toInt() and 0xFF
                append("0123456789abcdef"[v ushr 4])
                append("0123456789abcdef"[v and 0x0F])
            }
        }
    }
}

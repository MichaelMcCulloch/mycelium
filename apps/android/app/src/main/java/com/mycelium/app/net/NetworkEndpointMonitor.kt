package com.mycelium.app.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.ParcelFileDescriptor
import android.util.Log
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

enum class EndpointTransportKind {
    WIFI_OR_LAN,
    HOTSPOT_OR_TETHER,
    CELLULAR,
    UNKNOWN,
    VPN,
}

data class InterfaceAddressCandidate(
    val interfaceName: String,
    val rawAddress: String,
    val isUp: Boolean = true,
    val transportKind: EndpointTransportKind = EndpointTransportKind.UNKNOWN,
)

/**
 * Discovers reachable local Wi-Fi, Hotspot, Ethernet, custom VLAN, IPv6 GUA/ULA, and zero-DHCP
 * link-local endpoints without requiring internet connectivity, while strictly excluding VPNs.
 */
object NetworkEndpointMonitor {

    private val EXCLUDED_INTERFACE_PREFIXES = listOf(
        "dummy",
        "tun",
        "tap",
        "ppp",
        "rmnet_ipa",
        "wg",
        "utun",
        "tailscale",
        "clat",
        "v4-",
        "ipsec",
        "epdg",
    )

    private const val TAG = "NetworkEndpointMonitor"

    private val trackedNetworks = ConcurrentHashMap.newKeySet<Network>()
    private val trackedLinkProperties = ConcurrentHashMap<Network, LinkProperties>()
    private val trackedCapabilities = ConcurrentHashMap<Network, NetworkCapabilities>()

    // Unified lock + monotonic cache epoch coordinating syncMutex, cache resets, socket binding,
    // and active callback registration refcounting without split-lock TOCTOU or count clobbering.
    private val syncStateLock = Any()
    private val syncMutex = Mutex()
    private var activeCallbackCount: Int = 0
    private var syncCacheEpoch: Long = 0L

    @Volatile private var defaultActiveNetwork: Network? = null
    private var lastDefaultNetworkHandle: Long = -1L
    private var hadLanNetwork: Boolean = false
    private val handoverPending = AtomicBoolean(false)

    private var lastBoundNetworkHandles: LongArray = LongArray(0)

    private val syncScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var debounceJob: Job? = null
    private var lastSyncedEndpointSignature: String? = null

    internal val activeRegisteredCallbacksForTest: Int
        get() = synchronized(syncStateLock) { activeCallbackCount }

    internal val currentSyncCacheEpochForTest: Long
        get() = synchronized(syncStateLock) { syncCacheEpoch }

    fun resetNativeSyncCache() {
        val jobToCancel: Job?
        synchronized(syncStateLock) {
            syncCacheEpoch++
            lastBoundNetworkHandles = LongArray(0)
            jobToCancel = debounceJob
            debounceJob = null
            lastSyncedEndpointSignature = null
            lastDefaultNetworkHandle = -1L
            hadLanNetwork = false
            handoverPending.set(false)
        }
        jobToCancel?.cancel()
    }

    internal fun onCallbackRegisteredForTest(): AutoCloseable {
        synchronized(syncStateLock) {
            activeCallbackCount++
        }
        val closed = AtomicBoolean(false)
        return AutoCloseable {
            if (closed.compareAndSet(false, true)) {
                releaseCallbackRegistration()
            }
        }
    }

    private fun releaseCallbackRegistration() {
        var becameZero = false
        synchronized(syncStateLock) {
            if (activeCallbackCount > 0) {
                activeCallbackCount--
            }
            if (activeCallbackCount == 0) {
                becameZero = true
                syncCacheEpoch++
                defaultActiveNetwork = null
                lastDefaultNetworkHandle = -1L
                hadLanNetwork = false
                handoverPending.set(false)
                lastBoundNetworkHandles = LongArray(0)
                lastSyncedEndpointSignature = null
                trackedNetworks.clear()
                trackedLinkProperties.clear()
                trackedCapabilities.clear()
            }
        }
        if (becameZero) {
            MulticastLockHandle.releaseNetworkImpulse()
        }
    }

    internal fun tryCommitSyncedEndpointState(
        expectedEpoch: Long,
        signature: String,
        defaultHandle: Long,
        lanNow: Boolean,
    ): Boolean = synchronized(syncStateLock) {
        if (syncCacheEpoch != expectedEpoch) {
            false
        } else {
            lastSyncedEndpointSignature = signature
            lastDefaultNetworkHandle = defaultHandle
            hadLanNetwork = lanNow
            true
        }
    }

    internal fun lastSyncedEndpointSignatureForTest(): String? =
        synchronized(syncStateLock) { lastSyncedEndpointSignature }

    fun scheduleDebouncedEndpointSync(context: Context, delayMs: Long = 120L) {
        val appCtx = context.applicationContext ?: context
        val effectiveDelay = if (handoverPending.get()) 0L else delayMs.coerceAtLeast(0L)
        val prevJob: Job?
        synchronized(syncStateLock) {
            prevJob = debounceJob
            debounceJob = syncScope.launch {
                if (effectiveDelay > 0L) {
                    delay(effectiveDelay)
                }
                syncEndpointsToNative(appCtx, force = false)
            }
        }
        prevJob?.cancel()
    }

    private fun snapshotCandidateNetworks(cm: ConnectivityManager?): Set<Network> {
        return LinkedHashSet<Network>().apply {
            defaultActiveNetwork?.let(::add)
            addAll(trackedNetworks)
            runCatching { cm?.activeNetwork }.getOrNull()?.let(::add)
        }
    }

    private data class ActiveNetworkSelection(
        val wifiNetwork: Network?,
        val cellularNetwork: Network?,
        val ethernetNetwork: Network?,
        val wanNetwork: Network?,
        val lanNetwork: Network?,
        val defaultHandle: Long,
        val activeTransportMask: Int,
    )

    private fun resolveActiveNetworks(cm: ConnectivityManager): ActiveNetworkSelection {
        val allNetworks = snapshotCandidateNetworks(cm)

        var wifiNetwork: Network? = null
        var cellularNetwork: Network? = null
        var ethernetNetwork: Network? = null
        var combinedTransportMask = 0

        for (network in allNetworks) {
            val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
                ?: trackedCapabilities[network]
                ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            combinedTransportMask = combinedTransportMask or extractTransportMask(caps)
            if (wifiNetwork == null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                wifiNetwork = network
            }
            if (cellularNetwork == null && caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                cellularNetwork = network
            }
            if (ethernetNetwork == null && caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                ethernetNetwork = network
            }
        }

        val trackedDefault = defaultActiveNetwork?.takeIf { net ->
            val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull()
                ?: trackedCapabilities[net]
            caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        }
        val activeNetwork = trackedDefault ?: runCatching {
            cm.activeNetwork?.takeIf { net ->
                val caps = cm.getNetworkCapabilities(net)
                caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            }
        }.getOrNull()

        val wanNetwork = activeNetwork ?: cellularNetwork ?: wifiNetwork ?: ethernetNetwork
        val lanNetwork = wifiNetwork ?: ethernetNetwork
        val defaultHandle = (activeNetwork ?: wanNetwork)?.let { net ->
            runCatching { net.networkHandle }.getOrDefault(-1L)
        } ?: -1L

        return ActiveNetworkSelection(
            wifiNetwork = wifiNetwork,
            cellularNetwork = cellularNetwork,
            ethernetNetwork = ethernetNetwork,
            wanNetwork = wanNetwork,
            lanNetwork = lanNetwork,
            defaultHandle = defaultHandle,
            activeTransportMask = combinedTransportMask,
        )
    }

    fun bindNativeSocketsToActiveNetworks(context: Context, force: Boolean = false) {
        if (!MyceliumNativeBridge.isNativeLoaded) return
        val fds = MyceliumNativeBridge.getUdpSocketFds()
        val primaryV4Fd = if (fds.isNotEmpty()) fds[0] else -1
        val primaryV6Fd = if (fds.size >= 2) fds[1] else -1
        val lanV4Fd = if (fds.size >= 3) fds[2] else -1
        if (primaryV4Fd < 0 && primaryV6Fd < 0 && lanV4Fd < 0) return

        val appCtx = context.applicationContext ?: context
        val cm = runCatching {
            appCtx.getSystemService(ConnectivityManager::class.java)
        }.getOrNull() ?: return

        bindNativeSocketsToActiveNetworks(cm, primaryV4Fd, primaryV6Fd, lanV4Fd, force)
    }

    private fun bindNativeSocketsToActiveNetworks(
        cm: ConnectivityManager,
        primaryV4Fd: Int,
        primaryV6Fd: Int,
        lanV4Fd: Int,
        force: Boolean = false,
    ) {
        val sel = resolveActiveNetworks(cm)
        val wanNetwork = sel.wanNetwork
        val lanNetwork = sel.lanNetwork
        val wanHandle = if ((primaryV4Fd >= 0 || primaryV6Fd >= 0) && wanNetwork != null) {
            runCatching { wanNetwork.networkHandle }.getOrDefault(-1L)
        } else {
            -1L
        }
        val lanHandle = if (lanV4Fd >= 0 && lanNetwork != null) {
            runCatching { lanNetwork.networkHandle }.getOrDefault(-1L)
        } else {
            -1L
        }
        val handles = longArrayOf(
            primaryV4Fd.toLong(),
            primaryV6Fd.toLong(),
            wanHandle,
            lanV4Fd.toLong(),
            lanHandle,
        )

        val bindEpoch: Long
        synchronized(syncStateLock) {
            if (!shouldRebindSockets(lastBoundNetworkHandles, handles, force)) {
                return
            }
            bindEpoch = syncCacheEpoch
        }

        var boundOk = true
        if (primaryV4Fd >= 0 && wanNetwork != null) {
            runCatching {
                ParcelFileDescriptor.fromFd(primaryV4Fd).use { pfd ->
                    wanNetwork.bindSocket(pfd.fileDescriptor)
                }
            }.onFailure { boundOk = false }
        }

        if (primaryV6Fd >= 0 && wanNetwork != null) {
            runCatching {
                ParcelFileDescriptor.fromFd(primaryV6Fd).use { pfd ->
                    wanNetwork.bindSocket(pfd.fileDescriptor)
                }
            }.onFailure { boundOk = false }
        }

        if (lanV4Fd >= 0 && lanNetwork != null) {
            runCatching {
                ParcelFileDescriptor.fromFd(lanV4Fd).use { pfd ->
                    lanNetwork.bindSocket(pfd.fileDescriptor)
                }
            }.onFailure { boundOk = false }
        }

        val wanIface = wanNetwork?.let { net ->
            runCatching { cm.getLinkProperties(net)?.interfaceName }.getOrNull()
                ?: trackedLinkProperties[net]?.interfaceName
        } ?: "none"
        val wifiIface = sel.wifiNetwork?.let { net ->
            runCatching { cm.getLinkProperties(net)?.interfaceName }.getOrNull()
                ?: trackedLinkProperties[net]?.interfaceName
        } ?: "none"
        val lanIface = lanNetwork?.let { net ->
            runCatching { cm.getLinkProperties(net)?.interfaceName }.getOrNull()
                ?: trackedLinkProperties[net]?.interfaceName
        } ?: "none"
        runCatching {
            Log.d(
                TAG,
                "Bound native UDP sockets: wan=$wanIface (v4=$primaryV4Fd, v6=$primaryV6Fd), wifi=$wifiIface, lan=$lanIface (fd=$lanV4Fd), ok=$boundOk",
            )
        }

        if (boundOk) {
            synchronized(syncStateLock) {
                if (syncCacheEpoch == bindEpoch) {
                    lastBoundNetworkHandles = handles
                }
            }
        }
    }

    fun collectReachableLocalIps(context: Context): List<String> {
        val candidates = ArrayList<InterfaceAddressCandidate>()
        val vpnInterfaces = HashSet<String>()

        // 1. Collect from ConnectivityManager (NEVER requiring NET_CAPABILITY_INTERNET or
        //    NET_CAPABILITY_VALIDATED so unplugged Wi-Fi routers and isolated switches work).
        runCatching {
            val appCtx = context.applicationContext ?: context
            val cm = appCtx.getSystemService(ConnectivityManager::class.java)
            val allNetworks = snapshotCandidateNetworks(cm)
            for (network in allNetworks) {
                val caps = runCatching { cm?.getNetworkCapabilities(network) }.getOrNull()
                    ?: trackedCapabilities[network]
                val linkProps = (runCatching { cm?.getLinkProperties(network) }.getOrNull()
                    ?: trackedLinkProperties[network])
                    ?: continue
                val ifaceName = linkProps.interfaceName.orEmpty()

                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    if (ifaceName.isNotBlank()) {
                        vpnInterfaces.add(ifaceName.trim().lowercase())
                    }
                    continue
                }

                val transportKind = when {
                    caps == null -> EndpointTransportKind.UNKNOWN
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> EndpointTransportKind.WIFI_OR_LAN
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> EndpointTransportKind.CELLULAR
                    else -> EndpointTransportKind.UNKNOWN
                }

                for (linkAddr in linkProps.linkAddresses) {
                    val host = linkAddr.address?.hostAddress ?: continue
                    candidates.add(
                        InterfaceAddressCandidate(
                            interfaceName = ifaceName,
                            rawAddress = host,
                            isUp = true,
                            transportKind = transportKind,
                        ),
                    )
                }
            }
        }

        // 2. ALWAYS merge NetworkInterface.getNetworkInterfaces() so offline Android Wi-Fi
        //    Hotspots (ap0, wlan1, swlan0, p2p-wlan0-*) and USB/Ethernet tethering (rndis0, usb0, eth0)
        //    that are absent from ConnectivityManager callbacks are always included.
        runCatching {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            if (interfaces != null) {
                for (iface in Collections.list(interfaces)) {
                    val name = iface.name.orEmpty()
                    if (name.trim().lowercase() in vpnInterfaces) continue
                    val isUp = runCatching { iface.isUp && !iface.isLoopback }.getOrDefault(false)
                    if (!isUp) continue
                    val addrs = runCatching { Collections.list(iface.inetAddresses) }.getOrDefault(emptyList())
                    for (addr in addrs) {
                        val host = addr.hostAddress ?: continue
                        candidates.add(
                            InterfaceAddressCandidate(
                                interfaceName = name,
                                rawAddress = host,
                                isUp = true,
                                transportKind = EndpointTransportKind.UNKNOWN,
                            ),
                        )
                    }
                }
            }
        }

        return filterAndRankInterfaceAddresses(candidates)
    }

    suspend fun syncEndpointsToNative(
        context: Context,
        relayAddrsOverride: List<String>? = null,
        force: Boolean = false,
    ): List<String> = withContext(Dispatchers.IO) {
        syncMutex.withLock {
            val appCtx = context.applicationContext ?: context
            val cm = runCatching {
                appCtx.getSystemService(ConnectivityManager::class.java)
            }.getOrNull()
            val sel = cm?.let(::resolveActiveNetworks)
            val defaultHandle = sel?.defaultHandle ?: -1L
            val activeTransportMask = sel?.activeTransportMask ?: 0
            val lanNow = sel?.lanNetwork != null
            val epochAtStart: Long
            val prevHadLan: Boolean
            val prevDefaultHandle: Long
            val prevSyncedSignature: String?
            synchronized(syncStateLock) {
                epochAtStart = syncCacheEpoch
                prevHadLan = hadLanNetwork
                prevDefaultHandle = lastDefaultNetworkHandle
                prevSyncedSignature = lastSyncedEndpointSignature
            }
            val lostLan = prevHadLan && !lanNow
            val defaultChanged = prevDefaultHandle != -1L && prevDefaultHandle != defaultHandle
            val pendingHandover = handoverPending.getAndSet(false)
            val needsHandover = pendingHandover || lostLan || defaultChanged

            val ips = collectReachableLocalIps(appCtx)
            if (MyceliumNativeBridge.isNativeLoaded) {
                val ffmpegPath = File(appCtx.applicationInfo.nativeLibraryDir, "libffmpeg.so").absolutePath
                val sigRelays = relayAddrsOverride ?: listOf("<preserve>")
                val signature = buildEndpointSignature(
                    ips = ips,
                    relayAddrs = sigRelays,
                    ffmpegPath = ffmpegPath,
                    defaultNetworkHandle = defaultHandle,
                    activeTransportMask = activeTransportMask,
                )
                if (!needsHandover && shouldSkipEndpointSync(signature, prevSyncedSignature, force)) {
                    bindNativeSocketsToActiveNetworks(appCtx, force = false)
                    return@withLock ips
                }
                val payloadObj = JSONObject()
                    .put("ips", JSONArray(ips))
                    .put("ffmpegPath", ffmpegPath)
                if (relayAddrsOverride != null) {
                    payloadObj.put("relayAddrs", JSONArray(relayAddrsOverride))
                }
                if (needsHandover) {
                    // Critical fwmark ordering: tell Rust to rebind fresh SocketPool FDs FIRST
                    // (free of any dead Wi-Fi netd fwmark), THEN bind those new FDs to active networks.
                    payloadObj.put("forceHandover", true)
                    val resp = MyceliumNativeBridge.dispatchIpc("main-shell", "mesh_update_endpoints", payloadObj.toString())
                    bindNativeSocketsToActiveNetworks(appCtx, force = true)
                    MyceliumNativeBridge.dispatchIpc(
                        "main-shell",
                        "mesh_update_endpoints",
                        JSONObject().put("wakeOnly", true).toString(),
                    )
                    if (resp.optBoolean("ok", true)) {
                        tryCommitSyncedEndpointState(epochAtStart, signature, defaultHandle, lanNow)
                    }
                } else {
                    bindNativeSocketsToActiveNetworks(appCtx, force = force)
                    val resp = MyceliumNativeBridge.dispatchIpc("main-shell", "mesh_update_endpoints", payloadObj.toString())
                    if (resp.optBoolean("ok", true)) {
                        tryCommitSyncedEndpointState(epochAtStart, signature, defaultHandle, lanNow)
                    }
                }
            }
            ips
        }
    }

    fun registerNetworkCallback(
        context: Context,
        onEndpointsPossiblyChanged: () -> Unit,
    ): AutoCloseable {
        val appCtx = context.applicationContext ?: context
        val cm = runCatching {
            appCtx.getSystemService(ConnectivityManager::class.java)
        }.getOrNull() ?: return AutoCloseable { }

        val defaultNetworkCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val prevHandle = defaultActiveNetwork?.let { runCatching { it.networkHandle }.getOrDefault(-1L) } ?: -1L
                val nextHandle = runCatching { network.networkHandle }.getOrDefault(-1L)
                defaultActiveNetwork = network
                trackedNetworks.add(network)
                runCatching { cm.getNetworkCapabilities(network) }.getOrNull()?.let { caps ->
                    trackedCapabilities[network] = caps
                }
                runCatching { cm.getLinkProperties(network) }.getOrNull()?.let { lp ->
                    trackedLinkProperties[network] = lp
                }
                if (prevHandle != nextHandle) {
                    handoverPending.set(true)
                }
                MulticastLockHandle.triggerNetworkImpulse(appCtx)
                onEndpointsPossiblyChanged()
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                defaultActiveNetwork = network
                trackedNetworks.add(network)
                val prevCaps = trackedCapabilities.put(network, networkCapabilities)
                val prevMask = prevCaps?.let(::extractTransportMask)
                val curMask = extractTransportMask(networkCapabilities)
                if (shouldIgnoreCapabilitiesChange(prevMask, curMask)) {
                    return
                }
                handoverPending.set(true)
                onEndpointsPossiblyChanged()
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                defaultActiveNetwork = network
                trackedNetworks.add(network)
                val prevLp = trackedLinkProperties.put(network, linkProperties)
                val prevSig = prevLp?.let(::extractLinkSignature)
                val curSig = extractLinkSignature(linkProperties)
                if (shouldIgnoreLinkPropertiesChange(prevSig, curSig)) {
                    return
                }
                handoverPending.set(true)
                onEndpointsPossiblyChanged()
            }

            override fun onLost(network: Network) {
                if (defaultActiveNetwork == network) {
                    defaultActiveNetwork = null
                }
                handoverPending.set(true)
                onEndpointsPossiblyChanged()
            }
        }

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                trackedNetworks.add(network)
                runCatching { cm.getNetworkCapabilities(network) }.getOrNull()?.let { caps ->
                    trackedCapabilities[network] = caps
                }
                runCatching { cm.getLinkProperties(network) }.getOrNull()?.let { lp ->
                    trackedLinkProperties[network] = lp
                }
                MulticastLockHandle.triggerNetworkImpulse(appCtx)
                onEndpointsPossiblyChanged()
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                trackedNetworks.add(network)
                val prevCaps = trackedCapabilities.put(network, networkCapabilities)
                val prevMask = prevCaps?.let(::extractTransportMask)
                val curMask = extractTransportMask(networkCapabilities)
                if (shouldIgnoreCapabilitiesChange(prevMask, curMask)) {
                    return
                }
                onEndpointsPossiblyChanged()
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                trackedNetworks.add(network)
                val prevLp = trackedLinkProperties.put(network, linkProperties)
                val prevSig = prevLp?.let(::extractLinkSignature)
                val curSig = extractLinkSignature(linkProperties)
                if (shouldIgnoreLinkPropertiesChange(prevSig, curSig)) {
                    return
                }
                onEndpointsPossiblyChanged()
            }

            override fun onLost(network: Network) {
                trackedNetworks.remove(network)
                trackedLinkProperties.remove(network)
                val lostCaps = trackedCapabilities.remove(network)
                if (defaultActiveNetwork == network) {
                    defaultActiveNetwork = null
                    handoverPending.set(true)
                } else if (
                    lostCaps == null ||
                    lostCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    lostCaps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                ) {
                    handoverPending.set(true)
                }
                onEndpointsPossiblyChanged()
            }
        }

        val registeredMulti = runCatching {
            // Remove NET_CAPABILITY_INTERNET requirement so offline Wi-Fi routers and local
            // switches without WAN access still fire immediate endpoint sync callbacks.
            val request = NetworkRequest.Builder()
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            cm.registerNetworkCallback(request, callback)
            true
        }.getOrDefault(false)

        val registeredDefault = runCatching {
            cm.registerDefaultNetworkCallback(defaultNetworkCallback)
            true
        }.getOrDefault(false)

        if (registeredMulti || registeredDefault) {
            synchronized(syncStateLock) {
                activeCallbackCount++
            }
        }

        val closed = AtomicBoolean(false)
        return AutoCloseable {
            if (closed.compareAndSet(false, true) && (registeredMulti || registeredDefault)) {
                if (registeredMulti) runCatching { cm.unregisterNetworkCallback(callback) }
                if (registeredDefault) runCatching { cm.unregisterNetworkCallback(defaultNetworkCallback) }
                releaseCallbackRegistration()
            }
        }
    }

    internal fun isExcludedInterfaceName(name: String): Boolean {
        val lower = name.trim().lowercase()
        if (lower == "lo" || lower.startsWith("lo:")) return true
        return EXCLUDED_INTERFACE_PREFIXES.any { prefix -> lower.startsWith(prefix) }
    }

    internal const val TRACKED_TRANSPORT_WIFI = 1 shl 0
    internal const val TRACKED_TRANSPORT_CELLULAR = 1 shl 1
    internal const val TRACKED_TRANSPORT_ETHERNET = 1 shl 2
    internal const val TRACKED_TRANSPORT_VPN = 1 shl 3

    internal fun computeTransportMask(
        hasWifi: Boolean,
        hasCellular: Boolean,
        hasEthernet: Boolean,
        hasVpn: Boolean,
    ): Int {
        var mask = 0
        if (hasWifi) mask = mask or TRACKED_TRANSPORT_WIFI
        if (hasCellular) mask = mask or TRACKED_TRANSPORT_CELLULAR
        if (hasEthernet) mask = mask or TRACKED_TRANSPORT_ETHERNET
        if (hasVpn) mask = mask or TRACKED_TRANSPORT_VPN
        return mask
    }

    private fun extractTransportMask(caps: NetworkCapabilities): Int = computeTransportMask(
        hasWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
        hasCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
        hasEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
        hasVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
    )

    internal fun shouldIgnoreCapabilitiesChange(
        previousMask: Int?,
        currentMask: Int,
    ): Boolean = previousMask != null && previousMask == currentMask

    internal fun buildLinkAddressSignature(
        interfaceName: String?,
        hostAddresses: Iterable<String?>,
    ): Pair<String, Set<String>> {
        val iface = interfaceName.orEmpty().trim()
        val addrs = hostAddresses.mapNotNull { it?.trim()?.takeIf(String::isNotEmpty) }.toSortedSet()
        return iface to addrs
    }

    private fun extractLinkSignature(lp: LinkProperties): Pair<String, Set<String>> =
        buildLinkAddressSignature(
            interfaceName = lp.interfaceName,
            hostAddresses = lp.linkAddresses.map { it.address?.hostAddress },
        )

    internal fun shouldIgnoreLinkPropertiesChange(
        previousSignature: Pair<String, Set<String>>?,
        currentSignature: Pair<String, Set<String>>,
    ): Boolean = previousSignature != null && previousSignature == currentSignature

    internal fun shouldRebindSockets(
        previousHandles: LongArray,
        newHandles: LongArray,
        force: Boolean,
    ): Boolean = force || !newHandles.contentEquals(previousHandles)

    internal fun buildEndpointSignature(
        ips: List<String>,
        relayAddrs: List<String>,
        ffmpegPath: String,
        defaultNetworkHandle: Long = -1L,
        activeTransportMask: Int = 0,
    ): String = "${ips.joinToString(",")}|${relayAddrs.joinToString(",")}|$ffmpegPath|$defaultNetworkHandle|$activeTransportMask"

    internal fun shouldSkipEndpointSync(
        signature: String,
        lastSignature: String?,
        force: Boolean,
    ): Boolean = !force && signature == lastSignature
}

/**
 * Pure filtering, normalization, deduplication, and priority ranking over network interface addresses.
 *
 * Priority tiers (lowest score wins):
 * 1. Primary Wi-Fi / Ethernet (`wlan0`, `eth0`) RFC1918 & non-CGNAT VLAN IPv4 (e.g. `192.168.x.x`, `11.0.99.x`)
 * 2. Offline Hotspot / Wi-Fi Direct / USB Tether (`wlan1`, `ap0`, `swlan0`, `p2p-*`, `rndis0`, `usb0`) IPv4
 * 3. Wi-Fi / Ethernet / Hotspot Global IPv6 (`2000::/3`) & Unique Local IPv6 (`fc00::/7`, `fd00::/8`)
 * 4. Cellular routable IPv4 & Global IPv6 (`2000::/3`)
 * 5. Zero-DHCP IPv4 link-local (`169.254.x.x`) fallback
 */
fun filterAndRankInterfaceAddresses(candidates: List<InterfaceAddressCandidate>): List<String> {
    val bestScoreByIp = LinkedHashMap<String, Int>()

    for (candidate in candidates) {
        if (!candidate.isUp) continue
        if (candidate.transportKind == EndpointTransportKind.VPN) continue
        if (NetworkEndpointMonitor.isExcludedInterfaceName(candidate.interfaceName)) continue

        val effectiveTransport = resolveEffectiveTransport(
            interfaceName = candidate.interfaceName,
            explicitKind = candidate.transportKind,
        )
        if (effectiveTransport == EndpointTransportKind.VPN) continue

        val parsed = parseAndScoreIp(candidate.rawAddress, effectiveTransport) ?: continue
        val (cleanIp, score) = parsed
        val existingScore = bestScoreByIp[cleanIp]
        if (existingScore == null || score < existingScore) {
            bestScoreByIp[cleanIp] = score
        }
    }

    return bestScoreByIp.entries
        .sortedBy { it.value }
        .map { it.key }
}

private fun resolveEffectiveTransport(
    interfaceName: String,
    explicitKind: EndpointTransportKind,
): EndpointTransportKind {
    if (explicitKind == EndpointTransportKind.VPN) return EndpointTransportKind.VPN
    val lower = interfaceName.trim().lowercase()
    return when {
        lower.startsWith("ap") ||
            lower.startsWith("swlan") ||
            lower.startsWith("p2p") ||
            lower.startsWith("rndis") ||
            lower.startsWith("usb") ||
            lower.startsWith("ncm") ||
            (lower.startsWith("wlan") && lower != "wlan0") -> EndpointTransportKind.HOTSPOT_OR_TETHER
        explicitKind != EndpointTransportKind.UNKNOWN -> explicitKind
        lower == "wlan0" ||
            lower.startsWith("wifi") ||
            lower.startsWith("eth") ||
            lower.startsWith("en") ||
            lower.startsWith("br") -> EndpointTransportKind.WIFI_OR_LAN
        lower.startsWith("rmnet") ||
            lower.startsWith("ccmni") ||
            lower.startsWith("pdp") -> EndpointTransportKind.CELLULAR
        else -> EndpointTransportKind.UNKNOWN
    }
}

private fun parseAndScoreIp(
    rawAddress: String,
    transport: EndpointTransportKind,
): Pair<String, Int>? {
    val cleaned = rawAddress.trim()
        .removePrefix("/")
        .substringBefore('%')
        .trim()
    if (cleaned.isEmpty()) return null

    // Strictly verify numeric literal characters so InetAddress.getByName never triggers DNS I/O.
    var hasDot = false
    var hasColon = false
    for (ch in cleaned) {
        when {
            ch == '.' -> hasDot = true
            ch == ':' -> hasColon = true
            ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F' -> Unit
            else -> return null
        }
    }
    if (!hasDot && !hasColon) return null

    val inetAddr = runCatching { InetAddress.getByName(cleaned) }.getOrNull() ?: return null
    if (inetAddr.isLoopbackAddress || inetAddr.isAnyLocalAddress || inetAddr.isMulticastAddress) {
        return null
    }

    val transportSubRank = when (transport) {
        EndpointTransportKind.WIFI_OR_LAN -> 0
        EndpointTransportKind.HOTSPOT_OR_TETHER -> 10
        EndpointTransportKind.UNKNOWN -> 30
        EndpointTransportKind.CELLULAR -> 50
        EndpointTransportKind.VPN -> return null
    }

    return when (inetAddr) {
        is Inet4Address -> {
            val b = inetAddr.address
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            val b2 = b[2].toInt() and 0xFF
            val b3 = b[3].toInt() and 0xFF

            // Exclude 0.0.0.0/8, 127.0.0.0/8, multicast/reserved 224.0.0.0/3
            if (b0 == 0 || b0 == 127 || b0 >= 224) return null
            // Exclude IETF 192.0.0.0/24 (464XLAT CLAT local dummy 192.0.0.4)
            if (b0 == 192 && b1 == 0 && b2 == 0) return null
            // Exclude Carrier-Grade NAT 100.64.0.0/10
            if (b0 == 100 && b1 in 64..127) return null

            val ipString = "$b0.$b1.$b2.$b3"

            // Zero-DHCP IPv4 link-local (169.254.0.0/16) is kept at lowest priority after all
            // RFC1918/VLAN IPv4s and Global/ULA IPv6 addresses.
            if (b0 == 169 && b1 == 254) {
                return ipString to (900 + transportSubRank)
            }

            val isRfc1918 = b0 == 10 ||
                (b0 == 172 && b1 in 16..31) ||
                (b0 == 192 && b1 == 168)

            val baseScore = if (transport == EndpointTransportKind.CELLULAR) {
                300
            } else if (isRfc1918) {
                100
            } else {
                105
            }
            ipString to (baseScore + transportSubRank)
        }

        is Inet6Address -> {
            val b = inetAddr.address
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF

            // Exclude IPv6 link-local fe80::/10
            if (inetAddr.isLinkLocalAddress || (b0 == 0xFE && (b1 and 0xC0) == 0x80)) {
                return null
            }

            val isGua = (b0 and 0xE0) == 0x20 // 2000::/3
            val isUla = (b0 and 0xFE) == 0xFC // fc00::/7 (fc00::/8 & fd00::/8)
            if (!isGua && !isUla) return null

            val compactIpv6 = formatCompactIpv6(b)
            val baseScore = when {
                transport == EndpointTransportKind.CELLULAR -> if (isGua) 320 else 340
                isGua -> 200
                else -> 220
            }
            compactIpv6 to (baseScore + transportSubRank)
        }

        else -> null
    }
}

/**
 * Formats a 16-byte IPv6 address in canonical RFC 5952 compressed lowercase text so QR codes
 * and Sonic chimes carry compact addresses (`fd00::1234` instead of `fd00:0:0:0:0:0:0:1234`).
 */
internal fun formatCompactIpv6(bytes: ByteArray): String {
    require(bytes.size == 16)
    val hextets = IntArray(8) { i ->
        ((bytes[i * 2].toInt() and 0xFF) shl 8) or (bytes[i * 2 + 1].toInt() and 0xFF)
    }

    var bestStart = -1
    var bestLen = 0
    var curStart = -1
    var curLen = 0
    for (i in 0 until 8) {
        if (hextets[i] == 0) {
            if (curStart == -1) curStart = i
            curLen++
            if (curLen >= 2 && curLen > bestLen) {
                bestStart = curStart
                bestLen = curLen
            }
        } else {
            curStart = -1
            curLen = 0
        }
    }

    val sb = StringBuilder()
    var i = 0
    while (i < 8) {
        if (i == bestStart) {
            sb.append("::")
            i += bestLen
            continue
        }
        if (i > 0 && (bestStart == -1 || i != bestStart + bestLen)) {
            sb.append(':')
        }
        sb.append(Integer.toHexString(hextets[i]))
        i++
    }
    return sb.toString()
}

/**
 * Holds an Android `WifiManager.MulticastLock` ONLY while foregrounded or during a bounded
 * `3_000L` ms network-change impulse so One UI and modern Android Wi-Fi chipsets deliver initial
 * LAN/VLAN discovery datagrams without draining battery in the background.
 */
class MulticastLockHandle private constructor(
    private val lock: WifiManager.MulticastLock?,
) : AutoCloseable {

    fun release() {
        runCatching {
            if (lock?.isHeld == true) {
                lock.release()
            }
        }
    }

    override fun close() {
        release()
    }

    companion object {
        const val NETWORK_IMPULSE_DURATION_MS = 3_000L

        private val gateLock = Any()
        private val impulseScheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "mycelium-multicast-impulse").apply { isDaemon = true }
        }
        @Volatile private var foregroundLock: MulticastLockHandle? = null
        @Volatile private var impulseLock: MulticastLockHandle? = null
        @Volatile private var impulseGeneration: Long = 0L
        @Volatile private var impulseFuture: ScheduledFuture<*>? = null

        fun setForegroundActive(context: Context, active: Boolean) {
            synchronized(gateLock) {
                if (active) {
                    impulseGeneration++
                    impulseFuture?.cancel(false)
                    impulseFuture = null
                    impulseLock?.release()
                    impulseLock = null
                    if (foregroundLock == null) {
                        foregroundLock = acquire(context, "mycelium:foreground")
                    }
                } else {
                    foregroundLock?.release()
                    foregroundLock = null
                }
            }
        }

        fun triggerNetworkImpulse(
            context: Context,
            durationMs: Long = NETWORK_IMPULSE_DURATION_MS,
        ) {
            val boundedMs = durationMs.coerceIn(100L, NETWORK_IMPULSE_DURATION_MS)
            val appCtx = context.applicationContext ?: context
            synchronized(gateLock) {
                if (foregroundLock != null) return
                if (impulseLock == null) {
                    impulseLock = acquire(appCtx, "mycelium:net_impulse")
                }
                val gen = ++impulseGeneration
                impulseFuture?.cancel(false)
                impulseFuture = impulseScheduler.schedule({
                    synchronized(gateLock) {
                        if (impulseGeneration == gen) {
                            impulseLock?.release()
                            impulseLock = null
                            impulseFuture = null
                        }
                    }
                }, boundedMs, TimeUnit.MILLISECONDS)
            }
        }

        fun releaseNetworkImpulse() {
            synchronized(gateLock) {
                impulseGeneration++
                impulseFuture?.cancel(false)
                impulseFuture = null
                impulseLock?.release()
                impulseLock = null
            }
        }

        internal fun isForegroundLockHeld(): Boolean = synchronized(gateLock) { foregroundLock != null }
        internal fun isImpulseLockHeld(): Boolean = synchronized(gateLock) { impulseLock != null }

        fun acquire(
            context: Context,
            tag: String = "mycelium:lan_pair",
        ): MulticastLockHandle {
            val multicastLock = runCatching {
                val appCtx = context.applicationContext ?: context
                val wifiManager = appCtx.getSystemService(WifiManager::class.java)
                wifiManager?.createMulticastLock(tag)?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }.getOrNull()
            return MulticastLockHandle(multicastLock)
        }
    }
}

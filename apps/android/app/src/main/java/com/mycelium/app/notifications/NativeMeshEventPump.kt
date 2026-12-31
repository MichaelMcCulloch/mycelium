package com.mycelium.app.notifications

import android.content.Context
import com.mycelium.app.model.parseInitialStateJson
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import com.mycelium.app.net.NetworkEndpointMonitor
import com.mycelium.app.security.PolymorphicKeystore
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject

object NativeMeshEventPump {

    private val pumpScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val bootMutex = Mutex()

    internal const val EVENT_BATCH_BUFFER_CAPACITY = 256
    internal const val REFRESH_TICK_BUFFER_CAPACITY = 64

    // Critical mesh/lifecycle event batches use a 256-slot buffer + suspending emit so bursts never drop.
    private val _events = MutableSharedFlow<List<JSONObject>>(
        replay = 0,
        extraBufferCapacity = EVENT_BATCH_BUFFER_CAPACITY,
        onBufferOverflow = BufferOverflow.SUSPEND,
    )
    val events: SharedFlow<List<JSONObject>> = _events.asSharedFlow()

    // Non-critical idempotent UI refresh wakeups coalesce cleanly via DROP_OLDEST.
    private val _localRefreshRequests = MutableSharedFlow<Unit>(
        replay = 0,
        extraBufferCapacity = REFRESH_TICK_BUFFER_CAPACITY,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    val localRefreshRequests: SharedFlow<Unit> = _localRefreshRequests.asSharedFlow()

    @Volatile
    private var pollingJob: Job? = null

    fun ensureStarted(context: Context) {
        val appContext = context.applicationContext ?: context
        synchronized(this) {
            if (pollingJob?.isActive == true) return
            pollingJob = pumpScope.launch {
                while (isActive) {
                    if (!MyceliumNativeBridge.isNativeLoaded) {
                        delay(500L)
                        continue
                    }
                    val timeoutMs = if (MyceliumAppVisibility.isActivityStarted) 15_000L else 60_000L
                    val resp = MyceliumNativeBridge.waitEvents(maxEvents = 32, timeoutMs = timeoutMs)
                    if (!resp.optBoolean("ok", false)) {
                        delay(500L)
                        continue
                    }
                    if (resp.optString("state") == "unconfigured") {
                        delay(250L)
                        continue
                    }
                    val eventsArr = resp.optJSONArray("events") ?: continue
                    if (eventsArr.length() == 0) continue

                    val list = ArrayList<JSONObject>(eventsArr.length())
                    for (i in 0 until eventsArr.length()) {
                        eventsArr.optJSONObject(i)?.let(list::add)
                    }
                    if (list.isNotEmpty()) {
                        MyceliumNotificationCenter.onNativeEvents(appContext, list)
                        _events.emit(list)
                    }
                }
            }
        }
    }

    fun requestLocalRefresh() {
        _localRefreshRequests.tryEmit(Unit)
    }

    suspend fun ensureNativeNodeBootedInBackground(context: Context): Boolean {
        val appContext = context.applicationContext ?: context
        if (!MyceliumNativeBridge.isNativeLoaded) return false

        return bootMutex.withLock {
            val snapshot = PolymorphicKeystore(appContext).probeAndEnsureKeys()
            val dataDir = File(appContext.filesDir, "mycelium_node").absolutePath

            val initResp = MyceliumNativeBridge.initNode(
                dataDir = dataDir,
                handle = "",
                apiLevel = snapshot.apiLevel,
                hasStrongBox = snapshot.hasStrongBox,
                isTeeHardwareBacked = snapshot.isTeeHardwareBacked,
                udpBindAddr = "[::]:0",
            )
            if (!initResp.optBoolean("ok", false)) return@withLock false
            val needsOnboarding = initResp.optBoolean(
                "needsOnboarding",
                initResp.optString("state", "") != "active",
            )
            if (needsOnboarding) return@withLock false

            if (MyceliumAppVisibility.localHandle.isBlank() || MyceliumAppVisibility.localDisplayName.isBlank()) {
                val rawState = MyceliumNativeBridge.dispatchIpcRaw("main-shell", "initial_state", "{}")
                    ?: MyceliumNativeBridge.dispatchIpc("main-shell", "initial_state", "{}").toString()
                val parsed = parseInitialStateJson(rawState)
                val resolvedHandle = parsed?.localProfile?.handle?.takeIf { it.isNotBlank() }
                    ?: parsed?.localHandle?.takeIf { it.isNotBlank() }
                    ?: initResp.optString("handle", "")
                if (resolvedHandle.isNotBlank()) {
                    MyceliumAppVisibility.localHandle = resolvedHandle
                }
                val resolvedDisplayName = parsed?.localProfile?.displayName?.takeIf { it.isNotBlank() }.orEmpty()
                if (resolvedDisplayName.isNotBlank()) {
                    MyceliumAppVisibility.localDisplayName = resolvedDisplayName
                }
            }
            NetworkEndpointMonitor.syncEndpointsToNative(appContext, force = true)
            true
        }
    }
}

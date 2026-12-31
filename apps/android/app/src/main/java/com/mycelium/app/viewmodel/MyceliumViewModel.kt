package com.mycelium.app.viewmodel

import android.app.Application
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.util.Base64
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.mycelium.app.model.*
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import com.mycelium.app.net.AirShareL2capServerHandle
import com.mycelium.app.net.AirSharePhyManager
import com.mycelium.app.net.BleProximityMeshManager
import com.mycelium.app.net.NearbyBleFriend
import com.mycelium.app.net.NetworkEndpointMonitor
import com.mycelium.app.notifications.*
import com.mycelium.app.security.*
import com.mycelium.app.ui.navigation.NavBackStack
import com.mycelium.app.ui.navigation.NavRoute
import com.mycelium.app.ui.util.ImagePickerUtil
import com.mycelium.app.ui.util.MediaPrepResult
import com.mycelium.app.ui.util.decodeBase64MediaBytes
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject

class MyceliumViewModel(application: Application) : AndroidViewModel(application) {

    private val _uiState = MutableStateFlow(
        MyceliumUiState(
            isCheckingOnboarding = true,
            isOnboarded = false,
            apkUpdate = ApkUpdateUiState(
                installedVersionCode = ApkUpdateManager.getInstalledVersionCode(application),
            ),
        ),
    )
    val uiState: StateFlow<MyceliumUiState> = _uiState.asStateFlow()
    val draftConversation = MutableStateFlow<ConversationSummary?>(null)

    private val appForeground = MutableStateFlow(false)
    private val visibleUpToByConversation = MutableStateFlow<Pair<String, Long?>>("" to null)
    internal var pendingDeferredInviteUri: String? = null
    private var pendingPostUri: String? = null
    private var pendingAirShareUri: String? = null
    private var pendingShareUris: List<String>? = null
    private var pendingShareText: String? = null
    private var pendingNotificationDeepLink: PendingNotificationDeepLink? = null
    private var apkPollJob: Job? = null
    private var eventPollJob: Job? = null
    private var searchJob: Job? = null
    private var apkCommitWatchdogJob: Job? = null
    private var netCb: AutoCloseable? = null
    private val bleManager = BleProximityMeshManager(application)
    private val airSharePhyManager = AirSharePhyManager(application)
    private val accountTransitionMutex = Mutex()
    private val accountEpoch = AtomicLong(0L)
    private var accountSessionJob: CompletableJob = SupervisorJob(viewModelScope.coroutineContext[Job])
    private val refreshCoordinator = SingleFlightRefreshCoordinator()
    private val apkRefreshInFlight = AtomicBoolean(false)
    private val refreshGeneration = AtomicLong(0L)
    private val lastAppliedRefreshGen = AtomicLong(0L)
    private val threadRefreshGeneration = AtomicLong(0L)
    private val lastAppliedThreadGen = AtomicLong(0L)
    private val threadCacheByPostId = ConcurrentHashMap<String, ThreadTreeSnapshot>()
    private val pendingForegroundRefresh = AtomicBoolean(false)
    private val pendingForegroundApkRefresh = AtomicBoolean(false)
    private val pendingForegroundAirShareRefresh = AtomicBoolean(false)
    private val airShareRefreshInFlight = AtomicBoolean(false)
    private val airShareRefreshQueued = AtomicBoolean(false)
    private val inviteTicketMintInFlight = AtomicBoolean(false)
    private val inviteTicketGen = AtomicLong(0L)
    private val airShareOfferInFlight = AtomicBoolean(false)
    private val inFlightAirShareOfferIds = ConcurrentHashMap.newKeySet<String>()
    private val inFlightTribunalCaseIds = ConcurrentHashMap.newKeySet<String>()
    private val failedDraftSeq = AtomicLong(0L)
    private val airShareReceiveController = AirShareReceiveController()
    @Volatile private var cachedAirShareQr: CachedQr? = null
    @Volatile private var lastApkRefreshMs = 0L

    private fun accountScope(): CoroutineScope =
        CoroutineScope(viewModelScope.coroutineContext + accountSessionJob)

    init {
        _uiState.update {
            it.copy(
                appearanceMode = readSavedAppearanceMode(application),
            )
        }
        observeFocusAndVisibility()
        observeAirShareDialogPolling()
        viewModelScope.launch { bleManager.nearbyFriends.collect { list -> _uiState.update { it.copy(nearbyBleFriends = list) } } }
        observeApkInstallEvents()
        netCb = NetworkEndpointMonitor.registerNetworkCallback(application) {
            if (_uiState.value.isOnboarded && MyceliumNativeBridge.isNativeLoaded) {
                NetworkEndpointMonitor.scheduleDebouncedEndpointSync(application)
            }
        }
        checkOnboardingAndBoot()
    }

    private data class FocusUiInputs(
        val isOnboarded: Boolean,
        val navStack: NavBackStack,
        val localHandle: String,
        val readReceiptsEnabled: Boolean,
    )

    private fun observeFocusAndVisibility() {
        viewModelScope.launch {
            combine(
                uiState.map {
                    FocusUiInputs(
                        isOnboarded = it.isOnboarded,
                        navStack = it.navStack,
                        localHandle = it.localHandle,
                        readReceiptsEnabled = it.privacySettings.readReceiptsEnabled,
                    )
                }.distinctUntilChanged(),
                appForeground,
                visibleUpToByConversation,
            ) { inputs, fg, (visConvId, visTs) ->
                val openThreadId = (inputs.navStack.current as? NavRoute.ChatThread)?.conversationId.orEmpty()
                MyceliumAppVisibility.activeTab = inputs.navStack.activeTab
                MyceliumAppVisibility.activeConversationId = openThreadId
                if (inputs.localHandle.isNotBlank()) MyceliumAppVisibility.localHandle = inputs.localHandle
                if (fg && openThreadId.isNotBlank()) {
                    MyceliumNotificationCenter.clearConversationNotification(getApplication(), openThreadId)
                }
                if (!inputs.isOnboarded) {
                    null
                } else {
                    resolveUiFocusSnapshot(
                        navStack = inputs.navStack,
                        appInForeground = fg,
                        visibleConvId = visConvId,
                        visibleUpToTs = visTs,
                        readReceiptsEnabled = inputs.readReceiptsEnabled,
                    )
                }
            }.filterNotNull().distinctUntilChanged().collect { focus ->
                if (MyceliumNativeBridge.isNativeLoaded) {
                    val payload = JSONObject()
                        .put("activeConversationId", focus.activeConversationId.ifBlank { JSONObject.NULL })
                        .put("appInForeground", focus.appInForeground)
                        .put("visibleUpToTimestampMs", focus.visibleUpToTimestampMs ?: JSONObject.NULL)
                    ipcIo("main-shell", "ui_focus_state", payload)
                }
            }
        }
    }

    fun onVisibleMessagesChanged(conversationId: String, visibleUpToTimestampMs: Long?) {
        val cleanId = conversationId.trim()
        if (cleanId.isEmpty() || _uiState.value.activeThreadId != cleanId) return
        val normalizedTs = visibleUpToTimestampMs?.takeIf { it > 0L }
        visibleUpToByConversation.value = cleanId to normalizedTs
    }

    private fun observeAirShareDialogPolling() {
        viewModelScope.launch {
            combine(
                uiState.map { it.isOnboarded && it.qrDialogOpen }.distinctUntilChanged(),
                appForeground,
            ) { dialogOpen, fg -> dialogOpen && fg }
                .distinctUntilChanged()
                .collectLatest { shouldPoll ->
                    if (!shouldPoll) return@collectLatest
                    refreshAirShareStatus()
                    while (currentCoroutineContext().isActive) {
                        delay(2_000L)
                        refreshAirShareStatus()
                    }
                }
        }
    }

    fun onForegroundResume() {
        appForeground.value = true
        val ctx = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) { NetworkEndpointMonitor.syncEndpointsToNative(ctx) }
        if (_uiState.value.isOnboarded && MyceliumNativeBridge.isNativeLoaded) {
            startBleMeshIfPermitted()
            pendingForegroundRefresh.set(false)
            val forceApk = pendingForegroundApkRefresh.getAndSet(false)
            val forceAirShare = pendingForegroundAirShareRefresh.getAndSet(false)
            viewModelScope.launch { refreshFromRust(forceApkStatus = forceApk) }
            if (forceAirShare || _uiState.value.qrDialogOpen || _uiState.value.airShare.active) {
                refreshAirShareStatus()
            }
        }
    }

    fun onForegroundPause() {
        appForeground.value = false
        // Keep active GATT links alive for background sync/notifications; only lower scan power.
        bleManager.setHighPowerDiscovery(false)
    }

    fun setBleHighPowerDiscovery(active: Boolean) {
        bleManager.setHighPowerDiscovery(active)
    }

    private fun startBleMeshIfPermitted() {
        if (!appForeground.value) return
        val ctx = getApplication<Application>()
        if (BleProximityMeshManager.hasBlePermissions(ctx)) {
            val st = _uiState.value
            val localTag = st.localShortTag
            bleManager.setHighPowerDiscovery(st.qrDialogOpen)
            bleManager.start(st.localHandle.ifBlank { "@you" }, st.qrInviteUri, localTag)
        }
    }

    fun onBlePermissionsGranted() {
        if (_uiState.value.isOnboarded && MyceliumNativeBridge.isNativeLoaded) {
            startBleMeshIfPermitted()
            ensureInviteTicketLoaded()
        }
    }

    fun saveHomeRelay(rawAddr: String) {
        val ctx = getApplication<Application>()
        val clean = rawAddr.trim()
        val relayList = if (clean.isBlank()) emptyList() else listOf(clean)
        val relayTicketGen = inviteTicketGen.incrementAndGet()
        val startAccountEpoch = accountEpoch.get()
        viewModelScope.launch {
            val (resp, remintedTicket, remintedMatrix) = withContext(Dispatchers.IO) {
                if (!MyceliumNativeBridge.isNativeLoaded) {
                    return@withContext Triple<JSONObject?, ParsedPairTicket?, QrMatrixData?>(null, null, null)
                }
                val payload = JSONObject()
                    .put("relayAddrs", JSONArray(relayList))
                    .toString()
                val updateResp = MyceliumNativeBridge.dispatchIpc("main-shell", "mesh_update_endpoints", payload)
                if (!updateResp.optBoolean("ok", false)) {
                    return@withContext Triple(updateResp, null, null)
                }
                NetworkEndpointMonitor.resetNativeSyncCache()
                NetworkEndpointMonitor.syncEndpointsToNative(ctx, force = true)
                val mintResp = MyceliumNativeBridge.dispatchIpc("main-shell", "pair_ticket_mint", "{}")
                val mintedUri = mintResp.optString("uri").trim().ifBlank {
                    updateResp.optString("uri").trim()
                }
                val mintedShare = mintResp.optString("shareUrl").trim()
                    .ifBlank { updateResp.optString("shareUrl").trim() }
                    .ifBlank { mintedUri }
                val qrJson = if (mintedUri.isNotBlank()) {
                    MyceliumNativeBridge.encodeQrMatrix(mintedUri).toString()
                } else {
                    ""
                }
                val ticket = if (mintedUri.isNotBlank()) ParsedPairTicket(mintedUri, mintedShare) else null
                Triple(updateResp, ticket, parseQrMatrixJson(qrJson))
            }
            if (accountEpoch.get() != startAccountEpoch) return@launch
            if (resp != null && resp.optBoolean("ok", false)) {
                val resolved = extractHomeRelayAddr(resp)
                val shouldApplyTicket = shouldApplyMintedInviteTicket(relayTicketGen, inviteTicketGen.get())
                _uiState.update { cur ->
                    applySavedHomeRelayToUiState(
                        current = cur,
                        resolvedHomeRelayAddr = resolved,
                        remintedTicket = remintedTicket,
                        remintedQrMatrix = remintedMatrix,
                        hasNewerConcurrentTicketGen = !shouldApplyTicket,
                    )
                }
                if (shouldApplyTicket && remintedTicket != null && remintedTicket.uri.isNotBlank()) {
                    val st = _uiState.value
                    bleManager.updateLocalInfo(st.localHandle.ifBlank { "@you" }, remintedTicket.uri, st.localShortTag)
                }
            } else {
                val errMsg = resp?.optString("error")?.trim()?.takeIf { it.isNotEmpty() }
                    ?: RECOVERY_INVALID_RELAY_ERROR
                _uiState.update {
                    it.copy(toastMessage = errMsg)
                }
            }
        }
    }

    override fun onCleared() {
        runCatching { netCb?.close() }
        apkCommitWatchdogJob?.cancel()
        accountSessionJob.cancel()
        airShareReceiveController.closeAndReset()?.let { srv -> runCatching { srv.close() } }
        bleManager.stop()
        airSharePhyManager.close()
        super.onCleared()
    }

    private fun resetPerAccountUiAndBleState(ctx: Context, clearPendingDeepLinks: Boolean) {
        accountEpoch.incrementAndGet()
        accountSessionJob.cancel()
        accountSessionJob = SupervisorJob(viewModelScope.coroutineContext[Job])
        searchJob?.cancel()
        searchJob = null
        apkPollJob?.cancel()
        apkPollJob = null
        eventPollJob?.cancel()
        eventPollJob = null
        threadCacheByPostId.clear()
        draftConversation.value = null
        visibleUpToByConversation.value = "" to null
        cachedAirShareQr = null
        inviteTicketGen.incrementAndGet()
        inviteTicketMintInFlight.set(false)
        airShareOfferInFlight.set(false)
        inFlightAirShareOfferIds.clear()
        inFlightTribunalCaseIds.clear()
        pendingForegroundRefresh.set(false)
        pendingForegroundApkRefresh.set(false)
        pendingForegroundAirShareRefresh.set(false)
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        val nextThreadFloor = threadRefreshGeneration.incrementAndGet()
        while (true) {
            val cur = lastAppliedThreadGen.get()
            if (cur >= nextThreadFloor || lastAppliedThreadGen.compareAndSet(cur, nextThreadFloor)) break
        }
        if (clearPendingDeepLinks) {
            pendingDeferredInviteUri = null
            pendingPostUri = null
            pendingAirShareUri = null
            pendingShareUris = null
            pendingShareText = null
            pendingNotificationDeepLink = null
        }
        airShareReceiveController.closeAndReset()?.let { srv -> runCatching { srv.close() } }
        airSharePhyManager.onTransferCompletedOrCancelled()
        MyceliumNotificationCenter.clearAllConversationNotifications(ctx)
        bleManager.resetForAccountSwitch()
    }

    private fun checkOnboardingAndBoot() {
        viewModelScope.launch {
            val ctx = getApplication<Application>()
            val initResp = withContext(Dispatchers.IO) {
                if (!MyceliumNativeBridge.isNativeLoaded) return@withContext null
                val snap = PolymorphicKeystore(ctx).probeAndEnsureKeys()
                val dataDir = File(ctx.filesDir, "mycelium_node").absolutePath
                MyceliumNativeBridge.initNode(
                    dataDir = dataDir,
                    handle = "",
                    apiLevel = snap.apiLevel,
                    hasStrongBox = snap.hasStrongBox,
                    isTeeHardwareBacked = snap.isTeeHardwareBacked,
                    udpBindAddr = "[::]:0",
                )
            }
            val initOk = initResp != null && initResp.optBoolean("ok", false)
            val needsOnboarding = !initOk || initResp!!.optBoolean(
                "needsOnboarding",
                initResp.optString("state", "unconfigured") != "active",
            )
            val statusHomeRelay = initResp?.let(::extractHomeRelayAddr).orEmpty()
            if (needsOnboarding) {
                _uiState.update {
                    it.copy(
                        isCheckingOnboarding = false,
                        isOnboarded = false,
                        homeRelayAddr = statusHomeRelay,
                    )
                }
                return@launch
            }
            val boot = withContext(Dispatchers.IO) {
                fetchInitialStateOffMain()
            }
            val lp = boot?.localProfile
            val resolvedHandle = lp?.handle?.takeIf { it.isNotBlank() }
                ?: boot?.localHandle?.takeIf { it.isNotBlank() }
                ?: initResp.optString("handle", "")
            val resolvedDisplayName = lp?.displayName?.takeIf { it.isNotBlank() } ?: resolvedHandle
            val resolvedRelay = lp?.relayAddrs?.firstOrNull { it.isNotBlank() }
                ?: boot?.relayAddrs?.firstOrNull { it.isNotBlank() }
                ?: statusHomeRelay
            if (resolvedHandle.isNotBlank()) {
                MyceliumAppVisibility.localHandle = resolvedHandle
            }
            if (resolvedDisplayName.isNotBlank()) {
                MyceliumAppVisibility.localDisplayName = resolvedDisplayName
            }
            _uiState.update { st ->
                val base = st.copy(
                    isCheckingOnboarding = false,
                    isOnboarded = true,
                    homeRelayAddr = resolvedRelay,
                    localDisplayName = resolvedDisplayName,
                    localHandle = resolvedHandle,
                    localBio = lp?.bio.orEmpty(),
                    localAvatarBase64 = lp?.avatarDataUrl,
                    localBannerBase64 = lp?.bannerDataUrl,
                )
                if (boot != null) mergeParsedState(base, boot) else base
            }
            viewModelScope.launch(Dispatchers.IO) {
                NetworkEndpointMonitor.syncEndpointsToNative(ctx, force = true)
            }
            val receiveWindow = boot?.airShare?.receiveWindow
            if (receiveWindow != null) {
                viewModelScope.launch(Dispatchers.IO) {
                    val bootAirShareQr = resolveAirShareQrEncodingOffMain(receiveWindow)
                    _uiState.update { st ->
                        if (st.airShare.receiveWindow?.qrUri == receiveWindow.qrUri) {
                            st.copy(
                                airShareQrMatrix = bootAirShareQr.first,
                                airShareQrEncodeFailed = bootAirShareQr.second,
                            )
                        } else {
                            st
                        }
                    }
                }
            }
            finishBootTasks(ctx)
            drainPendingDeepLinks()
        }
    }

    fun completeOnboarding(displayName: String, handle: String, bio: String, avatarUri: Uri?, reviewOptIn: Boolean = true) {
        val cleanName = displayName.trim()
        val rawHandle = handle.trim().removePrefix("@").lowercase()
        val cleanHandle = if (rawHandle.isNotEmpty()) "@$rawHandle" else ""
        if (cleanName.isEmpty() || cleanHandle.isEmpty()) return

        viewModelScope.launch {
            accountTransitionMutex.withLock {
                if (_uiState.value.isCreatingProfile || _uiState.value.isRestoring) return@withLock
                val wasAlreadyOnboarded = _uiState.value.isOnboarded
                _uiState.update { it.copy(isCreatingProfile = true, restoreErrorMessage = null) }
                val ctx = getApplication<Application>()
                val encodedAvatar = avatarUri?.let { withContext(Dispatchers.IO) { ImagePickerUtil.encodeAvatar(ctx, it) } }
                val profile = LocalUserProfile(cleanName, cleanHandle, bio.trim(), encodedAvatar?.toDataUrl())
                val snap = withContext(Dispatchers.IO) { PolymorphicKeystore(ctx).probeAndEnsureKeys() }
                val dataDir = File(ctx.filesDir, "mycelium_node").absolutePath
                val createResp = withContext(Dispatchers.IO) {
                    if (!MyceliumNativeBridge.isNativeLoaded) return@withContext null
                    MyceliumNativeBridge.initNode(
                        dataDir = dataDir,
                        handle = "",
                        apiLevel = snap.apiLevel,
                        hasStrongBox = snap.hasStrongBox,
                        isTeeHardwareBacked = snap.isTeeHardwareBacked,
                        udpBindAddr = "[::]:0",
                    )
                    val payload = JSONObject()
                        .put("handle", cleanHandle)
                        .put("displayName", cleanName)
                        .put("bio", bio.trim())
                        .put("reviewOptIn", reviewOptIn)
                        .toString()
                    val resp = MyceliumNativeBridge.dispatchIpc("main-shell", "account_create", payload)
                    if (!resp.optBoolean("ok", false)) return@withContext resp
                    NetworkEndpointMonitor.resetNativeSyncCache()
                    NetworkEndpointMonitor.syncEndpointsToNative(ctx, force = true)
                    if (encodedAvatar != null) {
                        dispatchProfileUpdate(profile, encodedAvatar.base64, encodedAvatar.mime)
                    }
                    resp
                }
                if (createResp == null || !createResp.optBoolean("ok", false)) {
                    _uiState.update {
                        it.copy(
                            isCreatingProfile = false,
                            toastMessage = "Couldn't create account. Check your handle and try again.",
                        )
                    }
                    return@withLock
                }
                resetPerAccountUiAndBleState(ctx, clearPendingDeepLinks = wasAlreadyOnboarded)
                val recoveryCode = extractRecoveryCode(createResp) ?: withContext(Dispatchers.IO) {
                    extractRecoveryCode(MyceliumNativeBridge.dispatchIpc("vault-admin", "profile_recovery_code_get", "{}"))
                        ?: extractRecoveryCode(MyceliumNativeBridge.dispatchIpc("vault-admin", "profile_backup_publish", "{}"))
                }
                val (parsed, status) = withContext(Dispatchers.IO) {
                    fetchInitialStateOffMain() to MyceliumNativeBridge.dispatchIpc("main-shell", "node_lifecycle_status", "{}")
                }
                val resolvedHandle = parsed?.localProfile?.handle?.takeIf { it.isNotBlank() }
                    ?: parsed?.localHandle?.takeIf { it.isNotBlank() }
                    ?: createResp.optString("handle").ifBlank { cleanHandle }
                val resolvedRelay = extractHomeRelayAddr(status)
                MyceliumAppVisibility.localHandle = resolvedHandle
                MyceliumAppVisibility.localDisplayName = cleanName

                _uiState.update { prev ->
                    buildFreshAccountUiState(
                        previous = prev,
                        isOnboarded = recoveryCode == null,
                        pendingOnboardingRecoveryCode = recoveryCode,
                        homeRelayAddr = resolvedRelay.ifBlank { prev.homeRelayAddr },
                        localDisplayName = cleanName,
                        localHandle = resolvedHandle,
                        localBio = bio.trim(),
                        localAvatarBase64 = profile.localAvatarBase64,
                        localBannerBase64 = null,
                        parsed = parsed,
                        pendingDeferredInviteUri = pendingDeferredInviteUri,
                    )
                }
                if (recoveryCode == null) {
                    finishBootTasks(ctx)
                    drainPendingDeepLinks(checkClipboardAfterOnboarding = true)
                }
            }
        }
    }

    fun confirmOnboardingRecoverySaved() {
        _uiState.update { it.copy(pendingOnboardingRecoveryCode = null, isOnboarded = true) }
        finishBootTasks(getApplication()); drainPendingDeepLinks(checkClipboardAfterOnboarding = true)
    }

    fun restoreProfileBackup(
        recoveryCode: String,
        deviceLabel: String = android.os.Build.MODEL ?: "Android",
        customRelay: String = "",
        onComplete: (Boolean) -> Unit = {},
    ) {
        val cleanCode = recoveryCode.trim()
        if (cleanCode.isEmpty()) {
            _uiState.update { it.copy(restoreErrorMessage = "Enter your Recovery Key to continue.") }
            onComplete(false)
            return
        }
        val cleanLabel = deviceLabel.trim().ifBlank { android.os.Build.MODEL ?: "Android" }
        val cleanRelay = customRelay.trim()
        viewModelScope.launch {
            accountTransitionMutex.withLock {
                if (_uiState.value.isCreatingProfile || _uiState.value.isRestoring) {
                    onComplete(false)
                    return@withLock
                }
                val wasAlreadyOnboarded = _uiState.value.isOnboarded
                _uiState.update { it.copy(isRestoring = true, restoreErrorMessage = null) }
                val ctx = getApplication<Application>()
                val snap = withContext(Dispatchers.IO) { PolymorphicKeystore(ctx).probeAndEnsureKeys() }
                val dataDir = File(ctx.filesDir, "mycelium_node").absolutePath
                val resp = withContext(Dispatchers.IO) {
                    if (!MyceliumNativeBridge.isNativeLoaded) return@withContext null
                    val initResp = MyceliumNativeBridge.initNode(
                        dataDir = dataDir,
                        handle = "",
                        apiLevel = snap.apiLevel,
                        hasStrongBox = snap.hasStrongBox,
                        isTeeHardwareBacked = snap.isTeeHardwareBacked,
                        udpBindAddr = "[::]:0",
                    )
                    val cmd = selectRecoveryIpcCommand(initResp)
                    val payload = JSONObject()
                        .put("recoveryCode", cleanCode)
                        .put("deviceLabel", cleanLabel)
                    if (cleanRelay.isNotEmpty()) {
                        payload.put("relayAddrs", JSONArray(listOf(cleanRelay)))
                    }
                    MyceliumNativeBridge.dispatchIpc("vault-admin", cmd, payload.toString())
                }
                if (resp == null || !resp.optBoolean("ok", false)) {
                    val errorMsg = resp?.optString("error")?.trim()?.takeIf { it.isNotEmpty() }
                        ?: "Couldn't restore your account. Please try again."
                    _uiState.update {
                        it.copy(
                            isRestoring = false,
                            restoreErrorMessage = errorMsg,
                        )
                    }
                    onComplete(false)
                    return@withLock
                }
                resetPerAccountUiAndBleState(ctx, clearPendingDeepLinks = wasAlreadyOnboarded)
                val (parsed, status) = withContext(Dispatchers.IO) {
                    NetworkEndpointMonitor.resetNativeSyncCache()
                    NetworkEndpointMonitor.syncEndpointsToNative(ctx, force = true)
                    fetchInitialStateOffMain() to MyceliumNativeBridge.dispatchIpc("main-shell", "node_lifecycle_status", "{}")
                }
                val lp = parsed?.localProfile
                val name = lp?.displayName?.takeIf { it.isNotBlank() } ?: resp.optString("displayName").ifBlank { "You" }
                val handle = lp?.handle?.takeIf { it.isNotBlank() }
                    ?: parsed?.localHandle?.takeIf { it.isNotBlank() }
                    ?: resp.optString("handle").ifBlank { "@you" }
                val resolvedRelay = extractHomeRelayAddr(status)
                val profile = LocalUserProfile(name, handle, lp?.bio.orEmpty(), lp?.avatarDataUrl, lp?.bannerDataUrl)
                MyceliumAppVisibility.localHandle = handle
                MyceliumAppVisibility.localDisplayName = name
                _uiState.update { prev ->
                    buildFreshAccountUiState(
                        previous = prev,
                        isOnboarded = true,
                        homeRelayAddr = resolvedRelay.ifBlank { cleanRelay.ifBlank { prev.homeRelayAddr } },
                        localDisplayName = name,
                        localHandle = handle,
                        localBio = profile.bio,
                        localAvatarBase64 = profile.localAvatarBase64,
                        localBannerBase64 = profile.localBannerBase64,
                        hasBackupDefault = true,
                        backupRevisionDefault = 1,
                        parsed = parsed,
                        pendingDeferredInviteUri = pendingDeferredInviteUri,
                        toastMessage = "Welcome back!",
                    )
                }
                finishBootTasks(ctx)
                drainPendingDeepLinks(checkClipboardAfterOnboarding = true)
                accountScope().launch { refreshFromRust() }
                onComplete(true)
            }
        }
    }

    fun exportAccountBackup(
        passphrase: String,
        onResult: (bytes: ByteArray?, filename: String, error: String?) -> Unit,
    ) {
        if (passphrase.length < 8) {
            onResult(null, "mycelium-backup.mycbak", "Password must be at least 8 characters.")
            return
        }
        viewModelScope.launch {
            val resp = ipcIo(
                "vault-admin",
                "account_backup_export",
                JSONObject().put("passphrase", passphrase),
            )
            if (resp == null || !resp.optBoolean("ok", false)) {
                val err = resp?.optString("error")?.trim()?.takeIf { it.isNotEmpty() }
                    ?: "Couldn't export backup file."
                onResult(null, "mycelium-backup.mycbak", err)
                return@launch
            }
            val b64 = resp.optString("backupBase64", "").trim()
            val filename = resp.optString("filename", "").trim().ifBlank { "mycelium-backup.mycbak" }
            val bytes = withContext(Dispatchers.IO) {
                runCatching { Base64.decode(b64, Base64.DEFAULT) }.getOrNull()
            }
            if (bytes == null || bytes.isEmpty()) {
                onResult(null, filename, "Backup data was empty.")
            } else {
                onResult(bytes, filename, null)
            }
        }
    }

    fun importAccountBackup(
        passphrase: String,
        backupBytes: ByteArray,
        customRelay: String = "",
        onComplete: (ok: Boolean, error: String?) -> Unit = { _, _ -> },
    ) {
        if (passphrase.length < 8) {
            val msg = "Password must be at least 8 characters."
            _uiState.update { it.copy(restoreErrorMessage = msg, toastMessage = msg) }
            onComplete(false, msg)
            return
        }
        if (backupBytes.isEmpty()) {
            val msg = "Selected backup file is empty."
            _uiState.update { it.copy(restoreErrorMessage = msg, toastMessage = msg) }
            onComplete(false, msg)
            return
        }
        val cleanRelay = customRelay.trim()
        viewModelScope.launch {
            accountTransitionMutex.withLock {
                if (_uiState.value.isCreatingProfile || _uiState.value.isRestoring) {
                    onComplete(false, "Account transition already in progress.")
                    return@withLock
                }
                val wasAlreadyOnboarded = _uiState.value.isOnboarded
                _uiState.update { it.copy(isRestoring = true, restoreErrorMessage = null) }
                val ctx = getApplication<Application>()
                val snap = withContext(Dispatchers.IO) { PolymorphicKeystore(ctx).probeAndEnsureKeys() }
                val dataDir = File(ctx.filesDir, "mycelium_node").absolutePath
                val resp = withContext(Dispatchers.IO) {
                    if (!MyceliumNativeBridge.isNativeLoaded) return@withContext null
                    MyceliumNativeBridge.initNode(
                        dataDir = dataDir,
                        handle = "",
                        apiLevel = snap.apiLevel,
                        hasStrongBox = snap.hasStrongBox,
                        isTeeHardwareBacked = snap.isTeeHardwareBacked,
                        udpBindAddr = "[::]:0",
                    )
                    val b64 = Base64.encodeToString(backupBytes, Base64.NO_WRAP)
                    val payload = JSONObject()
                        .put("passphrase", passphrase)
                        .put("backupBase64", b64)
                    if (cleanRelay.isNotEmpty()) {
                        payload.put("relayAddrs", JSONArray(listOf(cleanRelay)))
                    }
                    MyceliumNativeBridge.dispatchIpc("vault-admin", "account_backup_import", payload.toString())
                }
                if (resp == null || !resp.optBoolean("ok", false)) {
                    val errorMsg = resp?.optString("error")?.trim()?.takeIf { it.isNotEmpty() }
                        ?: "Couldn't import backup file. Check your password and try again."
                    _uiState.update {
                        it.copy(
                            isRestoring = false,
                            restoreErrorMessage = errorMsg,
                            toastMessage = errorMsg,
                        )
                    }
                    onComplete(false, errorMsg)
                    return@withLock
                }
                resetPerAccountUiAndBleState(ctx, clearPendingDeepLinks = wasAlreadyOnboarded)
                val parsed = withContext(Dispatchers.IO) {
                    NetworkEndpointMonitor.resetNativeSyncCache()
                    NetworkEndpointMonitor.syncEndpointsToNative(ctx, force = true)
                    fetchInitialStateOffMain()
                }
                val lp = parsed?.localProfile
                val name = lp?.displayName?.takeIf { it.isNotBlank() }
                    ?: resp.optString("displayName").trim().ifBlank { "You" }
                val handle = lp?.handle?.takeIf { it.isNotBlank() }
                    ?: parsed?.localHandle?.takeIf { it.isNotBlank() }
                    ?: resp.optString("handle").trim().ifBlank { "@you" }
                val resolvedRelay = lp?.relayAddrs?.firstOrNull { it.isNotBlank() }
                    ?: parsed?.relayAddrs?.firstOrNull { it.isNotBlank() }
                    ?: cleanRelay
                MyceliumAppVisibility.localHandle = handle
                MyceliumAppVisibility.localDisplayName = name
                _uiState.update { prev ->
                    buildFreshAccountUiState(
                        previous = prev,
                        isOnboarded = true,
                        homeRelayAddr = resolvedRelay.ifBlank { prev.homeRelayAddr },
                        localDisplayName = name,
                        localHandle = handle,
                        localBio = lp?.bio.orEmpty(),
                        localAvatarBase64 = lp?.avatarDataUrl,
                        localBannerBase64 = lp?.bannerDataUrl,
                        hasBackupDefault = true,
                        backupRevisionDefault = 1,
                        parsed = parsed,
                        pendingDeferredInviteUri = pendingDeferredInviteUri,
                        toastMessage = "Backup imported!",
                    )
                }
                finishBootTasks(ctx)
                drainPendingDeepLinks(checkClipboardAfterOnboarding = true)
                accountScope().launch { refreshFromRust(urgent = true) }
                onComplete(true, null)
            }
        }
    }

    fun revokeLinkedDevice(deviceId: String) {
        val cleanId = deviceId.trim()
        if (cleanId.isEmpty()) return
        viewModelScope.launch {
            val resp = ipcIo("vault-admin", "device_revoke", JSONObject().put("deviceId", cleanId))
            if (resp != null && resp.optBoolean("ok", false)) {
                _uiState.update { it.copy(toastMessage = "Device removed") }
                refreshFromRust()
            } else {
                _uiState.update { it.copy(toastMessage = "Couldn't remove device.") }
            }
        }
    }

    fun clearRestoreError() = _uiState.update { it.copy(restoreErrorMessage = null) }

    fun updateLocalProfile(displayName: String, bio: String) {
        val cleanName = displayName.trim().ifEmpty { return }; val cleanBio = bio.trim()
        val cur = _uiState.value
        val profile = LocalUserProfile(cleanName, cur.localHandle.ifBlank { "@you" }, cleanBio, cur.localAvatarBase64, cur.localBannerBase64)
        MyceliumAppVisibility.localDisplayName = cleanName
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        _uiState.update { st ->
            applyOptimisticLocalProfileUpdate(st, displayName = cleanName, bio = cleanBio)
        }
        viewModelScope.launch {
            val ok = withContext(Dispatchers.IO) { dispatchProfileUpdate(profile) }
            _uiState.update { st ->
                applyOptimisticLocalProfileUpdate(st, displayName = cleanName, bio = cleanBio)
                    .copy(toastMessage = if (ok) "Profile updated!" else "Couldn't save profile.")
            }
            refreshFromRust(urgent = true)
        }
    }

    fun uploadAvatarImage(uri: Uri) = uploadProfileMedia(uri, isAvatar = true)
    fun uploadBannerImage(uri: Uri) = uploadProfileMedia(uri, isAvatar = false)

    private fun uploadProfileMedia(uri: Uri, isAvatar: Boolean) {
        viewModelScope.launch {
            val ctx = getApplication<Application>()
            val enc = withContext(Dispatchers.IO) {
                if (isAvatar) ImagePickerUtil.encodeAvatar(ctx, uri) else ImagePickerUtil.encodeBanner(ctx, uri)
            } ?: run {
                _uiState.update { it.copy(toastMessage = "Couldn't read that photo. Please choose a different image.") }
                return@launch
            }
            val cur = _uiState.value
            val draftProfile = LocalUserProfile(
                cur.localDisplayName.ifBlank { "You" },
                cur.localHandle.ifBlank { "@you" },
                cur.localBio,
                if (isAvatar) enc.toDataUrl() else cur.localAvatarBase64,
                if (isAvatar) cur.localBannerBase64 else enc.toDataUrl(),
            )
            val (ok, finalProfile) = withContext(Dispatchers.IO) {
                val resp = if (isAvatar) dispatchProfileUpdateResp(draftProfile, rawAvatarBase64 = enc.base64, avatarMime = enc.mime)
                else dispatchProfileUpdateResp(draftProfile, rawBannerBase64 = enc.base64, bannerMime = enc.mime)
                val succeeded = resp != null && resp.optBoolean("ok", false)
                val profObj = resp?.optJSONObject("profile")
                val resolvedAvatar = profObj?.optString("avatarDataUrl")?.takeIf { it.isNotBlank() } ?: draftProfile.localAvatarBase64
                val resolvedBanner = profObj?.optString("bannerDataUrl")?.takeIf { it.isNotBlank() } ?: draftProfile.localBannerBase64
                val merged = draftProfile.copy(localAvatarBase64 = resolvedAvatar, localBannerBase64 = resolvedBanner)
                succeeded to merged
            }
            if (ok) {
                advanceRefreshFloor(refreshGeneration.incrementAndGet())
                _uiState.update { st ->
                    applyOptimisticLocalProfileUpdate(
                        st,
                        avatarDataUrl = finalProfile.localAvatarBase64,
                        bannerDataUrl = finalProfile.localBannerBase64,
                    ).copy(
                        toastMessage = if (isAvatar) "Profile photo updated!" else "Cover photo updated!",
                    )
                }
                refreshFromRust(urgent = true)
            } else {
                _uiState.update { it.copy(toastMessage = "Couldn't update photo.") }
            }
        }
    }

    fun openRecoveryCodeViewer() {
        _uiState.update { it.copy(isLoadingRecoveryCode = true) }
        viewModelScope.launch {
            val code = withContext(Dispatchers.IO) {
                if (!MyceliumNativeBridge.isNativeLoaded) return@withContext null
                extractRecoveryCode(MyceliumNativeBridge.dispatchIpc("vault-admin", "profile_recovery_code_get", "{}"))
                    ?: extractRecoveryCode(MyceliumNativeBridge.dispatchIpc("vault-admin", "profile_backup_publish", "{}"))
            }
            _uiState.update { it.copy(isLoadingRecoveryCode = false, recoveryCodeDialogCode = code, toastMessage = if (code == null) "Recovery key is available on your Android device." else null) }
        }
    }

    fun dismissRecoveryCodeDialog() = _uiState.update { it.copy(recoveryCodeDialogCode = null) }
    fun notifyRecoveryCodeCopied() = _uiState.update { it.copy(toastMessage = "Recovery key copied") }

    fun selectTab(tab: MyceliumTab) {
        searchJob?.cancel()
        val prev = _uiState.value
        val nextStack = prev.navStack.selectTab(tab)
        draftConversation.value = (nextStack.current as? NavRoute.ChatThread)?.draftConversation
        if (prev.navStack.current is NavRoute.ChatThread && nextStack.current !is NavRoute.ChatThread) {
            visibleUpToByConversation.value = "" to null
        }
        pruneThreadCache(nextStack)
        _uiState.update {
            val synced = it.withNavStack(nextStack)
            if (tab == MyceliumTab.FRIENDS) {
                synced.copy(resetFriendsSubTabEpoch = it.resetFriendsSubTabEpoch + 1L)
            } else {
                synced
            }
        }
    }

    fun navigateBack() {
        searchJob?.cancel()
        val prev = _uiState.value
        val nextStack = prev.navStack.pop()
        if (nextStack == prev.navStack) return
        val prevRoute = prev.navStack.current
        val nextRoute = nextStack.current
        if (prevRoute is NavRoute.ChatThread && nextRoute !is NavRoute.ChatThread) {
            visibleUpToByConversation.value = "" to null
        }
        draftConversation.value = (nextRoute as? NavRoute.ChatThread)?.draftConversation
        pruneThreadCache(nextStack)
        _uiState.update { cur ->
            val updated = cur.withNavStack(nextStack)
            if (nextRoute is NavRoute.PostThread && updated.activeThreadTree == null) {
                updated.copy(activeThreadTree = resolveCachedOrPlaceholderTree(updated, nextRoute.postId))
            } else {
                updated
            }
        }
        if (nextRoute is NavRoute.ChatThread) {
            visibleUpToByConversation.value = nextRoute.conversationId to null
            MyceliumNotificationCenter.clearConversationNotification(getApplication(), nextRoute.conversationId)
        }
        if (nextRoute is NavRoute.PostThread) {
            viewModelScope.launch { loadThreadTree(nextRoute.postId) }
        }
    }

    fun openFriendProfile(profileId: String) {
        val st = _uiState.value
        val cleanId = profileId.trim()
        if (cleanId.isBlank()) return
        val isSelf = cleanId == LOCAL_PROFILE_ID ||
            (st.localPeerId.isNotBlank() && cleanId.equals(st.localPeerId, ignoreCase = true)) ||
            (st.localRootId.isNotBlank() && cleanId.equals(st.localRootId, ignoreCase = true))
        if (isSelf) {
            draftConversation.value = null
            _uiState.update { it.withNavStack(it.navStack.push(NavRoute.UserProfile(LOCAL_PROFILE_ID))) }
            return
        }
        val existing = st.profiles.find { p ->
            p.id.equals(cleanId, ignoreCase = true) || (p.rootId.isNotBlank() && p.rootId.equals(cleanId, ignoreCase = true))
        }
        val targetId = existing?.id ?: cleanId
        draftConversation.value = null
        _uiState.update { it.withNavStack(it.navStack.push(NavRoute.UserProfile(targetId))) }
    }

    fun navigateBackFromFriendProfile() = navigateBack()

    fun showToast(message: String) {
        if (message.isBlank()) return
        _uiState.update { it.copy(toastMessage = message) }
    }

    fun setAppearanceMode(mode: AppearanceMode) {
        runCatching { getApplication<Application>().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().putString(AppearanceMode.PREF_KEY, mode.name).apply() }
        _uiState.update { it.copy(appearanceMode = mode) }
    }

    fun updatePrivacySettings(readReceiptsEnabled: Boolean) {
        val prev = _uiState.value.privacySettings
        _uiState.update {
            it.copy(
                privacySettings = PrivacySettings(
                    deliveryReceiptsEnabled = true,
                    readReceiptsEnabled = readReceiptsEnabled,
                ),
            )
        }
        viewModelScope.launch {
            val resp = ipcIo(
                "main-shell",
                "privacy_settings_update",
                JSONObject()
                    .put("deliveryReceiptsEnabled", true)
                    .put("readReceiptsEnabled", readReceiptsEnabled),
            )
            if (resp != null && resp.optBoolean("ok", false)) {
                val ps = resp.optJSONObject("privacySettings")
                if (ps != null) {
                    _uiState.update {
                        it.copy(
                            privacySettings = PrivacySettings(
                                deliveryReceiptsEnabled = true,
                                readReceiptsEnabled = ps.optBoolean("readReceiptsEnabled", readReceiptsEnabled),
                            ),
                        )
                    }
                }
                refreshFromRust(urgent = true)
            } else {
                _uiState.update { it.copy(privacySettings = prev, toastMessage = "Couldn't update privacy settings.") }
            }
        }
    }

    fun updateEmojiPreferences(sex: String, skinToneIndex: Int) {
        val cleanSex = when (sex.lowercase()) {
            "male", "female", "neither" -> sex.lowercase()
            else -> "neither"
        }
        val cleanTone = skinToneIndex.coerceIn(0, 5)
        val prev = _uiState.value.emojiPreferences
        _uiState.update { st ->
            val hand = st.emojiPreferences.skinToneOptions.getOrElse(cleanTone) {
                EMOJI_SKIN_TONE_OPTIONS.getOrElse(cleanTone) { "🖐️" }
            }
            st.copy(
                emojiPreferences = st.emojiPreferences.copy(
                    sex = cleanSex,
                    skinToneIndex = cleanTone,
                    skinToneHand = hand,
                ),
            )
        }
        viewModelScope.launch {
            val raw = withContext(Dispatchers.IO) {
                if (!MyceliumNativeBridge.isNativeLoaded) null
                else fetchRawIpc(
                    "main-shell",
                    "emoji_preferences_update",
                    JSONObject().put("sex", cleanSex).put("skinToneIndex", cleanTone),
                )
            }
            if (raw != null) {
                val parsed = withContext(Dispatchers.Default) { parseEmojiPreferencesUpdateJson(raw) }
                if (parsed != null) {
                    _uiState.update { st ->
                        st.copy(
                            emojiPreferences = parsed.preferences,
                            emojiCatalog = if (parsed.categories.isNotEmpty()) parsed.categories else emptyList(),
                            emojiCatalogVariantSlot = if (parsed.categories.isNotEmpty()) parsed.preferences.variantSlot else -1,
                        )
                    }
                } else {
                    _uiState.update { it.copy(emojiPreferences = prev) }
                }
            } else {
                _uiState.update { it.copy(emojiPreferences = prev) }
            }
            refreshFromRust()
        }
    }

    fun ensureEmojiCatalogLoaded() {
        val st = _uiState.value
        if (st.emojiCatalog.isNotEmpty() && st.emojiCatalogVariantSlot == st.emojiPreferences.variantSlot) return
        if (!MyceliumNativeBridge.isNativeLoaded) return
        viewModelScope.launch {
            val raw = withContext(Dispatchers.IO) {
                fetchRawIpc("main-shell", "emoji_catalog", JSONObject().put("query", ""))
            } ?: return@launch
            val parsed = withContext(Dispatchers.Default) { parseEmojiCatalogJson(raw) } ?: return@launch
            _uiState.update { cur ->
                cur.copy(
                    emojiPreferences = parsed.preferences,
                    emojiCatalog = parsed.categories,
                    emojiCatalogVariantSlot = parsed.preferences.variantSlot,
                )
            }
        }
    }

    suspend fun queryEmojiCatalog(query: String): List<EmojiCategoryDto>? {
        if (!MyceliumNativeBridge.isNativeLoaded) return null
        val raw = withContext(Dispatchers.IO) {
            fetchRawIpc("main-shell", "emoji_catalog", JSONObject().put("query", query))
        } ?: return null
        return withContext(Dispatchers.Default) { parseEmojiCatalogJson(raw)?.categories }
    }

    fun openFromNotificationIntent(
        tabName: String?,
        conversationId: String?,
        postId: String? = null,
        profileId: String? = null,
        eventId: String? = null,
        openIntro: Boolean = false,
        openGroups: Boolean = false,
        openAirShare: Boolean = false,
        openCommunityReview: Boolean = false,
    ) {
        val st = _uiState.value
        if (st.isCheckingOnboarding || !st.isOnboarded) {
            pendingNotificationDeepLink = PendingNotificationDeepLink(
                tabName = tabName,
                conversationId = conversationId,
                postId = postId,
                profileId = profileId,
                eventId = eventId,
                openIntro = openIntro,
                openGroups = openGroups,
                openAirShare = openAirShare,
                openCommunityReview = openCommunityReview,
            )
            return
        }
        if (openAirShare) {
            openQrDialog(initialTab = 1)
            return
        }
        if (openCommunityReview) {
            openCommunityReviewSheet()
            return
        }
        val ctx = getApplication<Application>()
        val nextStack = NavBackStack.openDeepLink(
            tabName = tabName,
            conversationId = conversationId,
            postId = postId,
            profileId = profileId,
            eventId = eventId,
            openIntro = openIntro,
        )
        draftConversation.value = null
        visibleUpToByConversation.value = "" to null
        bleManager.setHighPowerDiscovery(false)
        pruneThreadCache(nextStack)
        _uiState.update { cur ->
            val next = cur.withNavStack(nextStack).copy(
                modalDismissEpoch = cur.modalDismissEpoch + 1L,
                expandIntroductionsEpoch = if (openIntro) cur.expandIntroductionsEpoch + 1L else cur.expandIntroductionsEpoch,
                openGroupsEpoch = if (openGroups) cur.openGroupsEpoch + 1L else cur.openGroupsEpoch,
                qrDialogOpen = false,
                connectBannerMessage = null,
                recoveryCodeDialogCode = null,
            )
            val dest = nextStack.current
            if (dest is NavRoute.PostThread) {
                next.copy(activeThreadTree = resolveCachedOrPlaceholderTree(next, dest.postId))
            } else {
                next
            }
        }
        val dest = nextStack.current
        if (dest is NavRoute.ChatThread) {
            visibleUpToByConversation.value = dest.conversationId to null
            MyceliumNotificationCenter.clearConversationNotification(ctx, dest.conversationId)
        } else if (dest is NavRoute.PostThread) {
            viewModelScope.launch { loadThreadTree(dest.postId) }
        }
        viewModelScope.launch { if (MyceliumNativeBridge.isNativeLoaded && _uiState.value.isOnboarded) refreshFromRust() }
    }

    fun toggleSearch() {
        searchJob?.cancel()
        if (_uiState.value.navStack.current is NavRoute.Search) {
            navigateBack()
        } else {
            draftConversation.value = null
            _uiState.update { it.withNavStack(it.navStack.push(NavRoute.Search)) }
        }
    }

    fun updateSearchQuery(query: String) {
        searchJob?.cancel()
        _uiState.update { it.copy(searchQuery = query) }
        val trimmed = query.trim()
        if (trimmed.isEmpty()) { _uiState.update { it.copy(searchResults = SearchSnapshot()) }; return }
        searchJob = viewModelScope.launch {
            delay(100L)
            val parsed = withContext(Dispatchers.IO) {
                fetchRawIpc("main-shell", "feed_search", JSONObject().put("query", trimmed))?.let(::parseSearchSnapshotJson)
            } ?: return@launch
            _uiState.update { st -> if (st.searchQuery.trim() == trimmed) st.copy(searchResults = parsed) else st }
        }
    }

    fun openFriendFromSearch(profileId: String) {
        searchJob?.cancel()
        openFriendProfile(profileId)
    }

    fun openConversationFromSearch(conversationId: String) {
        searchJob?.cancel()
        openConversationThread(conversationId)
    }

    fun openEventsFromSearch(eventId: String? = null) {
        searchJob?.cancel()
        draftConversation.value = null
        val cleanId = eventId?.trim()?.takeIf { it.isNotBlank() }
        if (cleanId != null) {
            _uiState.update { it.withNavStack(it.navStack.push(NavRoute.EventFocus(cleanId))) }
        } else {
            selectTab(MyceliumTab.EVENTS)
        }
    }

    fun clearFocusedEvent() {
        _uiState.update { cur ->
            if (cur.focusedEventId != null) cur.copy(focusedEventId = null) else cur
        }
    }
    fun selectFeedFilter(filter: FeedFilter) = _uiState.update { it.copy(feedFilter = filter) }

    fun toggleRevealMutedPost(postId: String) = _uiState.update { st ->
        val next = st.expandedMutedPostIds.toMutableSet(); if (!next.add(postId)) next.remove(postId); st.copy(expandedMutedPostIds = next)
    }

    fun publishPost(
        body: String,
        ringCode: String = VisibilityRingSpec.DEFAULT.code,
        mediaUri: Uri? = null,
        quotedPost: FeedPost? = null,
        targetGroupId: String? = null,
        isLocal: Boolean = false,
        pseudonymous: Boolean = _uiState.value.localDefaultPseudonymous,
    ) {
        val clean = body.trim(); if (clean.isEmpty() && mediaUri == null && quotedPost == null) return
        viewModelScope.launch {
            val ready = prepareMediaOrToast(mediaUri, allowAnyFile = false) ?: return@launch
            val payload = JSONObject().put("body", clean)
            if (ready.uri != null) {
                payload.put("mediaUri", ready.uri).put("mediaMime", ready.mime)
                if (!ready.filename.isNullOrBlank()) payload.put("mediaFilename", ready.filename)
            }
            val cmd = if (isLocal) {
                payload.put("pseudonymous", pseudonymous)
                "local_post_publish"
            } else {
                payload.put("ring", ringCode)
                if (!targetGroupId.isNullOrBlank()) payload.put("groupId", targetGroupId)
                if (quotedPost != null) payload.put("repostOfId", quotedPost.canonicalPostId())
                "feed_publish"
            }
            val resp = ipcIo("main-shell", cmd, payload)
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update { it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't share post." } ?: "Couldn't share post.") }
                return@launch
            }
            _uiState.update {
                it.copy(
                    toastMessage = when {
                        isLocal -> "Shared to Local!"
                        quotedPost != null -> "Quote posted!"
                        else -> "Post shared!"
                    },
                )
            }
            refreshFromRust(urgent = true)
        }
    }

    fun updateLocalBoardPrefs(optedIn: Boolean? = null, defaultPseudonymous: Boolean? = null) {
        val prevOpted = _uiState.value.localBoardOptedIn
        val prevDefaultPseudo = _uiState.value.localDefaultPseudonymous
        val nextOpted = optedIn ?: prevOpted
        val nextPseudo = defaultPseudonymous ?: prevDefaultPseudo
        _uiState.update { st ->
            st.copy(
                localBoardOptedIn = nextOpted,
                localDefaultPseudonymous = nextPseudo,
                feedFilter = if (!nextOpted && st.feedFilter == FeedFilter.LOCAL) FeedFilter.FOLLOWING else st.feedFilter,
            )
        }
        viewModelScope.launch {
            val payload = JSONObject()
            if (optedIn != null) payload.put("localBoardOptedIn", optedIn)
            if (defaultPseudonymous != null) payload.put("localDefaultPseudonymous", defaultPseudonymous)
            val resp = ipcIo("main-shell", "local_board_prefs_update", payload)
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update {
                    it.copy(
                        localBoardOptedIn = prevOpted,
                        localDefaultPseudonymous = prevDefaultPseudo,
                        toastMessage = resp?.optString("error")?.ifBlank { "Couldn't update Local settings." } ?: "Couldn't update Local settings.",
                    )
                }
                return@launch
            }
            refreshFromRust(urgent = true)
        }
    }

    fun blockAndPurgeLocalActor(postId: String? = null, principalId: String? = null) {
        val cleanPost = postId?.trim()?.takeIf { it.isNotEmpty() }
        val cleanPrincipal = principalId?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanPost == null && cleanPrincipal == null) return
        val payload = JSONObject()
        if (cleanPrincipal != null) payload.put("principalId", cleanPrincipal)
        if (cleanPost != null) payload.put("postId", cleanPost)
        launchMutationIpc(
            cmd = "local_actor_block_purge",
            payload = payload,
            successToast = "Blocked & hidden",
            errorToast = "Couldn't block neighbor.",
        )
    }

    fun editFeedPost(postId: String, newBody: String) {
        val clean = newBody.trim()
        val cleanId = postId.trim()
        if (clean.isEmpty() || cleanId.isBlank()) return
        val wallTargetPeerId = resolveWallNoteTargetPeerId(_uiState.value, cleanId)
        if (wallTargetPeerId != null) {
            editWallPost(cleanId, wallTargetPeerId, clean)
            return
        }
        launchMutationIpc(
            cmd = "feed_edit",
            payload = JSONObject().put("postId", cleanId).put("body", clean),
            successToast = "Post updated",
            errorToast = "Couldn't edit post.",
        )
    }

    fun deleteFeedPost(postId: String) {
        val cleanId = postId.trim()
        if (cleanId.isBlank()) return
        val wallTargetPeerId = resolveWallNoteTargetPeerId(_uiState.value, cleanId)
        if (wallTargetPeerId != null) {
            deleteWallPost(cleanId, wallTargetPeerId)
            return
        }
        launchMutationIpc(
            cmd = "feed_delete",
            payload = JSONObject().put("postId", cleanId),
            successToast = "Post deleted",
            errorToast = "Couldn't delete post.",
            onSuccess = { popDeletedPostThread(cleanId) },
        )
    }

    private fun popDeletedPostThread(postId: String) {
        threadCacheByPostId.remove(postId)
        _uiState.update { st ->
            val nextStack = st.navStack.popAllMatching { it is NavRoute.PostThread && it.postId == postId }
            pruneThreadCache(nextStack)
            val updated = st.withNavStack(nextStack)
            val nextDest = updated.navStack.current
            if (nextDest is NavRoute.PostThread && updated.activeThreadTree == null) {
                updated.copy(activeThreadTree = resolveCachedOrPlaceholderTree(updated, nextDest.postId))
            } else {
                updated
            }
        }
        val nextDest = _uiState.value.navStack.current
        if (nextDest is NavRoute.PostThread) {
            viewModelScope.launch { loadThreadTree(nextDest.postId) }
        }
    }

    fun toggleLike(postId: String) {
        val cleanId = postId.trim()
        if (cleanId.isEmpty()) return
        val st = _uiState.value
        val matchedPost = st.posts.find { it.id == cleanId }
        val targetId = matchedPost?.canonicalPostId() ?: cleanId
        val wasLiked = matchedPost?.isLikedByMe
            ?: st.posts.find { it.id == targetId }?.isLikedByMe
            ?: st.localWallNotes.find { it.id == targetId }?.isLikedByMe
            ?: st.profiles.firstNotNullOfOrNull { p -> p.wallPosts.find { it.id == targetId } }?.isLikedByMe
            ?: st.activeThreadTree?.focal?.takeIf { it.id == targetId }?.isLikedByMe
            ?: st.activeThreadTree?.ancestors?.find { it.id == targetId }?.isLikedByMe
            ?: st.activeThreadTree?.replies?.find { it.post.id == targetId }?.post?.isLikedByMe
            ?: false
        val shouldLike = !wasLiked
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        _uiState.update { cur -> applyOptimisticPostLike(cur, targetId, shouldLike) }
        threadCacheByPostId[targetId]?.let { cached ->
            applyOptimisticPostLike(MyceliumUiState(activeThreadTree = cached), targetId, shouldLike)
                .activeThreadTree?.let { threadCacheByPostId[targetId] = it }
        }
        launchRefreshIpc(
            cmd = "feed_react",
            payload = JSONObject().put("postId", targetId).put("emoji", "❤️").put("added", shouldLike),
            onError = {
                _uiState.update { cur -> applyOptimisticPostLike(cur, targetId, wasLiked) }
                threadCacheByPostId[targetId]?.let { cached ->
                    applyOptimisticPostLike(MyceliumUiState(activeThreadTree = cached), targetId, wasLiked)
                        .activeThreadTree?.let { threadCacheByPostId[targetId] = it }
                }
            },
        )
    }

    fun repostPost(post: FeedPost) {
        if (post.isRepostedByMe) { unrepostPost(post); return }
        val targetId = post.canonicalPostId()
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        _uiState.update { cur -> applyOptimisticPostRepost(cur, targetId, reposted = true) }
        threadCacheByPostId[targetId]?.let { cached ->
            applyOptimisticPostRepost(MyceliumUiState(activeThreadTree = cached), targetId, reposted = true)
                .activeThreadTree?.let { threadCacheByPostId[targetId] = it }
        }
        launchRefreshIpc(
            cmd = "feed_repost",
            payload = JSONObject().put("postId", targetId),
            toast = "Reposted",
            onError = {
                _uiState.update { cur -> applyOptimisticPostRepost(cur, targetId, reposted = false) }
                threadCacheByPostId[targetId]?.let { cached ->
                    applyOptimisticPostRepost(MyceliumUiState(activeThreadTree = cached), targetId, reposted = false)
                        .activeThreadTree?.let { threadCacheByPostId[targetId] = it }
                }
            },
        )
    }

    fun unrepostPost(post: FeedPost) {
        val targetId = post.canonicalPostId()
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        _uiState.update { cur -> applyOptimisticPostRepost(cur, targetId, reposted = false) }
        threadCacheByPostId[targetId]?.let { cached ->
            applyOptimisticPostRepost(MyceliumUiState(activeThreadTree = cached), targetId, reposted = false)
                .activeThreadTree?.let { threadCacheByPostId[targetId] = it }
        }
        launchRefreshIpc(
            cmd = "feed_unrepost",
            payload = JSONObject().put("postId", targetId),
            toast = "Removed repost",
            onError = {
                _uiState.update { cur -> applyOptimisticPostRepost(cur, targetId, reposted = true) }
                threadCacheByPostId[targetId]?.let { cached ->
                    applyOptimisticPostRepost(MyceliumUiState(activeThreadTree = cached), targetId, reposted = true)
                        .activeThreadTree?.let { threadCacheByPostId[targetId] = it }
                }
            },
        )
    }

    fun openPostThread(post: FeedPost) {
        draftConversation.value = null
        val id = post.canonicalPostId()
        val nextTree = threadCacheByPostId[id]?.takeIf { it.focal != null }
            ?: ThreadTreeSnapshot(id, post.rootPostId ?: id, focal = post)
        threadCacheByPostId[id] = nextTree
        _uiState.update { cur ->
            val nextStack = cur.navStack.push(NavRoute.PostThread(id))
            pruneThreadCache(nextStack)
            cur.withNavStack(nextStack).copy(activeThreadTree = nextTree)
        }
        viewModelScope.launch { loadThreadTree(id) }
    }

    fun openPostThreadById(postId: String) {
        draftConversation.value = null
        val cleanId = postId.trim()
        if (cleanId.isBlank()) return
        val nextTree = resolveCachedOrPlaceholderTree(_uiState.value, cleanId)
        if (nextTree != null) {
            threadCacheByPostId.putIfAbsent(cleanId, nextTree)
        }
        _uiState.update { cur ->
            val nextStack = cur.navStack.push(NavRoute.PostThread(cleanId))
            pruneThreadCache(nextStack)
            cur.withNavStack(nextStack).copy(activeThreadTree = nextTree)
        }
        viewModelScope.launch { loadThreadTree(cleanId) }
    }

    fun closePostThread() = navigateBack()

    fun publishComment(postId: String, body: String, mediaUri: Uri? = null, rootPostIdOverride: String? = null) {
        val clean = body.trim(); if (clean.isEmpty() && mediaUri == null) return
        viewModelScope.launch {
            val ready = prepareMediaOrToast(mediaUri, allowAnyFile = false) ?: return@launch
            val payload = JSONObject().put("postId", postId).put("parentPostId", postId).put("rootPostId", rootPostIdOverride?.takeIf { it.isNotBlank() } ?: postId).put("body", clean)
            if (ready.uri != null) {
                payload.put("mediaUri", ready.uri).put("mediaMime", ready.mime)
                if (!ready.filename.isNullOrBlank()) payload.put("mediaFilename", ready.filename)
            }
            val resp = ipcIo("main-shell", "feed_comment", payload)
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update { it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't post reply." } ?: "Couldn't post reply.") }
                return@launch
            }
            refreshFromRust(urgent = true)
        }
    }

    fun sharePostToConversation(post: FeedPost, conv: ConversationSummary, note: String) {
        val payload = JSONObject().put("channel", conv.id).put("body", note.trim()).put("sharedPostId", post.canonicalPostId())
        if (conv.participantHandles.isNotEmpty()) payload.put("participantHandles", JSONArray(conv.participantHandles))
        if (conv.title.isNotBlank()) payload.put("title", conv.title)
        if (!conv.eventId.isNullOrBlank()) payload.put("eventId", conv.eventId)
        if (!conv.groupId.isNullOrBlank()) payload.put("groupId", conv.groupId)
        launchRefreshIpc("chat_send", payload, toast = "Sent to ${conv.title}")
    }

    fun copyPostDeepLink(context: Context, post: FeedPost) {
        viewModelScope.launch {
            val uri = mintPostUri(post.canonicalPostId())
            context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("Mycelium Post Link", uri))
            _uiState.update { it.copy(toastMessage = "Link copied") }
        }
    }

    fun sharePostExternally(context: Context, post: FeedPost) {
        viewModelScope.launch {
            val uri = mintPostUri(post.canonicalPostId())
            val caption = buildString { if (post.effectiveBody.isNotBlank()) append(post.effectiveBody).append("\n\n"); append(uri) }
            val imgBytes = withContext(Dispatchers.IO) { decodeBase64MediaBytes(post.effectiveMediaDataUrl) }
            val contentUri = if (imgBytes != null && imgBytes.isNotEmpty()) withContext(Dispatchers.IO) {
                runCatching {
                    val dir = File(context.cacheDir, "shared_posts").apply { mkdirs() }
                    val file = File(dir, "${post.id.replace(Regex("[^A-Za-z0-9_-]"), "_").take(24).ifBlank { "post" }}.webp").apply { writeBytes(imgBytes) }
                    FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
                }.getOrNull()
            } else null
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = if (contentUri != null) "image/webp" else "text/plain"
                if (contentUri != null) { putExtra(Intent.EXTRA_STREAM, contentUri); addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION) }
                putExtra(Intent.EXTRA_TEXT, caption)
            }
            runCatching { context.startActivity(Intent.createChooser(intent, "Share Post")) }
        }
    }

    fun handleIncomingPostLink(uri: String) {
        val clean = uri.trim(); if (!clean.startsWith("myc://post/v1/")) return
        val st = _uiState.value
        if (st.isCheckingOnboarding || !st.isOnboarded) { pendingPostUri = clean; return }
        bleManager.setHighPowerDiscovery(false)
        _uiState.update { cur ->
            cur.copy(
                modalDismissEpoch = cur.modalDismissEpoch + 1L,
                qrDialogOpen = false,
                connectBannerMessage = null,
                recoveryCodeDialogCode = null,
            )
        }
        viewModelScope.launch {
            val post = ipcIo("main-shell", "post_link_open", JSONObject().put("uri", clean))
                ?.optJSONObject("post")?.toString()?.let(PureJson::parseObject)?.let(::parseFeedPostMap)
            if (post != null) {
                openPostThread(post)
            } else _uiState.update { it.copy(toastMessage = "Couldn't open shared post link.") }
        }
    }

    fun openUserProfile(
        peerId: String? = null,
        handle: String? = null,
        displayName: String? = null,
        avatarDataUrl: String? = null,
        rootId: String? = null,
        shortTag: String? = null,
        avatarColorHex: Long? = null,
    ) {
        var navigated = false
        _uiState.update { cur ->
            val next = resolveOpenUserProfileState(
                st = cur,
                peerId = peerId,
                handle = handle,
                displayName = displayName,
                avatarDataUrl = avatarDataUrl,
                rootId = rootId,
                shortTag = shortTag,
                avatarColorHex = avatarColorHex,
            )
            if (next != null) {
                navigated = true
                next
            } else {
                cur
            }
        }
        if (navigated) {
            draftConversation.value = null
        }
    }

    fun openAuthorProfile(post: FeedPost) {
        if (post.isFromMe) {
            openUserProfile(peerId = LOCAL_PROFILE_ID)
            return
        }
        val effectiveRootId = if (post.isPureRepost && post.quotedPost != null && post.quotedPost.rootId.isNotBlank()) {
            post.quotedPost.rootId
        } else {
            post.rootId
        }
        openUserProfile(
            peerId = post.effectiveAuthorPeerId.takeIf { it.isNotBlank() },
            handle = post.effectiveAuthorHandle.takeIf { it.isNotBlank() },
            displayName = post.effectiveAuthorName.takeIf { it.isNotBlank() },
            avatarDataUrl = post.effectiveAuthorAvatarUrl,
            rootId = effectiveRootId.takeIf { it.isNotBlank() },
            shortTag = post.effectiveShortTag.takeIf { it.isNotBlank() },
            avatarColorHex = if (post.isPureRepost && post.quotedPost != null) post.quotedPost.avatarColorHex else post.avatarColorHex,
        )
    }

    fun followPublicAuthor(profile: FriendProfile) = launchRefreshIpc(
        "author_follow",
        JSONObject().put("rootId", profile.rootId.ifBlank { profile.id }).put("peerId", profile.id).put("handle", profile.handle).put("displayName", profile.displayName),
        toast = "Following ${profile.displayName}",
    )

    fun unfollowPublicAuthor(profile: FriendProfile) = launchRefreshIpc(
        "author_unfollow",
        JSONObject().put("rootId", profile.rootId.ifBlank { profile.id }).put("peerId", profile.id).put("handle", profile.handle),
        toast = "Unfollowed ${profile.displayName}",
    )

    fun toggleMuteAccount(
        rootId: String = "",
        handle: String = "",
        peerId: String = "",
        explicitlyMute: Boolean? = null,
    ) {
        val cleanHandle = handle.trim()
        val cleanPeer = peerId.trim()
        val normHandle = normalizeBaseHandleLookup(cleanHandle)
        val st = _uiState.value
        val matchedProfile = st.profiles.firstOrNull { p ->
            (rootId.isNotBlank() && (p.rootId.equals(rootId.trim(), ignoreCase = true) || p.id.equals(rootId.trim(), ignoreCase = true))) ||
                (cleanPeer.isNotBlank() && (p.id.equals(cleanPeer, ignoreCase = true) || p.rootId.equals(cleanPeer, ignoreCase = true))) ||
                (normHandle.isNotBlank() && normalizeBaseHandleLookup(p.handle) == normHandle)
        }
        val resolvedRoot = rootId.trim().ifBlank { matchedProfile?.rootId?.trim().orEmpty() }
        val resolvedHandle = cleanHandle.ifBlank { matchedProfile?.handle?.trim().orEmpty() }
        val resolvedPeer = cleanPeer.ifBlank { matchedProfile?.id?.trim().orEmpty() }
        if (resolvedRoot.isEmpty() && resolvedHandle.isEmpty() && resolvedPeer.isEmpty()) return

        val cmd = when (explicitlyMute) {
            true -> "account_mute"
            false -> "account_unmute"
            null -> "account_mute_toggle"
        }
        viewModelScope.launch {
            val payload = JSONObject()
            if (resolvedRoot.isNotEmpty()) payload.put("rootId", resolvedRoot)
            if (resolvedHandle.isNotEmpty()) payload.put("handle", resolvedHandle)
            if (resolvedPeer.isNotEmpty()) payload.put("peerId", resolvedPeer)
            val resp = ipcIo("main-shell", cmd, payload)
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update { it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't update mute setting." } ?: "Couldn't update mute setting.") }
                return@launch
            }
            val muted = resp?.optBoolean("muted", explicitlyMute ?: true) ?: (explicitlyMute ?: true)
            val label = matchedProfile?.displayName?.takeIf { it.isNotBlank() }
                ?: resolvedHandle.ifBlank { if (resolvedRoot.isNotEmpty()) "account" else resolvedPeer }
            _uiState.update { it.copy(toastMessage = if (muted) "Muted $label" else "Unmuted $label") }
            refreshFromRust(urgent = true)
        }
    }

    fun toggleMuteHandle(handle: String, rootId: String = "", peerId: String = "") {
        toggleMuteAccount(rootId = rootId, handle = handle, peerId = peerId, explicitlyMute = null)
    }

    fun blockAccount(
        rootId: String = "",
        handle: String = "",
        peerId: String = "",
        displayName: String = "",
    ) {
        val cleanHandle = handle.trim()
        val cleanPeer = peerId.trim()
        val normHandle = normalizeBaseHandleLookup(cleanHandle)
        val st = _uiState.value
        val matchedProfile = st.profiles.firstOrNull { p ->
            (rootId.isNotBlank() && (p.rootId.equals(rootId.trim(), ignoreCase = true) || p.id.equals(rootId.trim(), ignoreCase = true))) ||
                (cleanPeer.isNotBlank() && (p.id.equals(cleanPeer, ignoreCase = true) || p.rootId.equals(cleanPeer, ignoreCase = true))) ||
                (normHandle.isNotBlank() && normalizeBaseHandleLookup(p.handle) == normHandle)
        }
        val resolvedRoot = rootId.trim().ifBlank { matchedProfile?.rootId?.trim().orEmpty().ifBlank { cleanPeer } }
        val resolvedHandle = cleanHandle.ifBlank { matchedProfile?.handle?.trim().orEmpty() }
        if (resolvedRoot.isEmpty() && resolvedHandle.isEmpty()) return

        viewModelScope.launch {
            val payload = JSONObject()
                .put("rootId", resolvedRoot)
                .put("handle", resolvedHandle)
            val resp = ipcIo("main-shell", "account_block", payload)
            if (resp == null || !resp.optBoolean("ok", false)) {
                val errMsg = resp?.optString("error")?.trim()?.ifBlank { "Couldn't block this account right now." }
                    ?: "Couldn't block this account right now."
                _uiState.update { it.copy(toastMessage = errMsg) }
                return@launch
            }
            val label = displayName.trim().ifBlank {
                matchedProfile?.displayName?.takeIf { it.isNotBlank() }
                    ?: resolvedHandle.ifBlank { "account" }
            }
            _uiState.update { cur ->
                val nextStack = cur.navStack.popAllMatching { route ->
                    when (route) {
                        is NavRoute.UserProfile -> {
                            (resolvedRoot.isNotEmpty() && route.peerId.equals(resolvedRoot, ignoreCase = true)) ||
                                (cleanPeer.isNotEmpty() && route.peerId.equals(cleanPeer, ignoreCase = true)) ||
                                (matchedProfile != null && route.peerId.equals(matchedProfile.id, ignoreCase = true))
                        }
                        is NavRoute.ChatThread -> {
                            val conv = (cur.conversations + cur.archivedConversations).find { it.id == route.conversationId }
                                ?: route.draftConversation
                            conv?.kind == "dm" && (
                                (resolvedRoot.isNotEmpty() && (conv.partnerRootId.equals(resolvedRoot, ignoreCase = true) || conv.partnerPeerId.equals(resolvedRoot, ignoreCase = true))) ||
                                    (cleanPeer.isNotEmpty() && conv.partnerPeerId.equals(cleanPeer, ignoreCase = true))
                                )
                        }
                        else -> false
                    }
                }
                pruneThreadCache(nextStack)
                cur.withNavStack(nextStack).copy(toastMessage = "Blocked $label")
            }
            refreshFromRust(urgent = true)
        }
    }

    fun unblockAccount(rootId: String, displayLabel: String = "") {
        val cleanRoot = rootId.trim()
        if (cleanRoot.isEmpty()) return
        viewModelScope.launch {
            val resp = ipcIo("main-shell", "account_unblock", JSONObject().put("rootId", cleanRoot))
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update {
                    it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't unblock account." } ?: "Couldn't unblock account.")
                }
                return@launch
            }
            val toast = if (displayLabel.isNotBlank()) "Unblocked ${displayLabel.trim()}" else "Account unblocked"
            _uiState.update { it.copy(toastMessage = toast) }
            refreshFromRust(urgent = true)
        }
    }

    fun addContextNote(postId: String, body: String, sourceUrl: String = "") {
        val cleanPostId = postId.trim()
        val cleanBody = body.trim()
        val cleanUrl = sourceUrl.trim()
        if (cleanPostId.isEmpty() || cleanBody.isEmpty()) return
        viewModelScope.launch {
            val payload = JSONObject()
                .put("postId", cleanPostId)
                .put("body", cleanBody)
                .put("sourceUrl", cleanUrl)
            val resp = ipcIo("main-shell", "context_note_add", payload)
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update {
                    it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't publish context note." } ?: "Couldn't publish context note.")
                }
                return@launch
            }
            _uiState.update { it.copy(toastMessage = "Context note published") }
            refreshFromRust(urgent = true)
        }
    }

    fun rateContextNote(noteId: String, postId: String, rating: String) {
        val cleanNoteId = noteId.trim()
        val cleanPostId = postId.trim()
        val cleanRating = rating.trim().lowercase()
        if (cleanNoteId.isEmpty() || cleanPostId.isEmpty()) return
        if (cleanRating != "helpful" && cleanRating != "somewhat" && cleanRating != "not_helpful") return

        val prevPosts = _uiState.value.posts
        val prevThread = _uiState.value.activeThreadTree
        val prevCached = threadCacheByPostId[cleanPostId]
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        _uiState.update { st -> applyOptimisticContextNoteRating(st, cleanPostId, cleanNoteId, cleanRating) }
        threadCacheByPostId[cleanPostId]?.let { cached ->
            applyOptimisticContextNoteRating(MyceliumUiState(activeThreadTree = cached), cleanPostId, cleanNoteId, cleanRating)
                .activeThreadTree?.let { threadCacheByPostId[cleanPostId] = it }
        }

        viewModelScope.launch {
            val payload = JSONObject()
                .put("noteId", cleanNoteId)
                .put("postId", cleanPostId)
                .put("rating", cleanRating)
            val resp = ipcIo("main-shell", "context_note_rate", payload)
            if (resp == null || !resp.optBoolean("ok", false)) {
                if (prevCached != null) threadCacheByPostId[cleanPostId] = prevCached
                _uiState.update {
                    it.copy(
                        posts = prevPosts,
                        activeThreadTree = prevThread,
                        toastMessage = resp?.optString("error")?.ifBlank { "Couldn't record rating." } ?: "Couldn't record rating.",
                    )
                }
                return@launch
            }
            refreshFromRust(urgent = true)
        }
    }

    fun submitContentReport(
        targetKind: String,
        entityId: String,
        actorRootId: String,
        channelId: String = "",
        category: String,
    ) {
        val cleanKind = targetKind.trim().lowercase()
        val cleanEntity = entityId.trim()
        val cleanCategory = category.trim().lowercase()
        if (cleanKind.isEmpty() || cleanEntity.isEmpty() || cleanCategory.isEmpty()) return
        val resolvedActorRoot = actorRootId.trim().ifBlank {
            if (cleanKind == "account") cleanEntity else ""
        }
        viewModelScope.launch {
            val payload = JSONObject()
                .put("targetKind", cleanKind)
                .put("entityId", cleanEntity)
                .put("actorRootId", resolvedActorRoot)
                .put("channelId", channelId.trim())
                .put("category", cleanCategory)
            val resp = ipcIo("main-shell", "content_report_submit", payload)
            val isSelfHarm = cleanCategory == "self_harm" || (resp?.optBoolean("crisisSupport", false) == true)
            if ((resp == null || !resp.optBoolean("ok", false)) && !isSelfHarm) {
                _uiState.update {
                    it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't submit report." } ?: "Couldn't submit report.")
                }
                return@launch
            }
            if (isSelfHarm) {
                _uiState.update { it.copy(crisisSupportVisible = true) }
            } else {
                _uiState.update { it.copy(toastMessage = "Report submitted") }
            }
            refreshFromRust(urgent = true)
        }
    }

    fun dismissCrisisSupport() {
        _uiState.update { it.copy(crisisSupportVisible = false) }
    }

    fun setReviewOptIn(enabled: Boolean) {
        val prev = _uiState.value.reviewOptedIn
        _uiState.update { it.copy(reviewOptedIn = enabled) }
        viewModelScope.launch {
            val resp = ipcIo("main-shell", "review_opt_in_set", JSONObject().put("enabled", enabled))
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update {
                    it.copy(
                        reviewOptedIn = prev,
                        toastMessage = resp?.optString("error")?.ifBlank { "Couldn't update review preference." } ?: "Couldn't update review preference.",
                    )
                }
                return@launch
            }
            refreshTribunalInbox()
            refreshFromRust(urgent = true)
        }
    }

    fun openCommunityReviewSheet() {
        _uiState.update { it.copy(communityReviewSheetOpen = true) }
        refreshTribunalInbox()
    }

    fun closeCommunityReviewSheet() {
        _uiState.update { it.copy(communityReviewSheetOpen = false) }
    }

    fun refreshTribunalInbox() {
        if (!MyceliumNativeBridge.isNativeLoaded) return
        _uiState.update { it.copy(isLoadingTribunalInbox = true) }
        viewModelScope.launch {
            val raw = withContext(Dispatchers.IO) {
                fetchRawIpc("main-shell", "tribunal_inbox_list", JSONObject())
            }
            val parsed = raw?.let(::parseTribunalInboxJson)
            if (parsed == null) {
                _uiState.update { it.copy(isLoadingTribunalInbox = false) }
                return@launch
            }
            _uiState.update { cur ->
                val mergedBallots = parsed.pendingBallots.map { incoming ->
                    val prevBallot = cur.tribunalInbox.pendingBallots.firstOrNull { it.caseId == incoming.caseId }
                    if (prevBallot != null && prevBallot.phase1Locked && prevBallot.myPhase1Choice == "indict" && !incoming.phase1Locked) {
                        incoming.copy(
                            phase1Locked = true,
                            myPhase1Choice = "indict",
                            priorSummary = incoming.priorSummary ?: prevBallot.priorSummary,
                        )
                    } else if (incoming.phase1Locked && incoming.myPhase1Choice == "indict" && incoming.priorSummary == null && prevBallot?.priorSummary != null) {
                        incoming.copy(priorSummary = prevBallot.priorSummary)
                    } else {
                        incoming
                    }
                }
                cur.copy(
                    isLoadingTribunalInbox = false,
                    reviewOptedIn = parsed.reviewOptedIn,
                    tribunalInbox = parsed.copy(pendingBallots = mergedBallots),
                )
            }
        }
    }

    fun commitTribunalPhase1(caseId: String, choice: String) {
        val cleanCase = caseId.trim()
        val cleanChoice = choice.trim().lowercase()
        if (cleanCase.isEmpty() || cleanChoice !in setOf("indict", "exonerate", "abstain")) return
        if (!inFlightTribunalCaseIds.add(cleanCase)) return
        _uiState.update { it.copy(busyTribunalCaseIds = inFlightTribunalCaseIds.toSet()) }
        accountScope().launch {
            try {
                val payload = JSONObject()
                    .put("caseId", cleanCase)
                    .put("phase", 1)
                    .put("choice", cleanChoice)
                val raw = withContext(Dispatchers.IO) {
                    fetchRawIpc("main-shell", "tribunal_vote_commit", payload)
                }
                if (raw == null) return@launch
                val parsed = parseTribunalVoteCommitJson(raw, submittedChoice = cleanChoice)
                if (parsed == null || !parsed.ok) {
                    _uiState.update {
                        it.copy(toastMessage = parsed?.error?.ifBlank { "Couldn't submit review." } ?: "Couldn't submit review.")
                    }
                    return@launch
                }
                if (cleanChoice == "indict" && parsed.phase1Locked) {
                    _uiState.update { cur ->
                        val nextBallots = cur.tribunalInbox.pendingBallots.map { b ->
                            if (b.caseId == cleanCase) {
                                b.copy(
                                    phase1Locked = true,
                                    myPhase1Choice = "indict",
                                    priorSummary = parsed.priorSummary ?: b.priorSummary ?: TribunalPriorSummary(confirmedCount = 0),
                                )
                            } else b
                        }
                        cur.copy(tribunalInbox = cur.tribunalInbox.copy(pendingBallots = nextBallots))
                    }
                } else {
                    _uiState.update { cur ->
                        val nextBallots = cur.tribunalInbox.pendingBallots.map { b ->
                            if (b.caseId == cleanCase) {
                                b.copy(
                                    phase1Locked = true,
                                    myPhase1Choice = cleanChoice,
                                    phase2Submitted = true,
                                    priorSummary = null,
                                )
                            } else b
                        }
                        cur.copy(
                            tribunalInbox = cur.tribunalInbox.copy(pendingBallots = nextBallots),
                            toastMessage = "Review recorded",
                        )
                    }
                    refreshTribunalInbox()
                    refreshFromRust(urgent = true)
                }
            } finally {
                inFlightTribunalCaseIds.remove(cleanCase)
                _uiState.update { it.copy(busyTribunalCaseIds = inFlightTribunalCaseIds.toSet()) }
            }
        }
    }

    fun commitTribunalPhase2(
        caseId: String,
        minDurationHours: Int,
        maxDurationHours: Int,
        isPermanent: Boolean,
        reachTier: Int,
    ) {
        val cleanCase = caseId.trim()
        if (cleanCase.isEmpty()) return
        val ballot = _uiState.value.tribunalInbox.pendingBallots.firstOrNull { it.caseId == cleanCase }
        if (ballot != null && (!ballot.phase1Locked || ballot.myPhase1Choice != "indict")) return
        if (!inFlightTribunalCaseIds.add(cleanCase)) return
        _uiState.update { it.copy(busyTribunalCaseIds = inFlightTribunalCaseIds.toSet()) }
        val safeMin = minDurationHours.coerceAtLeast(1)
        val safeMax = maxOf(safeMin, maxDurationHours)
        val safeTier = reachTier.coerceIn(1, 3)

        accountScope().launch {
            try {
                val payload = JSONObject()
                    .put("caseId", cleanCase)
                    .put("phase", 2)
                    .put("minDurationHours", safeMin)
                    .put("maxDurationHours", safeMax)
                    .put("isPermanent", isPermanent)
                    .put("reachTier", safeTier)
                val resp = ipcIo("main-shell", "tribunal_vote_commit", payload)
                if (resp == null || !resp.optBoolean("ok", false)) {
                    _uiState.update {
                        it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't submit decision." } ?: "Couldn't submit decision.")
                    }
                    return@launch
                }
                _uiState.update { cur ->
                    val nextBallots = cur.tribunalInbox.pendingBallots.map { b ->
                        if (b.caseId == cleanCase) {
                            b.copy(
                                phase2Submitted = true,
                                myMinDurationHours = safeMin,
                                myMaxDurationHours = safeMax,
                                myIsPermanent = isPermanent,
                                myReachTier = safeTier,
                            )
                        } else b
                    }
                    cur.copy(
                        tribunalInbox = cur.tribunalInbox.copy(pendingBallots = nextBallots),
                        toastMessage = "Decision submitted",
                    )
                }
                refreshTribunalInbox()
                refreshFromRust(urgent = true)
            } finally {
                inFlightTribunalCaseIds.remove(cleanCase)
                _uiState.update { it.copy(busyTribunalCaseIds = inFlightTribunalCaseIds.toSet()) }
            }
        }
    }

    fun openConversationThread(conversationId: String) {
        draftConversation.value = null
        visibleUpToByConversation.value = conversationId to null
        _uiState.update { it.withNavStack(it.navStack.push(NavRoute.ChatThread(conversationId))) }
        MyceliumNotificationCenter.clearConversationNotification(getApplication(), conversationId)
    }

    fun closeConversationThread() = navigateBack()

    fun togglePinConversation(conversationId: String) {
        val cid = conversationId.trim().ifEmpty { return }
        val prevConvs = _uiState.value.conversations
        val nowUnixS = (System.currentTimeMillis() + _uiState.value.meshClockOffsetMs) / 1000L
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        _uiState.update { st ->
            st.copy(conversations = applyOptimisticConversationPinToggle(st.conversations, cid, nowUnixS))
        }
        launchRefreshIpc(
            cmd = "conversation_pin_toggle",
            payload = JSONObject().put("conversationId", cid),
            onError = {
                _uiState.update { st -> st.copy(conversations = prevConvs) }
            },
        )
    }

    fun toggleArchiveConversation(conversationId: String) {
        val cid = conversationId.trim().ifEmpty { return }
        val prevConvs = _uiState.value.conversations
        val prevArchived = _uiState.value.archivedConversations
        val nowUnixS = (System.currentTimeMillis() + _uiState.value.meshClockOffsetMs) / 1000L
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        _uiState.update { st ->
            val activeHit = st.conversations.find { it.id == cid }
            if (activeHit != null) {
                st.copy(
                    conversations = st.conversations.filterNot { it.id == cid },
                    archivedConversations = listOf(activeHit.copy(isArchived = true, isPinned = false, pinnedUnixS = null, archivedUnixS = nowUnixS)) + st.archivedConversations,
                )
            } else {
                val archHit = st.archivedConversations.find { it.id == cid }
                if (archHit != null) {
                    st.copy(
                        conversations = sortConversationsByPinAndActivity(listOf(archHit.copy(isArchived = false, archivedUnixS = null)) + st.conversations),
                        archivedConversations = st.archivedConversations.filterNot { it.id == cid },
                    )
                } else {
                    st
                }
            }
        }
        viewModelScope.launch {
            val resp = ipcIo("main-shell", "conversation_archive_toggle", JSONObject().put("conversationId", cid))
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update {
                    it.copy(
                        conversations = prevConvs,
                        archivedConversations = prevArchived,
                        toastMessage = resp?.optString("error")?.ifBlank { "Couldn't update archive status." } ?: "Couldn't update archive status.",
                    )
                }
                return@launch
            }
            val archived = resp?.optBoolean("isArchived", prevConvs.any { it.id == cid }) ?: prevConvs.any { it.id == cid }
            _uiState.update { it.copy(toastMessage = if (archived) "Conversation archived" else "Conversation unarchived") }
            refreshFromRust(urgent = true)
        }
    }

    fun deleteConversation(conversationId: String) {
        val cid = conversationId.trim().ifEmpty { return }
        viewModelScope.launch {
            val resp = ipcIo("main-shell", "conversation_delete", JSONObject().put("conversationId", cid))
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update { it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't delete conversation." } ?: "Couldn't delete conversation.") }
                return@launch
            }
            if (draftConversation.value?.id == cid) draftConversation.value = null
            _uiState.update { st ->
                val nextStack = st.navStack.popAllMatching { it is NavRoute.ChatThread && it.conversationId == cid }
                if (st.navStack.current is NavRoute.ChatThread && nextStack.current !is NavRoute.ChatThread) {
                    visibleUpToByConversation.value = "" to null
                }
                pruneThreadCache(nextStack)
                st.withNavStack(nextStack).copy(toastMessage = "Conversation deleted")
            }
            refreshFromRust()
        }
    }

    private fun hexColorString(colorLong: Long): String =
        "#" + (colorLong and 0xFFFFFFL).toString(16).uppercase().padStart(6, '0')

    private fun localConversationParticipant(st: MyceliumUiState): ConversationParticipant = ConversationParticipant(
        peerId = st.localPeerId,
        rootId = st.localRootId,
        handle = st.localHandle,
        shortTag = st.localShortTag,
        displayName = st.localDisplayName.ifBlank { st.localHandle.removePrefix("@").ifBlank { "You" } },
        avatarDataUrl = st.localAvatarBase64,
        avatarColorHex = hexColorString(st.localAvatarColorHex),
        isOnline = true,
        isMe = true,
    )

    private fun friendToParticipant(friend: FriendProfile): ConversationParticipant = ConversationParticipant(
        peerId = friend.id,
        rootId = friend.rootId,
        handle = friend.handle,
        shortTag = friend.shortTag,
        displayName = friend.displayName.ifBlank { friend.handle.removePrefix("@").ifBlank { "Friend" } },
        avatarDataUrl = friend.avatarDataUrl,
        avatarColorHex = hexColorString(friend.avatarColorHex),
        isOnline = friend.isOnline && friend.isFollowing,
        isMe = false,
    )

    fun openMessageWithFriend(friend: FriendProfile) {
        val st = _uiState.value
        val allConvs = st.conversations + st.archivedConversations
        val normalizedFriendHandle = friend.handle.trim().removePrefix("@")
        val existing = allConvs.find { conv ->
            conv.kind == "dm" && (
                (friend.dmChannelId.isNotBlank() && conv.id == friend.dmChannelId) ||
                    (friend.rootId.isNotBlank() && (
                        conv.partnerRootId == friend.rootId ||
                            conv.partnerPeerId == friend.rootId ||
                            friend.rootId in conv.participantPeerIds
                        )) ||
                    conv.partnerPeerId == friend.id ||
                    friend.id in conv.participantPeerIds ||
                    ((friend.rootId.isBlank() || conv.partnerRootId.isNullOrBlank()) &&
                        normalizedFriendHandle.isNotBlank() &&
                        !conv.partnerHandle.isNullOrBlank() &&
                        conv.partnerHandle.trim().removePrefix("@").equals(normalizedFriendHandle, ignoreCase = true))
                )
        }
        if (existing != null) { draftConversation.value = null; openConversationThread(existing.id); return }
        val participants = buildList {
            if (st.localPeerId.isNotBlank() || st.localHandle.isNotBlank()) add(localConversationParticipant(st))
            add(friendToParticipant(friend))
        }
        val draft = ConversationSummary(
            id = friend.dmChannelId.ifBlank { "draft:dm:${friend.rootId.ifBlank { friend.id }}" },
            kind = "dm",
            title = friend.displayName,
            subtitle = friend.handle,
            avatarDataUrl = friend.avatarDataUrl,
            isOnline = friend.isOnline && friend.isFollowing,
            partnerPeerId = friend.id,
            partnerRootId = friend.rootId.takeIf { it.isNotBlank() },
            partnerHandle = friend.handle,
            shortTag = friend.shortTag,
            participantHandles = participants.mapNotNull { it.handle.takeIf(String::isNotBlank) },
            participantPeerIds = participants.mapNotNull { it.peerId.takeIf(String::isNotBlank) },
            participants = participants,
            avatarColorHex = friend.avatarColorHex,
        )
        draftConversation.value = draft
        _uiState.update { it.withNavStack(it.navStack.push(NavRoute.ChatThread(draft.id, draft))) }
    }

    fun startOrSelectConversation(friends: List<FriendProfile>, groupTitle: String?) {
        if (friends.isEmpty()) return
        if (friends.size == 1) { openMessageWithFriend(friends.first()); return }
        val st = _uiState.value
        val title = groupTitle?.trim()?.takeIf { it.isNotEmpty() } ?: friends.joinToString(", ") { it.displayName.substringBefore(" ") }
        val seenPeerIds = LinkedHashSet<String>()
        val participants = ArrayList<ConversationParticipant>()
        if (st.localPeerId.isNotBlank() || st.localHandle.isNotBlank()) {
            val me = localConversationParticipant(st)
            if (me.peerId.isNotBlank()) seenPeerIds.add(me.peerId)
            participants.add(me)
        }
        for (f in friends) {
            if (f.id.isNotBlank() && !seenPeerIds.add(f.id)) continue
            participants.add(friendToParticipant(f))
        }
        val peerIds = participants.mapNotNull { it.peerId.takeIf(String::isNotBlank) }
        val handles = participants.mapNotNull { it.handle.takeIf(String::isNotBlank) }
        val sortedIdsKey = peerIds.sorted().joinToString("-")
        val draft = ConversationSummary(
            id = "draft:grp:$sortedIdsKey",
            kind = "group",
            title = title,
            participantHandles = handles,
            participantPeerIds = peerIds,
            participants = participants,
        )
        draftConversation.value = draft
        _uiState.update { it.withNavStack(it.navStack.push(NavRoute.ChatThread(draft.id, draft))) }
    }

    fun openEventChat(event: GatheringEvent) {
        if (!event.isEventChatMember) {
            _uiState.update { it.copy(toastMessage = "RSVP Going or Maybe to join Event Chat.") }
            return
        }
        val st = _uiState.value
        val explicitConvId = event.conversationId?.trim().orEmpty()
        val allConvs = st.conversations + st.archivedConversations
        val existing = allConvs.find {
            (explicitConvId.isNotBlank() && it.id == explicitConvId) || it.eventId == event.eventId
        }
        if (existing != null) { draftConversation.value = null; openConversationThread(existing.id); return }
        val convId = explicitConvId.ifBlank { "draft:evt:${event.eventId}" }
        fun attendeeToParticipant(a: EventAttendee): ConversationParticipant = ConversationParticipant(
            peerId = a.peerId,
            rootId = a.rootId,
            handle = a.handle,
            shortTag = a.shortTag,
            displayName = a.displayName,
            avatarDataUrl = a.avatarDataUrl,
            avatarColorHex = a.avatarColorHex,
            isOnline = a.isOnline,
            isMe = a.isMe,
        )
        val goingParts = event.goingAttendees.map(::attendeeToParticipant)
        val chatParts = (event.goingAttendees + event.maybeAttendees)
            .distinctBy { it.peerId.ifBlank { it.rootId.ifBlank { it.handle } } }
            .map(::attendeeToParticipant)
        val draft = ConversationSummary(
            id = convId,
            kind = "event",
            title = event.title,
            eventId = event.eventId,
            participantHandles = chatParts.mapNotNull { it.handle.takeIf(String::isNotBlank) }.ifEmpty {
                (event.goingHandles + event.maybeHandles + listOfNotNull(event.hostHandle.takeIf { it.isNotBlank() })).distinct()
            },
            participantPeerIds = chatParts.mapNotNull { it.peerId.takeIf(String::isNotBlank) },
            participants = chatParts,
            goingAttendees = goingParts,
        )
        draftConversation.value = draft
        _uiState.update { it.withNavStack(it.navStack.push(NavRoute.ChatThread(draft.id, draft))) }
    }

    fun openEventFromChat(eventId: String) {
        val cleanId = eventId.trim()
        if (cleanId.isBlank()) return
        draftConversation.value = null
        _uiState.update { it.withNavStack(it.navStack.push(NavRoute.EventFocus(cleanId))) }
    }
    fun setReplyingTo(message: ChatMessage?) = _uiState.update { it.copy(replyingToMessage = message) }

    fun consumeFailedChatDraft(conversationId: String) {
        val cleanId = conversationId.trim()
        if (cleanId.isEmpty()) return
        _uiState.update { cur ->
            if (cleanId !in cur.failedChatDraftsByChannel) cur
            else cur.copy(failedChatDraftsByChannel = cur.failedChatDraftsByChannel - cleanId)
        }
    }

    fun sendChatMessage(body: String, mediaUri: Uri? = null) {
        val clean = body.trim(); if (clean.isEmpty() && mediaUri == null) return
        val st = _uiState.value; val channelId = st.activeThreadId ?: return
        val conv = (st.conversations + st.archivedConversations).find { it.id == channelId }
            ?: draftConversation.value?.takeIf { it.id == channelId }
            ?: (st.navStack.current as? NavRoute.ChatThread)?.draftConversation?.takeIf { it.id == channelId }
        val replyTarget = st.replyingToMessage
        val optimisticId = "opt-${System.nanoTime()}"
        val localMediaUriStr = mediaUri?.toString()
        val localFilename = mediaUri?.let { sanitizeFilename(it.lastPathSegment) ?: "Attachment" }
        val localMimeGuess = mediaUri?.let { uri ->
            runCatching { getApplication<Application>().contentResolver.getType(uri) }.getOrNull()
        }
        val localMediaKind = if (mediaUri != null) {
            when {
                ImagePickerUtil.isVideoMimeOrExtension(localMimeGuess, localFilename) -> "video"
                ImagePickerUtil.isImageMimeOrExtension(localMimeGuess, localFilename) -> "image"
                else -> "file"
            }
        } else null
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        _uiState.update { cur ->
            insertOptimisticChatSendState(
                cur = cur,
                channelId = channelId,
                optimisticId = optimisticId,
                body = clean,
                replyTarget = replyTarget,
                localMediaUri = localMediaUriStr,
                localMediaMime = localMimeGuess,
                localMediaFilename = localFilename,
                localMediaKind = localMediaKind,
            )
        }
        accountScope().launch {
            val failedDraft = FailedChatDraft(
                conversationId = channelId,
                body = clean,
                mediaUriString = localMediaUriStr,
                seq = failedDraftSeq.incrementAndGet(),
            )
            val ready = prepareMediaOrToast(mediaUri, allowAnyFile = true) ?: run {
                _uiState.update { cur ->
                    rollbackOptimisticChatSendState(cur, optimisticId, failedDraft = failedDraft)
                }
                return@launch
            }
            val isDraftChannel = channelId.startsWith("draft:")
            val payload = JSONObject().put("body", clean)
            if (!isDraftChannel) payload.put("channel", channelId)
            if (ready.uri != null) {
                payload.put("mediaUri", ready.uri).put("mediaMime", ready.mime)
                if (!ready.filename.isNullOrBlank()) payload.put("mediaFilename", ready.filename)
            }
            if (replyTarget != null && replyTarget.id.isNotBlank()) payload.put("replyToId", replyTarget.id)
            conv?.let {
                val effKind = it.channelKind.ifBlank { it.kind }
                if (effKind == "dm") {
                    val partner = it.partnerPeerId?.takeIf(String::isNotBlank) ?: it.partnerRootId?.takeIf(String::isNotBlank)
                    if (partner != null) payload.put("recipientPeerId", partner)
                }
                if (it.participantHandles.isNotEmpty()) payload.put("participantHandles", JSONArray(it.participantHandles))
                if (it.participantPeerIds.isNotEmpty()) payload.put("participantPeerIds", JSONArray(it.participantPeerIds))
                if (effKind != "dm" && it.title.isNotBlank()) payload.put("title", it.title)
                if (!it.eventId.isNullOrBlank()) payload.put("eventId", it.eventId)
                if (!it.groupId.isNullOrBlank()) payload.put("groupId", it.groupId)
            }
            val resp = ipcIo("main-shell", "chat_send", payload)
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update { cur ->
                    rollbackOptimisticChatSendState(
                        cur,
                        optimisticId,
                        errorToast = resp?.optString("error")?.ifBlank { "Couldn't send message." } ?: "Couldn't send message.",
                        failedDraft = failedDraft,
                    )
                }
                return@launch
            }
            val canon = resp?.optString("conversationId")?.takeIf { it.isNotBlank() }
                ?: resp?.optJSONObject("conversation")?.optString("id")?.takeIf { it.isNotBlank() }
                ?: resp?.optJSONObject("message")?.optString("channel")?.takeIf { it.isNotBlank() } ?: channelId
            val activeDraft = draftConversation.value?.takeIf { it.id == channelId } ?: conv?.takeIf { channelId.startsWith("draft:") }
            if (draftConversation.value?.id == channelId) draftConversation.value = null
            advanceRefreshFloor(refreshGeneration.incrementAndGet())
            _uiState.update { cur ->
                migrateOptimisticChatSendState(
                    cur = cur,
                    oldChannelId = channelId,
                    canonicalChannelId = canon,
                    optimisticId = optimisticId,
                    draftConv = activeDraft,
                )
            }
            refreshFromRust(urgent = true)
        }
    }

    fun reactToChatMessage(messageId: String, emoji: String) {
        val cleanId = messageId.trim()
        val cleanEmoji = emoji.trim()
        if (cleanId.isEmpty() || cleanEmoji.isEmpty()) return
        val target = _uiState.value.chatMessages.find { it.id == cleanId }
        val shouldAdd = !(target?.myReactions?.contains(cleanEmoji) ?: false)
        // Advance the refresh generation floor so any in-flight pre-tap snapshot cannot clobber
        // this optimistic reaction (especially in grp:/evt: chats while ratchet IPC executes).
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        _uiState.update { st ->
            st.copy(chatMessages = applyOptimisticChatReaction(st.chatMessages, cleanId, cleanEmoji, shouldAdd))
        }
        viewModelScope.launch {
            val resp = ipcIo(
                "main-shell",
                "chat_react",
                JSONObject()
                    .put("messageId", cleanId)
                    .put("emoji", cleanEmoji)
                    .put("added", shouldAdd),
            )
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update { st ->
                    st.copy(
                        chatMessages = applyOptimisticChatReaction(st.chatMessages, cleanId, cleanEmoji, !shouldAdd),
                        toastMessage = resp?.optString("error")?.ifBlank { "Couldn't complete action." } ?: "Couldn't complete action.",
                    )
                }
                return@launch
            }
            val reactionsObj = resp.optJSONObject("reactions")
            val myReactsArr = resp.optJSONArray("myReactions")
            if (reactionsObj != null && myReactsArr != null) {
                val parsedReactions = LinkedHashMap<String, Int>()
                val keys = reactionsObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val v = reactionsObj.optInt(k, 0)
                    if (k.isNotBlank() && v > 0) parsedReactions[k] = v
                }
                val parsedMine = ArrayList<String>(myReactsArr.length())
                for (i in 0 until myReactsArr.length()) {
                    val e = myReactsArr.optString(i)
                    if (e.isNotBlank()) parsedMine.add(e)
                }
                advanceRefreshFloor(refreshGeneration.incrementAndGet())
                _uiState.update { st ->
                    st.copy(
                        chatMessages = applyAuthoritativeChatReaction(
                            st.chatMessages,
                            cleanId,
                            parsedReactions,
                            parsedMine,
                        ),
                    )
                }
            }
            refreshFromRust(urgent = true)
        }
    }

    fun editChatMessage(conversationId: String, messageId: String, newBody: String) {
        val clean = newBody.trim()
        if (clean.isEmpty() || conversationId.isBlank() || messageId.isBlank()) return
        if (!canLocallyEditChatMessage(_uiState.value.chatMessages, conversationId, messageId)) return
        launchMutationIpc(
            cmd = "chat_edit",
            payload = JSONObject()
                .put("conversationId", conversationId)
                .put("messageId", messageId)
                .put("body", clean),
            successToast = null,
            errorToast = "Couldn't edit message.",
        )
    }

    fun deleteChatMessage(conversationId: String, messageId: String) {
        if (conversationId.isBlank() || messageId.isBlank()) return
        if (!canLocallyDeleteChatMessage(_uiState.value.chatMessages, conversationId, messageId)) return
        launchMutationIpc(
            cmd = "chat_delete",
            payload = JSONObject()
                .put("conversationId", conversationId)
                .put("messageId", messageId),
            successToast = null,
            errorToast = "Couldn't delete message.",
        )
    }

    fun rsvpToEvent(eventId: String, status: String) {
        val cleanId = eventId.trim()
        val cleanStatus = status.trim()
        if (cleanId.isEmpty() || cleanStatus.isEmpty()) return
        val priorStatus = _uiState.value.events.find { it.eventId == cleanId }?.myRsvp
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        _uiState.update { st ->
            st.copy(events = applyOptimisticRsvp(st.events, cleanId, cleanStatus))
        }
        val payload = JSONObject().put("eventId", cleanId).put("status", cleanStatus)
        launchRefreshIpc(
            "gathering_rsvp",
            payload,
            onError = {
                if (priorStatus != null) {
                    advanceRefreshFloor(refreshGeneration.incrementAndGet())
                    _uiState.update { st ->
                        st.copy(
                            events = rollbackOptimisticRsvp(
                                events = st.events,
                                eventId = cleanId,
                                attemptedStatus = cleanStatus,
                                priorStatus = priorStatus,
                            ),
                        )
                    }
                }
            },
        )
    }

    fun createEvent(
        title: String,
        startsUnixS: Long,
        startsLabel: String,
        description: String,
        venue: String,
        invitees: List<Pair<FriendProfile, Boolean>> = emptyList(),
        rsvpDeadlineMode: String = "relative",
        rsvpDeadlineOffsetS: Long = 0L,
        rsvpDeadlineUnixS: Long? = null,
        parentGroupId: String? = null,
        isLocal: Boolean = false,
        checkinEnabled: Boolean = false,
    ) {
        val t = title.trim(); val v = venue.trim(); if (t.isEmpty() || v.isEmpty()) return
        val inviteeArray = JSONArray()
        for ((friend, canInv) in invitees) {
            inviteeArray.put(
                JSONObject()
                    .put("peerId", friend.id)
                    .put("rootId", friend.rootId)
                    .put("handle", friend.handle)
                    .put("canInvite", canInv),
            )
        }
        val payload = JSONObject()
            .put("title", t)
            .put("startsUnixS", startsUnixS)
            .put("startsLabel", startsLabel.trim().ifEmpty { "Upcoming" })
            .put("description", description.trim())
            .put("secretVenue", v)
            .put("ring", VisibilityRingSpec.DEFAULT.code)
            .put("invitees", inviteeArray)
            .put("rsvpDeadlineMode", rsvpDeadlineMode)
            .put("rsvpDeadlineOffsetS", rsvpDeadlineOffsetS)
            .put("checkinEnabled", checkinEnabled)
        if (rsvpDeadlineUnixS != null && rsvpDeadlineUnixS > 0L) {
            payload.put("rsvpDeadlineUnixS", rsvpDeadlineUnixS)
        }
        if (!parentGroupId.isNullOrBlank()) {
            payload.put("parentGroupId", parentGroupId.trim())
        }
        if (isLocal) {
            payload.put("isLocal", true)
        }
        launchRefreshIpc("gathering_create", payload, toast = "Event created!")
    }

    fun editGathering(
        eventId: String,
        title: String,
        description: String,
        startsUnixS: Long,
        startsLabel: String,
        location: String,
        rsvpDeadlineMode: String? = null,
        rsvpDeadlineOffsetS: Long? = null,
        rsvpDeadlineUnixS: Long? = null,
        checkinEnabled: Boolean? = null,
    ) {
        val cleanTitle = title.trim()
        if (eventId.isBlank() || cleanTitle.isEmpty()) return
        val payload = JSONObject()
            .put("eventId", eventId)
            .put("title", cleanTitle)
            .put("description", description.trim())
            .put("startsUnixS", startsUnixS)
            .put("startsLabel", startsLabel.trim())
            .put("location", location.trim())
        if (!rsvpDeadlineMode.isNullOrBlank()) {
            payload.put("rsvpDeadlineMode", rsvpDeadlineMode)
            payload.put("rsvpDeadlineOffsetS", rsvpDeadlineOffsetS ?: 0L)
            if (rsvpDeadlineUnixS != null && rsvpDeadlineUnixS > 0L) {
                payload.put("rsvpDeadlineUnixS", rsvpDeadlineUnixS)
            }
        }
        if (checkinEnabled != null) {
            payload.put("checkinEnabled", checkinEnabled)
        }
        launchMutationIpc(
            cmd = "gathering_edit",
            payload = payload,
            successToast = "Event updated",
            errorToast = "Couldn't edit event.",
        )
    }

    fun fetchEventCheckinQr(
        eventId: String,
        onResult: (uri: String?, matrix: QrMatrixData?, error: String?) -> Unit,
    ) {
        val cleanId = eventId.trim()
        if (cleanId.isEmpty()) {
            onResult(null, null, "Event not found.")
            return
        }
        viewModelScope.launch {
            val (uri, matrix, err) = withContext<Triple<String?, QrMatrixData?, String?>>(Dispatchers.IO) {
                if (!MyceliumNativeBridge.isNativeLoaded) {
                    return@withContext Triple(null, null, "Check-in code unavailable.")
                }
                val resp = MyceliumNativeBridge.dispatchIpc(
                    "main-shell",
                    "gathering_checkin_qr",
                    JSONObject().put("eventId", cleanId).toString(),
                )
                if (!resp.optBoolean("ok", false)) {
                    val e = resp.optString("error").trim().ifBlank { "Couldn't load check-in code." }
                    return@withContext Triple(null, null, e)
                }
                val qrUri = resp.optString("uri").trim()
                if (qrUri.isEmpty()) {
                    return@withContext Triple(null, null, "Couldn't generate check-in code.")
                }
                val encoded = MyceliumNativeBridge.encodeQrMatrix(qrUri).toString()
                Triple(qrUri, parseQrMatrixJson(encoded), null)
            }
            onResult(uri, matrix, err)
        }
    }

    fun scanEventCheckinCode(
        rawUri: String,
        onResult: (ok: Boolean, message: String) -> Unit = { _, _ -> },
    ) {
        val clean = rawUri.trim()
        if (clean.isEmpty()) {
            onResult(false, "Invalid check-in code.")
            return
        }
        viewModelScope.launch {
            val resp = ipcIo("main-shell", "gathering_checkin_scan", JSONObject().put("uri", clean))
            if (resp != null && resp.optBoolean("ok", false)) {
                _uiState.update { it.copy(toastMessage = "Checked in!") }
                refreshFromRust(urgent = true)
                onResult(true, "Checked in!")
            } else {
                val err = resp?.optString("error")?.trim()?.takeIf { it.isNotEmpty() }
                    ?: "Couldn't complete check-in."
                _uiState.update { it.copy(toastMessage = err) }
                onResult(false, err)
            }
        }
    }

    fun inviteToEvent(eventId: String, invitees: List<Pair<FriendProfile, Boolean>>) {
        if (eventId.isBlank() || invitees.isEmpty()) return
        val inviteeArray = JSONArray()
        for ((friend, canInv) in invitees) {
            inviteeArray.put(
                JSONObject()
                    .put("peerId", friend.id)
                    .put("rootId", friend.rootId)
                    .put("handle", friend.handle)
                    .put("canInvite", canInv),
            )
        }
        val countLabel = if (invitees.size == 1) "Invite sent" else "${invitees.size} invites sent"
        launchMutationIpc(
            cmd = "gathering_invite",
            payload = JSONObject()
                .put("eventId", eventId)
                .put("invitees", inviteeArray),
            successToast = countLabel,
            errorToast = "Couldn't send invites.",
        )
    }

    fun deleteGathering(eventId: String) {
        val cleanId = eventId.trim()
        if (cleanId.isBlank()) return
        val initialEventConversationId = _uiState.value.events
            .find { it.eventId == cleanId }
            ?.conversationId
            ?.takeIf { it.isNotBlank() }
        launchMutationIpc(
            cmd = "gathering_delete",
            payload = JSONObject().put("eventId", cleanId),
            successToast = "Event deleted",
            errorToast = "Couldn't delete event.",
            onSuccess = {
                val draftId = "draft:evt:$cleanId"
                val curState = _uiState.value
                val eventConversationId = curState.events
                    .find { it.eventId == cleanId }
                    ?.conversationId
                    ?.takeIf { it.isNotBlank() }
                    ?: (curState.conversations + curState.archivedConversations)
                        .find { it.eventId == cleanId }
                        ?.id
                        ?.takeIf { it.isNotBlank() }
                    ?: initialEventConversationId
                if (draftConversation.value?.let {
                        it.id == "evt:$cleanId" ||
                            it.id == draftId ||
                            (eventConversationId != null && it.id == eventConversationId) ||
                            it.eventId == cleanId
                    } == true
                ) {
                    draftConversation.value = null
                }
                _uiState.update { st ->
                    val nextStack = st.navStack.popAllMatching { route ->
                        (route is NavRoute.EventFocus && route.eventId == cleanId) ||
                            (route is NavRoute.ChatThread && (
                                route.conversationId == "evt:$cleanId" ||
                                    route.conversationId == draftId ||
                                    (eventConversationId != null && route.conversationId == eventConversationId) ||
                                    route.draftConversation?.eventId == cleanId
                                ))
                    }
                    if (st.navStack.current is NavRoute.ChatThread && nextStack.current !is NavRoute.ChatThread) {
                        visibleUpToByConversation.value = "" to null
                    }
                    pruneThreadCache(nextStack)
                    st.withNavStack(nextStack)
                }
            },
        )
    }

    fun writeWallNote(profileId: String, noteText: String, mediaUri: Uri? = null) {
        val clean = noteText.trim(); if (clean.isEmpty() && mediaUri == null) return
        viewModelScope.launch {
            val ready = prepareMediaOrToast(mediaUri, allowAnyFile = false) ?: return@launch
            val payload = JSONObject().put("targetPeerId", profileId).put("body", clean)
            if (ready.uri != null) {
                payload.put("mediaUri", ready.uri).put("mediaMime", ready.mime)
                if (!ready.filename.isNullOrBlank()) payload.put("mediaFilename", ready.filename)
            }
            val resp = ipcIo("main-shell", "wall_post_publish", payload)
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update { it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't post to wall." } ?: "Couldn't post to wall.") }
                return@launch
            }
            _uiState.update { it.copy(toastMessage = "Posted to wall!") }
            refreshFromRust(urgent = true)
        }
    }

    fun editWallPost(wallPostId: String, targetPeerId: String, newBody: String) {
        val clean = newBody.trim()
        if (clean.isEmpty() || wallPostId.isBlank()) return
        launchMutationIpc(
            cmd = "wall_post_edit",
            payload = JSONObject()
                .put("wallPostId", wallPostId)
                .put("targetPeerId", targetPeerId)
                .put("body", clean),
            successToast = "Note updated",
            errorToast = "Couldn't edit note.",
        )
    }

    fun deleteWallPost(wallPostId: String, targetPeerId: String) {
        val cleanId = wallPostId.trim()
        if (cleanId.isBlank()) return
        launchMutationIpc(
            cmd = "wall_post_delete",
            payload = JSONObject()
                .put("wallPostId", cleanId)
                .put("targetPeerId", targetPeerId),
            successToast = "Note deleted",
            errorToast = "Couldn't delete note.",
            onSuccess = { popDeletedPostThread(cleanId) },
        )
    }

    fun followProfile(profileId: String) = launchRefreshIpc("friend_follow", JSONObject().put("peerId", profileId), toast = "Following friend")
    fun unfollowProfile(profileId: String) = launchRefreshIpc("friend_unfollow", JSONObject().put("peerId", profileId), toast = "Unfollowed friend")
    fun removeFriend(profileId: String) {
        val prevProfile = _uiState.value.profiles.find {
            it.id == profileId || (it.rootId.isNotBlank() && it.rootId == profileId)
        }
        val priorIsFriend = prevProfile?.isFriend ?: true
        val priorIsFollowing = prevProfile?.isFollowing ?: true
        advanceRefreshFloor(refreshGeneration.incrementAndGet())
        _uiState.update { st ->
            val nextStack = st.navStack.popAllMatching { route ->
                route is NavRoute.UserProfile && (
                    route.peerId == profileId || (
                        prevProfile != null && (
                            route.peerId == prevProfile.id ||
                                (prevProfile.rootId.isNotBlank() && route.peerId == prevProfile.rootId)
                            )
                        )
                    )
            }
            pruneThreadCache(nextStack)
            st.withNavStack(nextStack).copy(
                profiles = applyOptimisticRemoveFriend(st.profiles, profileId),
            )
        }
        launchRefreshIpc(
            "friend_remove",
            JSONObject().put("peerId", profileId),
            toast = "Friend removed",
            onError = {
                if (prevProfile != null) {
                    advanceRefreshFloor(refreshGeneration.incrementAndGet())
                    _uiState.update { st ->
                        st.copy(
                            profiles = rollbackOptimisticRemoveFriend(
                                profiles = st.profiles,
                                profileId = profileId,
                                priorIsFriend = priorIsFriend,
                                priorIsFollowing = priorIsFollowing,
                                fallbackProfile = prevProfile,
                            ),
                        )
                    }
                }
            },
        )
    }

    fun introduceFriends(friendAId: String, friendBId: String, note: String) {
        val a = friendAId.trim()
        val b = friendBId.trim()
        if (a.isEmpty() || b.isEmpty() || a == b) return
        launchMutationIpc(
            cmd = "friend_introduce",
            payload = JSONObject()
                .put("friendAId", a)
                .put("friendBId", b)
                .put("note", note.trim()),
            successToast = "Introduction sent",
            errorToast = "Couldn't send introduction.",
        )
    }

    fun acceptIntroduction(introId: String) {
        val id = introId.trim().ifEmpty { return }
        viewModelScope.launch {
            val resp = ipcIo("main-shell", "introduction_accept", JSONObject().put("introId", id))
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update { it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't accept introduction." } ?: "Couldn't accept introduction.") }
                return@launch
            }
            val connectErr = resp?.optString("connectError")?.takeIf { it.isNotBlank() }
            val connected = resp?.optBoolean("connected", connectErr == null) ?: true
            val msg = if (!connected || connectErr != null) {
                "Friend added. They appear offline right now and will connect once they're back online."
            } else {
                "Friend added!"
            }
            _uiState.update { it.copy(toastMessage = msg) }
            refreshFromRust()
        }
    }

    fun rejectIntroduction(introId: String) {
        val id = introId.trim().ifEmpty { return }
        launchMutationIpc(
            cmd = "introduction_reject",
            payload = JSONObject().put("introId", id),
            successToast = "Introduction dismissed",
            errorToast = "Couldn't dismiss introduction.",
        )
    }

    fun openIntroductionProfile(intro: FriendIntroduction) {
        val st = _uiState.value
        val targetId = intro.otherPeerId.ifBlank { intro.otherRootId }
        if (targetId.isBlank()) return
        val isSelf = targetId == LOCAL_PROFILE_ID ||
            (st.localPeerId.isNotBlank() && targetId == st.localPeerId) ||
            (st.localRootId.isNotBlank() && targetId == st.localRootId) ||
            (intro.otherRootId.isNotBlank() && st.localRootId.isNotBlank() && intro.otherRootId == st.localRootId)
        if (isSelf) {
            draftConversation.value = null
            _uiState.update { it.withNavStack(it.navStack.push(NavRoute.UserProfile(LOCAL_PROFILE_ID))) }
            return
        }
        val existing = st.profiles.find {
            it.id == intro.otherPeerId || (intro.otherRootId.isNotBlank() && it.rootId == intro.otherRootId)
        }
        val profileId = existing?.id ?: targetId
        if (existing == null) {
            val stub = FriendProfile(
                id = profileId,
                rootId = intro.otherRootId,
                handle = intro.otherHandle,
                displayName = intro.otherDisplayName.ifBlank { intro.otherHandle.ifBlank { "Friend" } },
                avatarDataUrl = intro.otherAvatarDataUrl,
                isFriend = false,
                isFollowing = false,
                avatarColorHex = intro.avatarColorHex,
                introducedByHandle = intro.introducerHandle.takeIf { it.isNotBlank() },
                introducedByDisplayName = intro.introducerDisplayName.takeIf { it.isNotBlank() },
            )
            _uiState.update { it.copy(profiles = it.profiles + stub) }
        }
        draftConversation.value = null
        _uiState.update { it.withNavStack(it.navStack.push(NavRoute.UserProfile(profileId))) }
    }

    fun messageIntroducedPeer(intro: FriendIntroduction) {
        val st = _uiState.value
        val targetId = intro.otherPeerId.ifBlank { intro.otherRootId }
        if (targetId.isBlank()) return
        val existing = st.profiles.find {
            it.id == intro.otherPeerId || (intro.otherRootId.isNotBlank() && it.rootId == intro.otherRootId)
        }
        val target = existing ?: FriendProfile(
            id = targetId,
            rootId = intro.otherRootId,
            handle = intro.otherHandle,
            displayName = intro.otherDisplayName.ifBlank { intro.otherHandle.ifBlank { "Friend" } },
            avatarDataUrl = intro.otherAvatarDataUrl,
            isFriend = false,
            isFollowing = false,
            avatarColorHex = intro.avatarColorHex,
            introducedByHandle = intro.introducerHandle.takeIf { it.isNotBlank() },
            introducedByDisplayName = intro.introducerDisplayName.takeIf { it.isNotBlank() },
        )
        openMessageWithFriend(target)
    }

    private fun ensureInviteTicketLoaded() {
        val cur = _uiState.value
        if (cur.qrInviteUri.isNotBlank() && cur.qrMatrix != null) {
            bleManager.updateLocalInfo(cur.localHandle.ifBlank { "@you" }, cur.qrInviteUri, cur.localShortTag)
            return
        }
        if (!inviteTicketMintInFlight.compareAndSet(false, true)) return
        val startTicketGen = inviteTicketGen.get()
        val startAccountEpoch = accountEpoch.get()
        accountScope().launch {
            try {
                val (uri, shareUrl, matrix) = withContext(Dispatchers.IO) {
                    val existingUri = _uiState.value.qrInviteUri
                    val existingShare = _uiState.value.qrShareUrl
                    if (existingUri.isNotBlank() && MyceliumNativeBridge.isNativeLoaded) {
                        val qrJson = MyceliumNativeBridge.encodeQrMatrix(existingUri).toString()
                        Triple(existingUri, existingShare.ifBlank { existingUri }, parseQrMatrixJson(qrJson))
                    } else {
                        val resp = if (MyceliumNativeBridge.isNativeLoaded) MyceliumNativeBridge.dispatchIpc("main-shell", "pair_ticket_mint", "{}") else null
                        val minted = resp?.optString("uri")?.trim().orEmpty()
                        val resolvedShareUrl = resp?.optString("shareUrl")?.trim()?.takeIf { it.isNotEmpty() } ?: minted
                        val qrJson = if (MyceliumNativeBridge.isNativeLoaded && minted.isNotBlank()) MyceliumNativeBridge.encodeQrMatrix(minted).toString() else ""
                        Triple(minted, resolvedShareUrl, parseQrMatrixJson(qrJson))
                    }
                }
                if (uri.isNotBlank() &&
                    accountEpoch.get() == startAccountEpoch &&
                    shouldApplyMintedInviteTicket(startTicketGen, inviteTicketGen.get())
                ) {
                    _uiState.update { it.copy(qrInviteUri = uri, qrShareUrl = shareUrl, qrMatrix = matrix) }
                    val st = _uiState.value
                    bleManager.updateLocalInfo(st.localHandle.ifBlank { "@you" }, uri, st.localShortTag)
                }
            } finally {
                inviteTicketMintInFlight.set(false)
            }
        }
    }

    fun openQrDialog(initialTab: Int = 0) {
        bleManager.setHighPowerDiscovery(true)
        _uiState.update {
            it.copy(
                qrDialogOpen = true,
                qrDialogInitialTab = initialTab,
                connectedCelebration = null,
                connectBannerMessage = null,
                airShareStatusMessage = null,
            )
        }
        startBleMeshIfPermitted()
        ensureInviteTicketLoaded()
        if (initialTab == 1) refreshAirShareStatus()
    }

    fun rotateInviteTicket() {
        val rotGen = inviteTicketGen.incrementAndGet()
        val startAccountEpoch = accountEpoch.get()
        accountScope().launch {
            val (ok, ticket, matrix, err) = withContext<Quadruple<Boolean, ParsedPairTicket?, QrMatrixData?, String?>>(Dispatchers.IO) {
                if (!MyceliumNativeBridge.isNativeLoaded) {
                    return@withContext Quadruple(false, null, null, "Couldn't generate a new invite code.")
                }
                val resp = MyceliumNativeBridge.dispatchIpc("main-shell", "pair_ticket_rotate", "{}")
                if (!resp.optBoolean("ok", false)) {
                    val e = resp.optString("error").trim().ifBlank { "Couldn't generate a new invite code." }
                    return@withContext Quadruple(false, null, null, e)
                }
                val newUri = resp.optString("uri").trim()
                val newShareUrl = resp.optString("shareUrl").trim().takeIf { it.isNotEmpty() } ?: newUri
                val qrJson = if (newUri.isNotBlank()) MyceliumNativeBridge.encodeQrMatrix(newUri).toString() else ""
                Quadruple(
                    newUri.isNotBlank(),
                    if (newUri.isNotBlank()) ParsedPairTicket(newUri, newShareUrl) else null,
                    parseQrMatrixJson(qrJson),
                    null,
                )
            }
            if (accountEpoch.get() != startAccountEpoch || inviteTicketGen.get() != rotGen) {
                return@launch
            }
            if (ok && ticket != null) {
                val st = _uiState.value
                bleManager.updateLocalInfo(st.localHandle.ifBlank { "@you" }, ticket.uri, st.localShortTag)
                _uiState.update {
                    it.copy(
                        qrInviteUri = ticket.uri,
                        qrShareUrl = ticket.shareUrl,
                        qrMatrix = matrix,
                        connectBannerMessage = "✓ New invite code generated",
                        toastMessage = "New invite code generated",
                    )
                }
            } else {
                val msg = err ?: "Couldn't generate a new invite code."
                _uiState.update { it.copy(connectBannerMessage = msg, toastMessage = msg) }
            }
        }
    }

    fun shareMyInviteLink(context: Context) {
        val startTicketGen = inviteTicketGen.get()
        val startAccountEpoch = accountEpoch.get()
        accountScope().launch {
            val curState = _uiState.value
            val cachedUrl = curState.qrShareUrl.ifBlank { curState.qrInviteUri }
            val resolvedUrl = if (cachedUrl.isNotBlank()) {
                cachedUrl
            } else {
                withContext(Dispatchers.IO) {
                    if (!MyceliumNativeBridge.isNativeLoaded) return@withContext ""
                    val resp = MyceliumNativeBridge.dispatchIpc("main-shell", "pair_ticket_mint", "{}")
                    val minted = resp.optString("uri").trim()
                    val shareUrl = resp.optString("shareUrl").trim().takeIf { it.isNotEmpty() } ?: minted
                    if (minted.isNotBlank() &&
                        accountEpoch.get() == startAccountEpoch &&
                        shouldApplyMintedInviteTicket(startTicketGen, inviteTicketGen.get())
                    ) {
                        _uiState.update { st ->
                            st.copy(
                                qrInviteUri = st.qrInviteUri.ifBlank { minted },
                                qrShareUrl = st.qrShareUrl.ifBlank { shareUrl },
                            )
                        }
                    }
                    if (shouldApplyMintedInviteTicket(startTicketGen, inviteTicketGen.get())) {
                        shareUrl
                    } else {
                        _uiState.value.qrShareUrl.ifBlank { _uiState.value.qrInviteUri }
                    }
                }
            }
            if (resolvedUrl.isBlank()) {
                _uiState.update { it.copy(toastMessage = "Invite link isn't ready yet.") }
                return@launch
            }
            val shareText = buildViralInviteShareText(resolvedUrl)
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TEXT, shareText)
            }
            runCatching {
                context.startActivity(Intent.createChooser(intent, "Share Invite"))
            }
        }
    }

    fun sayHelloToConnectedFriend() {
        val celeb = _uiState.value.connectedCelebration
        closeQrDialog()
        if (celeb == null) return
        val st = _uiState.value
        val existing = st.profiles.firstOrNull { p ->
            (celeb.rootId.isNotBlank() && (p.rootId.equals(celeb.rootId, ignoreCase = true) || p.id.equals(celeb.rootId, ignoreCase = true))) ||
                (celeb.peerId.isNotBlank() && (p.id.equals(celeb.peerId, ignoreCase = true) || p.rootId.equals(celeb.peerId, ignoreCase = true))) ||
                (celeb.handle.isNotBlank() && canonicalHandleKey(p.canonicalHandle, p.handle) == canonicalHandleKey(null, celeb.handle))
        }
        val target = existing ?: FriendProfile(
            id = celeb.peerId.ifBlank { celeb.rootId.ifBlank { celeb.handle.ifBlank { "friend" } } },
            rootId = celeb.rootId,
            handle = celeb.handle,
            shortTag = celeb.shortTag,
            displayName = celeb.displayName,
            avatarDataUrl = celeb.avatarDataUrl,
            avatarColorHex = celeb.avatarColorHex,
            isFriend = true,
            isFollowing = true,
        )
        openMessageWithFriend(target)
    }

    fun acceptClipboardInvite() {
        val uri = _uiState.value.clipboardInviteUri
        _uiState.update { it.copy(clipboardInviteUri = null) }
        if (!uri.isNullOrBlank()) {
            connectInviteLink(uri)
        }
    }

    fun dismissClipboardInvite() {
        _uiState.update { it.copy(clipboardInviteUri = null) }
    }

    private data class Quadruple<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

    fun acceptFriendInvite(rootId: String) {
        val cleanId = rootId.trim()
        if (cleanId.isEmpty()) return
        launchMutationIpc(
            cmd = "friend_invite_accept",
            payload = JSONObject().put("rootId", cleanId),
            successToast = "Friend added!",
            errorToast = "Couldn't accept friend request.",
        )
    }

    fun declineFriendInvite(rootId: String, isOutbound: Boolean = false) {
        val cleanId = rootId.trim()
        if (cleanId.isEmpty()) return
        launchMutationIpc(
            cmd = "friend_invite_decline",
            payload = JSONObject().put("rootId", cleanId),
            successToast = if (isOutbound) "Friend request cancelled" else "Friend request declined",
            errorToast = "Couldn't update friend request.",
        )
    }

    fun closeQrDialog() {
        bleManager.setHighPowerDiscovery(false)
        _uiState.update {
            it.copy(
                qrDialogOpen = false,
                connectedCelebration = null,
                connectBannerMessage = null,
                airShareStatusMessage = null,
                prefilledAirShareReceiverUri = "",
                pendingAirShareSendUris = emptyList(),
                pendingAirShareSendText = null,
            )
        }
    }

    // -----------------------------------------------------------------------
    // Groups
    // -----------------------------------------------------------------------

    fun createGroup(
        title: String,
        description: String,
        joinPolicyKind: String,
        chatEnabled: Boolean,
        memberRootIds: List<String>,
    ) {
        val cleanTitle = title.trim()
        if (cleanTitle.isEmpty()) return
        val payload = JSONObject()
            .put("title", cleanTitle)
            .put("description", description.trim())
            .put("joinPolicy", JSONObject().put("kind", joinPolicyKind))
            .put("chatEnabled", chatEnabled)
            .put("memberRoots", JSONArray(memberRootIds.filter { it.isNotBlank() }))
        launchMutationIpc(
            cmd = "group_create",
            payload = payload,
            successToast = "Group created!",
            errorToast = "Couldn't create group.",
        )
    }

    fun updateGroup(
        groupId: String,
        title: String? = null,
        description: String? = null,
        joinPolicyKind: String? = null,
        chatEnabled: Boolean? = null,
    ) {
        if (groupId.isBlank()) return
        val payload = JSONObject().put("groupId", groupId.trim())
        if (title != null) payload.put("title", title.trim())
        if (description != null) payload.put("description", description.trim())
        if (joinPolicyKind != null) payload.put("joinPolicy", JSONObject().put("kind", joinPolicyKind))
        if (chatEnabled != null) payload.put("chatEnabled", chatEnabled)
        launchMutationIpc(
            cmd = "group_update",
            payload = payload,
            successToast = "Group updated",
            errorToast = "Couldn't update group.",
        )
    }

    fun inductGroupMember(groupId: String, memberRootId: String, role: String = "member", note: String = "") {
        if (groupId.isBlank() || memberRootId.isBlank()) return
        val payload = JSONObject()
            .put("groupId", groupId.trim())
            .put("memberRootId", memberRootId.trim())
            .put("role", role)
        if (note.isNotBlank()) {
            payload.put("note", note.trim())
        }
        launchMutationIpc(
            cmd = "group_member_induct",
            payload = payload,
            successToast = "Group invitation sent!",
            errorToast = "Couldn't invite friend to group.",
        )
    }

    fun acceptGroupInduction(inductionId: String, groupId: String = "") {
        val cleanInd = inductionId.trim()
        val cleanGroup = groupId.trim()
        if (cleanInd.isEmpty() && cleanGroup.isEmpty()) return
        val payload = JSONObject()
        if (cleanInd.isNotEmpty()) payload.put("inductionId", cleanInd)
        if (cleanGroup.isNotEmpty()) payload.put("groupId", cleanGroup)
        launchMutationIpc(
            cmd = "group_induction_accept",
            payload = payload,
            successToast = "Joined group!",
            errorToast = "Couldn't accept group invitation.",
        )
    }

    fun declineGroupInduction(inductionId: String, groupId: String = "") {
        val cleanInd = inductionId.trim()
        val cleanGroup = groupId.trim()
        if (cleanInd.isEmpty() && cleanGroup.isEmpty()) return
        val payload = JSONObject()
        if (cleanInd.isNotEmpty()) payload.put("inductionId", cleanInd)
        if (cleanGroup.isNotEmpty()) payload.put("groupId", cleanGroup)
        launchMutationIpc(
            cmd = "group_induction_decline",
            payload = payload,
            successToast = "Invitation declined",
            errorToast = "Couldn't decline group invitation.",
        )
    }

    fun removeGroupMember(groupId: String, memberRootId: String, evictSubtree: Boolean = false) {
        if (groupId.isBlank() || memberRootId.isBlank()) return
        launchMutationIpc(
            cmd = "group_member_remove",
            payload = JSONObject()
                .put("groupId", groupId.trim())
                .put("memberRootId", memberRootId.trim())
                .put("evictSubtree", evictSubtree),
            successToast = if (evictSubtree) "Removed member & invited guests" else "Member removed",
            errorToast = "Couldn't remove member.",
        )
    }

    fun updateGroupMemberRole(groupId: String, memberRootId: String, role: String) {
        if (groupId.isBlank() || memberRootId.isBlank()) return
        launchMutationIpc(
            cmd = "group_role_update",
            payload = JSONObject()
                .put("groupId", groupId.trim())
                .put("memberRootId", memberRootId.trim())
                .put("role", role),
            successToast = "Member role updated",
            errorToast = "Couldn't update member role.",
        )
    }

    fun leaveGroup(groupId: String) {
        if (groupId.isBlank()) return
        launchMutationIpc(
            cmd = "group_leave",
            payload = JSONObject().put("groupId", groupId.trim()),
            successToast = "Left group",
            errorToast = "Couldn't leave group.",
        )
    }

    fun openGroupChat(group: GroupSummary) {
        if (!group.chatEnabled) {
            _uiState.update { it.copy(toastMessage = "Chat is turned off for this group.") }
            return
        }
        val st = _uiState.value
        val chId = group.channelId?.takeIf { it.isNotBlank() } ?: "grp:${group.id}"
        val allConvs = st.conversations + st.archivedConversations
        val existing = allConvs.find { it.id == chId || it.groupId == group.id }
        if (existing != null) {
            draftConversation.value = null
            openConversationThread(existing.id)
            return
        }
        val parts = group.members.map { m ->
            ConversationParticipant(
                peerId = m.rootId,
                rootId = m.rootId,
                handle = m.handle,
                displayName = m.displayName.ifBlank { m.handle.removePrefix("@").ifBlank { "Member" } },
                isMe = m.rootId == st.localRootId,
            )
        }
        val draft = ConversationSummary(
            id = chId,
            kind = "group",
            channelKind = "group",
            title = group.title,
            groupId = group.id,
            participantHandles = parts.mapNotNull { it.handle.takeIf(String::isNotBlank) },
            participantPeerIds = parts.mapNotNull { it.peerId.takeIf(String::isNotBlank) },
            participants = parts,
        )
        draftConversation.value = draft
        _uiState.update { it.withNavStack(it.navStack.push(NavRoute.ChatThread(draft.id, draft))) }
    }

    // -----------------------------------------------------------------------
    // AirShare
    // -----------------------------------------------------------------------

    fun startAirShareReceive() {
        val myGen = airShareReceiveController.beginStart() ?: return
        _uiState.update { it.copy(isTogglingAirShareReceive = true) }
        accountScope().launch {
            var openedServer: AirShareL2capServerHandle? = null
            try {
                if (airSharePhyManager.hasHotspotPermission()) {
                    withContext(Dispatchers.IO) { airSharePhyManager.startLocalOnlyHotspot() }
                }
                if (!airShareReceiveController.isStartingGen(myGen)) {
                    airSharePhyManager.onTransferCompletedOrCancelled()
                    return@launch
                }
                if (BleProximityMeshManager.hasBlePermissions(getApplication())) {
                    openedServer = withContext(Dispatchers.IO) {
                        airSharePhyManager.openInsecureL2capChannelServer { envelopeBase64 ->
                            accountScope().launch {
                                val rxResp = ipcIo(
                                    "main-shell",
                                    "airshare_offer_receive",
                                    JSONObject().put("envelopeBase64", envelopeBase64),
                                )
                                if (rxResp != null && rxResp.optBoolean("ok", false)) {
                                    refreshAirShareStatus()
                                }
                            }
                        }
                    }
                }
                if (!airShareReceiveController.isStartingGen(myGen)) {
                    runCatching { openedServer?.close() }
                    airSharePhyManager.onTransferCompletedOrCancelled()
                    return@launch
                }
                val hints = airSharePhyManager.collectActiveBearerHints()
                val bearerArr = JSONArray()
                for (h in hints) {
                    val obj = JSONObject().put("kind", h.kind)
                    h.ssid?.let { obj.put("ssid", it) }
                    h.passphrase?.let { obj.put("passphrase", it) }
                    h.gatewayAddr?.let { obj.put("gatewayAddr", it) }
                    h.psm?.let { obj.put("psm", it) }
                    h.bleId?.let { obj.put("bleId", it) }
                    bearerArr.put(obj)
                }
                val payload = JSONObject().put("bearerHints", bearerArr)
                val resp = ipcIo("main-shell", "airshare_receive_start", payload)
                if (resp == null || !resp.optBoolean("ok", false)) {
                    airShareReceiveController.abortIfStartingGen(myGen)
                    runCatching { openedServer?.close() }
                    airSharePhyManager.onTransferCompletedOrCancelled()
                    _uiState.update {
                        it.copy(
                            toastMessage = resp?.optString("error")?.ifBlank { "Couldn't open AirShare receive window." }
                                ?: "Couldn't open AirShare receive window.",
                        )
                    }
                    return@launch
                }
                if (!airShareReceiveController.commitOpen(myGen, openedServer)) {
                    // stopAirShareReceive() or account switch raced while IPC was in flight:
                    // immediately close openedServer, PHY bearers, and backend receive window.
                    runCatching { openedServer?.close() }
                    airSharePhyManager.onTransferCompletedOrCancelled()
                    ipcIo("main-shell", "airshare_receive_stop", JSONObject())
                    return@launch
                }
                refreshAirShareStatus()
            } catch (ce: CancellationException) {
                airShareReceiveController.abortIfStartingGen(myGen)
                runCatching { openedServer?.close() }
                airSharePhyManager.onTransferCompletedOrCancelled()
                throw ce
            } finally {
                if (!airShareReceiveController.isStartingAny()) {
                    _uiState.update { it.copy(isTogglingAirShareReceive = false) }
                }
            }
        }
    }

    fun stopAirShareReceive() {
        val serverToClose = airShareReceiveController.closeAndReset()
        _uiState.update { it.copy(isTogglingAirShareReceive = true) }
        accountScope().launch {
            try {
                runCatching { serverToClose?.close() }
                airSharePhyManager.onTransferCompletedOrCancelled()
                cachedAirShareQr = null
                _uiState.update { it.copy(airShareQrMatrix = null, airShareQrEncodeFailed = false) }
                ipcIo("main-shell", "airshare_receive_stop", JSONObject())
                refreshAirShareStatus()
            } finally {
                if (!airShareReceiveController.isStartingAny()) {
                    _uiState.update { it.copy(isTogglingAirShareReceive = false) }
                }
            }
        }
    }

    private fun resolveAirShareQrEncodingOffMain(receiveWindow: AirShareReceiveWindow?): Pair<QrMatrixData?, Boolean> {
        val (matrix, failed, nextCache) = resolveAirShareQrEncoding(
            receiveWindow = receiveWindow,
            currentCache = cachedAirShareQr,
            encodeFn = { qrUri ->
                if (MyceliumNativeBridge.isNativeLoaded) {
                    parseQrMatrixJson(MyceliumNativeBridge.encodeQrMatrix(qrUri).toString())
                } else {
                    null
                }
            },
        )
        cachedAirShareQr = nextCache
        return matrix to failed
    }

    fun refreshAirShareStatus() {
        accountScope().launch {
            if (!airShareRefreshInFlight.compareAndSet(false, true)) {
                airShareRefreshQueued.set(true)
                return@launch
            }
            try {
                do {
                    airShareRefreshQueued.set(false)
                    val result = withContext(Dispatchers.IO) {
                        val raw = fetchRawIpc("main-shell", "airshare_status", JSONObject()) ?: return@withContext null
                        val parsed = parseAirShareStatusJson(raw) ?: return@withContext null
                        val (matrix, encodeFailed) = resolveAirShareQrEncodingOffMain(parsed.receiveWindow)
                        Triple(parsed, matrix, encodeFailed)
                    }
                    if (result != null) {
                        val (parsed, matrix, encodeFailed) = result
                        if (!parsed.active && airShareReceiveController.state is AirShareReceiveState.Open) {
                            val staleSrv = airShareReceiveController.closeAndReset()
                            runCatching { staleSrv?.close() }
                            airSharePhyManager.onTransferCompletedOrCancelled()
                        }
                        _uiState.update {
                            it.copy(
                                airShare = parsed,
                                airShareQrMatrix = matrix,
                                airShareQrEncodeFailed = encodeFailed,
                            )
                        }
                    }
                } while (airShareRefreshQueued.get())
            } finally {
                airShareRefreshInFlight.set(false)
            }
        }
    }

    fun createAirShareOffer(
        receiverQrUri: String,
        itemUris: List<Uri>,
        textNote: String? = null,
    ) {
        val cleanUri = Regex("myc://airshare/v1/[A-Za-z0-9_=-]+").find(receiverQrUri)?.value
            ?: Regex("#airshare/v1/([A-Za-z0-9_=-]+)").find(receiverQrUri)?.groupValues?.getOrNull(1)?.let { "myc://airshare/v1/$it" }
            ?: receiverQrUri.trim()
        val cleanText = textNote?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanUri.isEmpty() || (itemUris.isEmpty() && cleanText == null)) return
        if (!airShareOfferInFlight.compareAndSet(false, true)) return
        _uiState.update { it.copy(isSendingAirShareOffer = true) }
        viewModelScope.launch {
            try {
                val ctx = getApplication<Application>()
                val itemsJson = withContext(Dispatchers.IO) {
                    val arr = JSONArray()
                    for (uri in itemUris) {
                        val bytes = ctx.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: continue
                        if (bytes.isEmpty() || bytes.size > 24 * 1024 * 1024) continue
                        val name = ImagePickerUtil.queryDisplayName(ctx, uri) ?: uri.lastPathSegment ?: "shared_file"
                        val mime = ImagePickerUtil.resolveEffectiveMime(ctx, uri, name).ifBlank { "application/octet-stream" }
                        val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
                        arr.put(
                            JSONObject()
                                .put("dataBase64", b64)
                                .put("mime", mime)
                                .put("titleHint", name),
                        )
                    }
                    if (cleanText != null) {
                        val b64 = Base64.encodeToString(cleanText.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
                        arr.put(
                            JSONObject()
                                .put("dataBase64", b64)
                                .put("mime", "text/plain")
                                .put("titleHint", "note.txt"),
                        )
                    }
                    arr
                }
                if (itemsJson.length() == 0) {
                    _uiState.update { it.copy(toastMessage = "Couldn't read selected items to share.") }
                    return@launch
                }
                val payload = JSONObject()
                    .put("receiverQrUri", cleanUri)
                    .put("items", itemsJson)
                val resp = ipcIo("main-shell", "airshare_offer_create", payload)
                if (resp == null || !resp.optBoolean("ok", false)) {
                    _uiState.update {
                        it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't send AirShare offer." } ?: "Couldn't send AirShare offer.")
                    }
                    return@launch
                }
                _uiState.update {
                    it.copy(
                        pendingAirShareSendUris = emptyList(),
                        pendingAirShareSendText = null,
                        prefilledAirShareReceiverUri = "",
                        toastMessage = "AirShare offer created!",
                    )
                }
                refreshAirShareStatus()
            } finally {
                airShareOfferInFlight.set(false)
                _uiState.update { it.copy(isSendingAirShareOffer = false) }
            }
        }
    }

    fun acceptAirShareOffer(transferId: String) {
        val cleanId = transferId.trim()
        if (cleanId.isEmpty()) return
        if (!inFlightAirShareOfferIds.add(cleanId)) return
        _uiState.update { it.copy(busyAirShareOfferIds = inFlightAirShareOfferIds.toSet()) }
        accountScope().launch {
            try {
                val resp = ipcIo("main-shell", "airshare_offer_accept", JSONObject().put("transferId", cleanId))
                if (resp == null || !resp.optBoolean("ok", false)) {
                    _uiState.update {
                        it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't accept transfer." } ?: "Couldn't accept transfer.")
                    }
                    return@launch
                }
                _uiState.update { it.copy(toastMessage = "Accepted nearby transfer") }
                refreshAirShareStatus()
            } finally {
                inFlightAirShareOfferIds.remove(cleanId)
                _uiState.update { it.copy(busyAirShareOfferIds = inFlightAirShareOfferIds.toSet()) }
            }
        }
    }

    fun declineAirShareOffer(transferId: String) {
        val cleanId = transferId.trim()
        if (cleanId.isEmpty()) return
        if (!inFlightAirShareOfferIds.add(cleanId)) return
        _uiState.update { it.copy(busyAirShareOfferIds = inFlightAirShareOfferIds.toSet()) }
        accountScope().launch {
            try {
                ipcIo("main-shell", "airshare_offer_decline", JSONObject().put("transferId", cleanId))
                refreshAirShareStatus()
            } finally {
                inFlightAirShareOfferIds.remove(cleanId)
                _uiState.update { it.copy(busyAirShareOfferIds = inFlightAirShareOfferIds.toSet()) }
            }
        }
    }

    private data class ExportedAirSharePayload(
        val safeName: String,
        val mime: String,
        val bytes: ByteArray,
        val textUtf8: String?,
    )

    private suspend fun exportAirShareItemOffMain(transferId: String, cid: String): ExportedAirSharePayload? {
        val cleanTid = transferId.trim()
        val cleanCid = cid.trim()
        if (cleanTid.isEmpty() || cleanCid.isEmpty()) return null
        val resp = ipcIo(
            "main-shell",
            "airshare_item_export",
            JSONObject()
                .put("transferId", cleanTid)
                .put("cid", cleanCid),
        ) ?: return null
        if (!resp.optBoolean("ok", false)) return null
        val b64 = resp.optString("dataBase64", "")
        val bytes = runCatching { Base64.decode(b64, Base64.DEFAULT) }.getOrNull() ?: return null
        val titleHint = resp.optString("titleHint", "")
        val mime = resp.optString("mime", "").trim().substringBefore(';').trim().ifBlank { "application/octet-stream" }
        val textUtf8 = if (!resp.isNull("textUtf8")) {
            resp.optString("textUtf8", "").takeIf { it.isNotEmpty() }
        } else {
            null
        }
        val safeName = deriveSafeAirShareFilename(titleHint, cleanCid)
        return ExportedAirSharePayload(
            safeName = safeName,
            mime = mime,
            bytes = bytes,
            textUtf8 = textUtf8,
        )
    }

    fun saveAirShareItemToDownloads(transferId: String, cid: String) {
        viewModelScope.launch {
            val appContext = getApplication<Application>()
            val exported = exportAirShareItemOffMain(transferId, cid)
            if (exported == null) {
                val err = "Couldn't save received item."
                _uiState.update { it.copy(airShareStatusMessage = err, toastMessage = err) }
                return@launch
            }
            val savedOk = withContext(Dispatchers.IO) {
                runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        val resolver = appContext.contentResolver
                        val values = ContentValues().apply {
                            put(MediaStore.MediaColumns.DISPLAY_NAME, exported.safeName)
                            put(MediaStore.MediaColumns.MIME_TYPE, exported.mime)
                            put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                            put(MediaStore.MediaColumns.IS_PENDING, 1)
                        }
                        val itemUri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                            ?: error("MediaStore insert returned null")
                        try {
                            resolver.openOutputStream(itemUri)?.use { out ->
                                out.write(exported.bytes)
                                out.flush()
                            } ?: error("MediaStore openOutputStream returned null")
                            val doneValues = ContentValues().apply {
                                put(MediaStore.MediaColumns.IS_PENDING, 0)
                            }
                            resolver.update(itemUri, doneValues, null, null)
                        } catch (t: Throwable) {
                            runCatching { resolver.delete(itemUri, null, null) }
                            throw t
                        }
                    } else {
                        @Suppress("DEPRECATION")
                        val downloadsDir = Environment.getExternalStoragePublicDirectory(
                            Environment.DIRECTORY_DOWNLOADS,
                        ).apply { mkdirs() }
                        File(downloadsDir, exported.safeName).writeBytes(exported.bytes)
                    }
                    true
                }.getOrDefault(false)
            }
            val msg = if (savedOk) {
                "Saved ${exported.safeName} to Downloads"
            } else {
                "Couldn't save ${exported.safeName} to Downloads."
            }
            _uiState.update { it.copy(airShareStatusMessage = msg, toastMessage = msg) }
        }
    }

    fun shareAirShareItem(transferId: String, cid: String) {
        viewModelScope.launch {
            val appContext = getApplication<Application>()
            val exported = exportAirShareItemOffMain(transferId, cid)
            if (exported == null) {
                val err = "Couldn't share received item."
                _uiState.update { it.copy(airShareStatusMessage = err, toastMessage = err) }
                return@launch
            }
            val uri = withContext(Dispatchers.IO) {
                runCatching {
                    File(appContext.cacheDir, "shared_media").mkdirs()
                    val dst = File(appContext.cacheDir, "shared_media/${exported.safeName}")
                    dst.writeBytes(exported.bytes)
                    FileProvider.getUriForFile(
                        appContext,
                        "${appContext.packageName}.fileprovider",
                        dst,
                    )
                }.getOrNull()
            }
            if (uri == null) {
                val err = "Couldn't prepare item for sharing."
                _uiState.update { it.copy(airShareStatusMessage = err, toastMessage = err) }
                return@launch
            }
            val chooser = Intent.createChooser(
                Intent(Intent.ACTION_SEND).apply {
                    type = exported.mime.ifBlank { "application/octet-stream" }
                    putExtra(Intent.EXTRA_STREAM, uri)
                    clipData = ClipData.newRawUri(exported.safeName, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                },
                exported.safeName,
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            runCatching { appContext.startActivity(chooser) }.onFailure {
                val err = "No app available to share ${exported.safeName}."
                _uiState.update { it.copy(airShareStatusMessage = err, toastMessage = err) }
            }
        }
    }

    fun copyAirShareItemText(transferId: String, cid: String) {
        viewModelScope.launch {
            val appContext = getApplication<Application>()
            val exported = exportAirShareItemOffMain(transferId, cid)
            if (exported == null) {
                val err = "Couldn't copy received text."
                _uiState.update { it.copy(airShareStatusMessage = err, toastMessage = err) }
                return@launch
            }
            val text = exported.textUtf8 ?: String(exported.bytes, Charsets.UTF_8)
            appContext.getSystemService(ClipboardManager::class.java)
                ?.setPrimaryClip(ClipData.newPlainText(exported.safeName, text))
            val msg = "Copied to clipboard"
            _uiState.update { it.copy(airShareStatusMessage = msg, toastMessage = msg) }
        }
    }

    fun handleIncomingAirShareUri(uri: String) {
        val clean = Regex("myc://airshare/v1/[A-Za-z0-9_=-]+").find(uri)?.value ?: uri.trim()
        if (!clean.startsWith("myc://airshare/v1/")) return
        val st = _uiState.value
        if (st.isCheckingOnboarding || !st.isOnboarded) { pendingAirShareUri = clean; return }
        _uiState.update { it.copy(prefilledAirShareReceiverUri = clean) }
        openQrDialog(initialTab = 1)
    }

    fun handleIncomingShareIntent(uris: List<Uri>, text: String?) {
        val uriStrings = uris.map { it.toString() }.filter { it.isNotBlank() }
        val cleanText = text?.trim()?.takeIf { it.isNotEmpty() }
        if (uriStrings.isEmpty() && cleanText == null) return
        if (uriStrings.isEmpty()) {
            val sharedInvite = extractInvitePairUri(cleanText)
            if (sharedInvite != null) {
                handleIncomingInviteUri(sharedInvite)
                return
            }
        }
        val st = _uiState.value
        if (st.isCheckingOnboarding || !st.isOnboarded) {
            pendingShareUris = uriStrings
            pendingShareText = cleanText
            return
        }
        _uiState.update {
            it.copy(
                pendingAirShareSendUris = uriStrings,
                pendingAirShareSendText = cleanText,
            )
        }
        openQrDialog(initialTab = 1)
    }

    fun connectInviteLink(link: String) {
        val clean = extractInvitePairUri(link) ?: link.trim()
        if (clean.isEmpty()) return
        _uiState.update { it.copy(isConnecting = true, connectBannerMessage = null, clipboardInviteUri = null) }
        viewModelScope.launch {
            val resp = ipcIo("main-shell", "pair_ticket_connect", JSONObject().put("uri", clean))
            if (resp != null && resp.optBoolean("ok", false)) {
                bleManager.setHighPowerDiscovery(false)
                val partnerPeerId = resp.optString("peerId").trim()
                val partnerRootId = resp.optString("rootId").trim()
                val partnerHandle = resp.optString("handle").trim()
                val partnerTag = resp.optString("shortTag").trim().removePrefix("#").lowercase()
                val partnerName = resp.optString("displayName").trim().takeIf { it.isNotEmpty() }
                    ?: partnerHandle.takeIf { it.isNotEmpty() }
                val partnerAvatar = resp.optString("avatarDataUrl").trim().takeIf { it.isNotEmpty() }
                val partnerColor = parseAvatarColorHex(resp.optString("avatarColorHex").takeIf { it.isNotEmpty() })
                val isPending = resp.optBoolean("pendingAcceptance", resp.optString("status") == "invite_sent")
                if (isPending) {
                    val msg = if (partnerName != null) "Friend request sent to $partnerName" else "Friend request sent"
                    _uiState.update {
                        it.copy(
                            isConnecting = false,
                            qrDialogOpen = false,
                            connectedCelebration = null,
                            toastMessage = msg,
                        )
                    }
                } else {
                    val celeb = ConnectedFriendCelebration(
                        peerId = partnerPeerId,
                        rootId = partnerRootId,
                        handle = partnerHandle,
                        shortTag = partnerTag,
                        displayName = partnerName ?: "Friend",
                        avatarDataUrl = partnerAvatar,
                        avatarColorHex = partnerColor,
                    )
                    _uiState.update {
                        it.copy(
                            isConnecting = false,
                            qrDialogOpen = true,
                            qrDialogInitialTab = 0,
                            connectedCelebration = celeb,
                            connectBannerMessage = null,
                        )
                    }
                }
                refreshFromRust(urgent = true)
            } else {
                val friendlyErr = resp?.optString("error")?.trim()?.takeIf { it.isNotEmpty() }
                    ?: "Could not connect right now. Please try again."
                _uiState.update { cur ->
                    cur.copy(
                        isConnecting = false,
                        connectBannerMessage = friendlyErr,
                        toastMessage = if (!cur.qrDialogOpen) friendlyErr else cur.toastMessage,
                    )
                }
            }
        }
    }

    fun handleIncomingInviteUri(uri: String) {
        val clean = extractInvitePairUri(uri) ?: return
        val st = _uiState.value
        if (st.isCheckingOnboarding || !st.isOnboarded) {
            pendingDeferredInviteUri = clean
            _uiState.update { it.copy(pendingDeferredInviteUri = clean) }
            return
        }
        bleManager.setHighPowerDiscovery(false)
        _uiState.update { cur ->
            cur.copy(
                modalDismissEpoch = cur.modalDismissEpoch + 1L,
                qrDialogOpen = false,
                connectedCelebration = null,
                connectBannerMessage = null,
                recoveryCodeDialogCode = null,
                clipboardInviteUri = null,
            )
        }
        connectInviteLink(clean)
    }

    fun importExodus(exodusJson: String) {
        viewModelScope.launch {
            val ok = withContext(Dispatchers.IO) { MyceliumNativeBridge.isNativeLoaded && MyceliumNativeBridge.dispatchIpc("main-shell", "exodus_import", exodusJson).optBoolean("ok", false) }
            if (ok) refreshFromRust()
        }
    }

    fun triggerVerifiedAppUpdate() {
        if (_uiState.value.apkUpdate.isPreparingInstall || ApkInstallStatusBus.phase.value.isPreparingActive) return
        val ctx = getApplication<Application>()
        apkCommitWatchdogJob?.cancel()
        ApkInstallStatusBus.transitionTo(ApkInstallPhase.Preparing)
        _uiState.update { it.copy(apkUpdate = it.apkUpdate.copy(isPreparingInstall = true)) }
        viewModelScope.launch {
            val prep = ipcIo("vault-admin", "apk_update_prepare_install", JSONObject())
            val path = prep?.optString("stagedApkPath")?.ifBlank { prep.optString("apkPath") }.orEmpty()
            val verCode = prep?.optLong("expectedVersionCode", 0L)?.let { if (it > 0L) it else prep.optLong("versionCode", 0L) } ?: 0L
            val shaHex = prep?.optString("expectedSha256Hex")?.ifBlank { prep.optString("sha256Hex") }?.takeIf { it.isNotBlank() }
            if (prep == null || !prep.optBoolean("ok", false) || path.isBlank() || verCode <= 0L) {
                ApkInstallStatusBus.resetToIdle()
                _uiState.update { it.copy(apkUpdate = it.apkUpdate.copy(isPreparingInstall = false), toastMessage = "Update isn't ready to install yet.") }
                return@launch
            }
            val result = withContext(Dispatchers.IO) { ApkUpdateManager.installVerifiedStagedApk(ctx, File(path), verCode, shaHex) }
            result.onSuccess {
                // Keep isPreparingInstall active until ApkInstallResultReceiver launches the prompt or emits terminal status.
                ApkInstallStatusBus.transitionTo(ApkInstallPhase.CommittingSession)
                apkCommitWatchdogJob?.cancel()
                apkCommitWatchdogJob = viewModelScope.launch {
                    delay(15_000L)
                    if (ApkInstallStatusBus.phase.value is ApkInstallPhase.CommittingSession) {
                        ApkInstallStatusBus.resetToIdle()
                    }
                }
            }.onFailure { err ->
                val msg = if (err is InstallPermissionRequiredException) {
                    "Allow Mycelium to install updates in Settings, then tap Update & Keep Data again."
                } else {
                    "Update couldn't be verified."
                }
                ApkInstallStatusBus.resetToIdle()
                _uiState.update { it.copy(apkUpdate = it.apkUpdate.copy(isPreparingInstall = false), toastMessage = msg) }
            }
        }
    }

    fun clearToast() = _uiState.update { it.copy(toastMessage = null) }

    private fun finishBootTasks(ctx: Context) {
        startBleMeshIfPermitted()
        if (MyceliumNativeBridge.isNativeLoaded) {
            viewModelScope.launch(Dispatchers.IO) { ApkUpdateManager.registerInstalledUniversalApkForSocialSeeding(ctx); refreshApkUpdateStatus() }
            if (apkPollJob?.isActive != true) apkPollJob = viewModelScope.launch {
                while (isActive) { delay(30_000L); if (appForeground.value && MyceliumNativeBridge.isNativeLoaded && _uiState.value.isOnboarded) withContext(Dispatchers.IO) { refreshApkUpdateStatus() } }
            }
            startNativeEventPolling()
        }
        MyceliumMeshService.startOrSync(ctx)
    }

    private fun drainPendingDeepLinks(checkClipboardAfterOnboarding: Boolean = false) {
        val deferredInvite = pendingDeferredInviteUri
        if (deferredInvite != null) {
            pendingDeferredInviteUri = null
            _uiState.update { it.copy(pendingDeferredInviteUri = null) }
            connectInviteLink(deferredInvite)
        } else if (checkClipboardAfterOnboarding) {
            checkClipboardForDeferredInvite()
        }
        pendingPostUri?.let { pendingPostUri = null; handleIncomingPostLink(it) }
        pendingAirShareUri?.let { pendingAirShareUri = null; handleIncomingAirShareUri(it) }
        if (pendingShareUris != null || pendingShareText != null) {
            val uris = pendingShareUris.orEmpty().mapNotNull { runCatching { Uri.parse(it) }.getOrNull() }
            val text = pendingShareText
            pendingShareUris = null
            pendingShareText = null
            handleIncomingShareIntent(uris, text)
        }
        pendingNotificationDeepLink?.let { pending ->
            pendingNotificationDeepLink = null
            openFromNotificationIntent(
                tabName = pending.tabName,
                conversationId = pending.conversationId,
                postId = pending.postId,
                profileId = pending.profileId,
                eventId = pending.eventId,
                openIntro = pending.openIntro,
                openGroups = pending.openGroups,
                openAirShare = pending.openAirShare,
                openCommunityReview = pending.openCommunityReview,
            )
        }
    }

    private fun checkClipboardForDeferredInvite() {
        val ctx = getApplication<Application>()
        val clipText = runCatching {
            val cm = ctx.getSystemService(ClipboardManager::class.java)
            val clip = cm?.primaryClip
            if (clip != null && clip.itemCount > 0) {
                clip.getItemAt(0)?.coerceToText(ctx)?.toString()
            } else {
                null
            }
        }.getOrNull()
        val candidateUri = extractInvitePairUri(clipText) ?: return
        val startTicketGen = inviteTicketGen.get()
        val startAccountEpoch = accountEpoch.get()
        accountScope().launch {
            val (ownUri, ownShareUrl) = withContext(Dispatchers.IO) {
                val st = _uiState.value
                if (st.qrInviteUri.isNotBlank() || !MyceliumNativeBridge.isNativeLoaded) {
                    st.qrInviteUri to st.qrShareUrl
                } else {
                    val resp = MyceliumNativeBridge.dispatchIpc("main-shell", "pair_ticket_mint", "{}")
                    val minted = resp.optString("uri").trim()
                    val shareUrl = resp.optString("shareUrl").trim().takeIf { it.isNotEmpty() } ?: minted
                    if (minted.isNotBlank() &&
                        accountEpoch.get() == startAccountEpoch &&
                        shouldApplyMintedInviteTicket(startTicketGen, inviteTicketGen.get())
                    ) {
                        _uiState.update { cur ->
                            cur.copy(
                                qrInviteUri = cur.qrInviteUri.ifBlank { minted },
                                qrShareUrl = cur.qrShareUrl.ifBlank { shareUrl },
                            )
                        }
                    }
                    minted to shareUrl
                }
            }
            if (accountEpoch.get() != startAccountEpoch) return@launch
            if (isNonSelfInviteUri(candidateUri, ownInviteUri = ownUri, ownShareUrl = ownShareUrl)) {
                _uiState.update { cur ->
                    if (cur.isOnboarded && !cur.isConnecting && cur.connectedCelebration == null) {
                        cur.copy(clipboardInviteUri = candidateUri)
                    } else {
                        cur
                    }
                }
            }
        }
    }

    private fun extractHomeRelayAddr(resp: JSONObject): String {
        val direct = resp.optString("homeRelayAddr", "").trim()
        if (direct.isNotEmpty()) return direct
        for (key in listOf("relayAddrs", "relays", "bridges")) {
            val arr = resp.optJSONArray(key) ?: continue
            for (i in 0 until arr.length()) {
                val entry = arr.optString(i, "").trim()
                if (entry.isNotEmpty()) return entry
            }
        }
        return ""
    }

    private suspend fun refreshFromRust(forceApkStatus: Boolean = false, urgent: Boolean = false) {
        if (!MyceliumNativeBridge.isNativeLoaded || !_uiState.value.isOnboarded) return
        if (forceApkStatus || System.currentTimeMillis() - lastApkRefreshMs >= 30_000L) {
            scheduleApkUpdateStatusRefresh()
        }
        refreshCoordinator.requestRefresh(urgent = urgent) {
            executeRefreshPass()
        }
    }

    private suspend fun executeRefreshPass() {
        val (gen, parsed, airShareQr) = withContext(Dispatchers.IO) {
            val g = refreshGeneration.incrementAndGet()
            val p = fetchInitialStateOffMain()
            Triple(g, p, resolveAirShareQrEncodingOffMain(p?.airShare?.receiveWindow))
        }
        if (parsed != null) applyParsedStateIfNewer(gen, parsed, airShareQr)
        if (_uiState.value.communityReviewSheetOpen) {
            refreshTribunalInbox()
        }
        _uiState.value.activeThreadPostId?.let { loadThreadTree(it) }
        if (_uiState.value.searchActive && _uiState.value.searchQuery.isNotBlank()) {
            val q = _uiState.value.searchQuery.trim()
            withContext(Dispatchers.IO) {
                fetchRawIpc("main-shell", "feed_search", JSONObject().put("query", q))?.let(::parseSearchSnapshotJson)
            }?.let { sr -> _uiState.update { st -> if (st.searchQuery.trim() == q) st.copy(searchResults = sr) else st } }
        }
    }

    private fun advanceRefreshFloor(minGen: Long) {
        while (true) {
            val current = lastAppliedRefreshGen.get()
            if (current >= minGen) return
            if (lastAppliedRefreshGen.compareAndSet(current, minGen)) return
        }
    }

    private fun applyParsedStateIfNewer(
        gen: Long,
        parsed: ParsedInitialState,
        airShareQr: Pair<QrMatrixData?, Boolean> = null to false,
    ) {
        while (true) {
            val current = lastAppliedRefreshGen.get()
            if (gen < current) return
            if (lastAppliedRefreshGen.compareAndSet(current, gen)) {
                parsed.localProfile?.displayName?.takeIf { it.isNotBlank() }?.let {
                    MyceliumAppVisibility.localDisplayName = it
                }
                val parsedHandle = parsed.localProfile?.handle?.takeIf { it.isNotBlank() }
                    ?: parsed.localHandle.takeIf { it.isNotBlank() }
                if (!parsedHandle.isNullOrBlank()) {
                    MyceliumAppVisibility.localHandle = parsedHandle
                }
                _uiState.update { cur ->
                    mergeParsedState(cur, parsed).copy(
                        airShareQrMatrix = airShareQr.first,
                        airShareQrEncodeFailed = airShareQr.second,
                    )
                }
                pruneThreadCache(_uiState.value.navStack)
                return
            }
        }
    }

    private fun scheduleApkUpdateStatusRefresh() {
        if (!apkRefreshInFlight.compareAndSet(false, true)) return
        lastApkRefreshMs = System.currentTimeMillis()
        viewModelScope.launch(Dispatchers.IO) {
            try {
                refreshApkUpdateStatus()
            } finally {
                apkRefreshInFlight.set(false)
            }
        }
    }

    private suspend fun loadThreadTree(postId: String) {
        val (gen, tree) = withContext(Dispatchers.IO) {
            val g = threadRefreshGeneration.incrementAndGet()
            g to fetchRawIpc("main-shell", "feed_thread", JSONObject().put("postId", postId))?.let(::parseThreadTreeJson)
        }
        if (tree == null || tree.focal == null) {
            while (true) {
                val cur = lastAppliedThreadGen.get()
                if (gen < cur) return
                if (lastAppliedThreadGen.compareAndSet(cur, gen)) {
                    _uiState.update { st ->
                        val next = handleThreadLoadFailure(st, postId, threadCacheByPostId)
                        pruneThreadCache(next.navStack)
                        next
                    }
                    return
                }
            }
        }
        while (true) {
            val cur = lastAppliedThreadGen.get()
            if (gen < cur) return
            if (lastAppliedThreadGen.compareAndSet(cur, gen)) {
                _uiState.update { st ->
                    val stillInStack = st.navStack.entries.any { it is NavRoute.PostThread && it.postId == postId }
                    if (stillInStack) {
                        threadCacheByPostId[postId] = tree
                    } else {
                        threadCacheByPostId.remove(postId)
                    }
                    if (st.activeThreadPostId == postId) st.copy(activeThreadTree = tree) else st
                }
                return
            }
        }
    }

    private fun pruneThreadCache(stack: NavBackStack) {
        val keepIds = stack.entries
            .filterIsInstance<NavRoute.PostThread>()
            .map { it.postId }
            .toSet()
        threadCacheByPostId.keys.retainAll(keepIds)
    }

    private fun resolveCachedOrPlaceholderTree(cur: MyceliumUiState, postId: String): ThreadTreeSnapshot? {
        threadCacheByPostId[postId]?.takeIf { it.focal != null }?.let { return it }
        cur.posts.find { it.id == postId }?.let { p ->
            return ThreadTreeSnapshot(postId, p.rootPostId ?: postId, focal = p)
        }
        cur.localWallNotes.find { it.id == postId }?.toFeedPost()?.let { p ->
            return ThreadTreeSnapshot(postId, postId, focal = p)
        }
        cur.profiles.firstNotNullOfOrNull { prof -> prof.wallPosts.find { it.id == postId } }?.toFeedPost()?.let { p ->
            return ThreadTreeSnapshot(postId, postId, focal = p)
        }
        return null
    }

    private fun mergeParsedState(cur: MyceliumUiState, parsed: ParsedInitialState): MyceliumUiState =
        mergeParsedUiState(cur, parsed, draftConversation.value, threadCacheByPostId)

    private fun startNativeEventPolling() {
        if (eventPollJob?.isActive == true) return
        NativeMeshEventPump.ensureStarted(getApplication())
        eventPollJob = viewModelScope.launch {
            launch {
                NativeMeshEventPump.events.collect { events ->
                    if (!_uiState.value.isOnboarded) return@collect
                    var hasApk = false
                    var hasAirShare = false
                    var shouldRefresh = false
                    for (ev in events) {
                        val t = ev.optString("type")
                        if (t == "apk_update_ready") hasApk = true
                        if (t == "airshare_updated") {
                            hasAirShare = true
                            continue
                        }
                        when (t) {
                            "contacts_changed", "chat_receipt", "chat_reacted", "chat_edited",
                            "feed_updated", "feed_reacted", "feed_edited", "wall_post_edited", "gathering_edited",
                            "chat_deleted", "feed_deleted", "wall_post_deleted", "gathering_deleted" -> shouldRefresh = true
                            else -> if (t.isNotBlank() && t != "raw") shouldRefresh = true
                        }
                    }
                    if (hasAirShare) {
                        if (appForeground.value) {
                            refreshAirShareStatus()
                        } else {
                            pendingForegroundAirShareRefresh.set(true)
                        }
                    }
                    if (shouldRefresh) {
                        if (appForeground.value) {
                            refreshFromRust(forceApkStatus = hasApk)
                        } else {
                            pendingForegroundRefresh.set(true)
                            if (hasApk) pendingForegroundApkRefresh.set(true)
                        }
                    }
                }
            }
            launch {
                NativeMeshEventPump.localRefreshRequests.collect {
                    if (_uiState.value.isOnboarded) {
                        if (appForeground.value) {
                            refreshFromRust()
                        } else {
                            pendingForegroundRefresh.set(true)
                        }
                    }
                }
            }
        }
    }

    private fun refreshApkUpdateStatus() {
        if (!MyceliumNativeBridge.isNativeLoaded) return
        val ctx = getApplication<Application>()
        val parsed = parseApkUpdateStatusJson(MyceliumNativeBridge.dispatchIpc("main-shell", "apk_update_status", "{}").toString(), ApkUpdateManager.getInstalledVersionCode(ctx))
        _uiState.update { st -> st.copy(apkUpdate = parsed.copy(isPreparingInstall = st.apkUpdate.isPreparingInstall)) }
    }

    private fun observeApkInstallEvents() {
        viewModelScope.launch {
            ApkInstallStatusBus.phase.collect { phase ->
                when (phase) {
                    ApkInstallPhase.Idle -> {
                        _uiState.update { st ->
                            if (!st.apkUpdate.isPreparingInstall) st
                            else st.copy(apkUpdate = st.apkUpdate.copy(isPreparingInstall = false))
                        }
                    }
                    ApkInstallPhase.Preparing,
                    ApkInstallPhase.CommittingSession,
                    -> {
                        _uiState.update { st ->
                            if (st.apkUpdate.isPreparingInstall) st
                            else st.copy(apkUpdate = st.apkUpdate.copy(isPreparingInstall = true))
                        }
                    }
                    ApkInstallPhase.InstallerLaunched -> {
                        apkCommitWatchdogJob?.cancel()
                        _uiState.update { st ->
                            st.copy(apkUpdate = st.apkUpdate.copy(isPreparingInstall = false))
                        }
                    }
                    ApkInstallPhase.Installed -> {
                        apkCommitWatchdogJob?.cancel()
                        _uiState.update { st ->
                            st.copy(apkUpdate = st.apkUpdate.copy(isPreparingInstall = false))
                        }
                        ApkInstallStatusBus.resetToIdle()
                    }
                    ApkInstallPhase.Cancelled -> {
                        apkCommitWatchdogJob?.cancel()
                        _uiState.update { st ->
                            st.copy(
                                apkUpdate = st.apkUpdate.copy(isPreparingInstall = false),
                                toastMessage = "Update cancelled",
                            )
                        }
                        ApkInstallStatusBus.resetToIdle()
                    }
                    is ApkInstallPhase.Failed -> {
                        apkCommitWatchdogJob?.cancel()
                        _uiState.update { st ->
                            st.copy(
                                apkUpdate = st.apkUpdate.copy(isPreparingInstall = false),
                                toastMessage = "Couldn't start the update. Try again in a moment.",
                            )
                        }
                        ApkInstallStatusBus.resetToIdle()
                    }
                }
            }
        }
    }

    private data class MediaReady(val uri: String?, val mime: String, val filename: String? = null)

    private suspend fun prepareMediaOrToast(uri: Uri?, allowAnyFile: Boolean = false): MediaReady? {
        if (uri == null) return MediaReady(null, ImagePickerUtil.WEBP_MIME, null)
        val ctx = getApplication<Application>()
        val prep = withContext(Dispatchers.IO) {
            if (allowAnyFile) ImagePickerUtil.prepareChatAttachmentForUpload(ctx, uri)
            else ImagePickerUtil.preparePostMediaForUpload(ctx, uri)
        }
        if (prep is MediaPrepResult.Error) { _uiState.update { it.copy(toastMessage = prep.message) }; return null }
        val ready = prep as MediaPrepResult.Ready
        if (!MyceliumNativeBridge.isNativeLoaded) return MediaReady(null, ready.mime, ready.filename)
        val scrubPayload = JSONObject()
            .put("filename", ready.filename)
            .put("dataBase64", ready.base64)
            .put("mime", ready.mime)
            .put("allowAnyFile", allowAnyFile)
        val resp = ipcIo("main-shell", "media_upload_scrub", scrubPayload)
        if (resp == null || !resp.optBoolean("ok", false)) {
            _uiState.update { it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't process media." } ?: "Couldn't process media.") }
            return null
        }
        val mUri = resp.optString("mediaUri").ifBlank { resp.optString("mycblobSchemeUri") }.takeIf { it.isNotBlank() }
        val mMime = resp.optString("mediaMime").ifBlank { resp.optString("mime", ready.mime) }.ifBlank { ready.mime }
        val mFilename = resp.optString("mediaFilename").ifBlank { ready.filename }
        return MediaReady(mUri, mMime, mFilename)
    }

    private fun fetchRawIpc(window: String, cmd: String, payload: JSONObject): String? {
        if (!MyceliumNativeBridge.isNativeLoaded) return null
        val jsonPayload = payload.toString()
        return MyceliumNativeBridge.dispatchIpcRaw(window, cmd, jsonPayload)
            ?: MyceliumNativeBridge.dispatchIpc(window, cmd, jsonPayload).toString()
    }

    private fun fetchInitialStateOffMain(): ParsedInitialState? {
        if (!MyceliumNativeBridge.isNativeLoaded) return null
        val raw = MyceliumNativeBridge.dispatchIpcRaw("main-shell", "initial_state", "{}")
            ?: MyceliumNativeBridge.dispatchIpc("main-shell", "initial_state", "{}").toString()
        return parseInitialStateJson(raw)
    }

    private suspend fun ipcIo(window: String, cmd: String, payload: JSONObject): JSONObject? = withContext(Dispatchers.IO) {
        if (!MyceliumNativeBridge.isNativeLoaded) null else MyceliumNativeBridge.dispatchIpc(window, cmd, payload.toString())
    }

    private fun launchRefreshIpc(
        cmd: String,
        payload: JSONObject,
        toast: String? = null,
        onError: (() -> Unit)? = null,
    ) {
        viewModelScope.launch {
            val resp = ipcIo("main-shell", cmd, payload)
            if (resp == null || !resp.optBoolean("ok", false)) {
                onError?.invoke()
                _uiState.update { it.copy(toastMessage = resp?.optString("error")?.ifBlank { "Couldn't complete action." } ?: "Couldn't complete action.") }
                return@launch
            }
            if (toast != null) _uiState.update { it.copy(toastMessage = toast) }
            refreshFromRust(urgent = true)
        }
    }

    private fun launchMutationIpc(
        cmd: String,
        payload: JSONObject,
        successToast: String?,
        errorToast: String,
        onSuccess: (() -> Unit)? = null,
    ) {
        viewModelScope.launch {
            val resp = ipcIo("main-shell", cmd, payload)
            if (resp == null || !resp.optBoolean("ok", false)) {
                _uiState.update { it.copy(toastMessage = resp?.optString("error")?.ifBlank { errorToast } ?: errorToast) }
            } else {
                onSuccess?.invoke()
                if (successToast != null) _uiState.update { it.copy(toastMessage = successToast) }
                refreshFromRust(urgent = true)
            }
        }
    }

    private suspend fun mintPostUri(postId: String): String =
        ipcIo("main-shell", "post_link_mint", JSONObject().put("postId", postId))?.optString("uri")?.takeIf { it.isNotBlank() } ?: "myc://post/v1/$postId"

    private fun dispatchProfileUpdateResp(profile: LocalUserProfile, rawAvatarBase64: String? = null, avatarMime: String = ImagePickerUtil.WEBP_MIME, rawBannerBase64: String? = null, bannerMime: String = ImagePickerUtil.WEBP_MIME): JSONObject? {
        if (!MyceliumNativeBridge.isNativeLoaded) return null
        val payload = JSONObject().put("displayName", profile.displayName).put("handle", profile.handle).put("bio", profile.bio)
        if (!rawAvatarBase64.isNullOrBlank()) {
            val avUrl = if (rawAvatarBase64.startsWith("data:")) rawAvatarBase64 else "data:$avatarMime;base64,$rawAvatarBase64"
            payload.put("avatarDataUrl", avUrl).put("avatarBase64", rawAvatarBase64).put("avatarMime", avatarMime)
        }
        if (!rawBannerBase64.isNullOrBlank()) {
            val bnUrl = if (rawBannerBase64.startsWith("data:")) rawBannerBase64 else "data:$bannerMime;base64,$rawBannerBase64"
            payload.put("bannerDataUrl", bnUrl).put("bannerBase64", rawBannerBase64).put("bannerMime", bannerMime)
        }
        return MyceliumNativeBridge.dispatchIpc("main-shell", "profile_update", payload.toString())
    }

    private fun dispatchProfileUpdate(profile: LocalUserProfile, rawAvatarBase64: String? = null, avatarMime: String = ImagePickerUtil.WEBP_MIME, rawBannerBase64: String? = null, bannerMime: String = ImagePickerUtil.WEBP_MIME): Boolean =
        dispatchProfileUpdateResp(profile, rawAvatarBase64, avatarMime, rawBannerBase64, bannerMime)?.optBoolean("ok", false) ?: false

    private fun extractRecoveryCode(resp: JSONObject): String? =
        if (!resp.optBoolean("ok", false)) null else resp.optString("recoveryCode").ifBlank { resp.optString("code") }.takeIf { it.isNotBlank() }

    private fun readSavedAppearanceMode(ctx: Context): AppearanceMode = runCatching {
        AppearanceMode.fromStored(ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString(AppearanceMode.PREF_KEY, null))
    }.getOrDefault(AppearanceMode.SYSTEM)

    private data class PendingNotificationDeepLink(
        val tabName: String?,
        val conversationId: String?,
        val postId: String?,
        val profileId: String?,
        val eventId: String?,
        val openIntro: Boolean,
        val openGroups: Boolean = false,
        val openAirShare: Boolean = false,
        val openCommunityReview: Boolean = false,
    )

    companion object { private const val PREFS_NAME = "mycelium_prefs" }
}

internal data class UiFocusSnapshot(
    val activeConversationId: String,
    val appInForeground: Boolean,
    val visibleUpToTimestampMs: Long?,
    val readReceiptsEnabled: Boolean,
)

internal fun resolveUiFocusSnapshot(
    navStack: NavBackStack,
    appInForeground: Boolean,
    visibleConvId: String = "",
    visibleUpToTs: Long? = null,
    readReceiptsEnabled: Boolean = true,
): UiFocusSnapshot {
    val openThreadId = (navStack.current as? NavRoute.ChatThread)?.conversationId.orEmpty().trim()
    val activeConv = if (appInForeground && openThreadId.isNotBlank() && !openThreadId.startsWith("draft:")) {
        openThreadId
    } else {
        ""
    }
    val visibleTs = if (activeConv.isNotEmpty() && visibleConvId == activeConv) {
        visibleUpToTs?.takeIf { it > 0L }
    } else {
        null
    }
    return UiFocusSnapshot(
        activeConversationId = activeConv,
        appInForeground = appInForeground,
        visibleUpToTimestampMs = visibleTs,
        readReceiptsEnabled = readReceiptsEnabled,
    )
}

private fun MyceliumUiState.withNavStack(next: NavBackStack): MyceliumUiState {
    val current = next.current
    val hasSearch = next.entries.any { it is NavRoute.Search }
    val matchingTree = if (current is NavRoute.PostThread) {
        activeThreadTree?.takeIf { it.focalPostId == current.postId || it.focal?.id == current.postId }
    } else {
        null
    }
    return copy(
        navStack = next,
        selectedTab = next.activeTab,
        searchActive = current is NavRoute.Search,
        searchQuery = if (hasSearch) searchQuery else "",
        searchResults = if (hasSearch) searchResults else SearchSnapshot(),
        activeThreadId = (current as? NavRoute.ChatThread)?.conversationId,
        activeThreadPostId = (current as? NavRoute.PostThread)?.postId,
        activeThreadTree = matchingTree,
        inspectedFriendProfileId = (current as? NavRoute.UserProfile)?.peerId,
        focusedEventId = (current as? NavRoute.EventFocus)?.eventId,
        replyingToMessage = if (current is NavRoute.ChatThread && current.conversationId == activeThreadId) {
            replyingToMessage
        } else {
            null
        },
    )
}

internal fun mergeParsedUiState(
    cur: MyceliumUiState,
    parsed: ParsedInitialState,
    draftConversation: ConversationSummary? = null,
    threadCacheByPostId: Map<String, ThreadTreeSnapshot> = emptyMap(),
): MyceliumUiState {
    val lp = parsed.localProfile
    val nextRelay = lp?.relayAddrs?.firstOrNull { it.isNotBlank() }
        ?: parsed.relayAddrs.firstOrNull { it.isNotBlank() }
        ?: cur.homeRelayAddr
    val nextRootId = parsed.localRootId.ifBlank { parsed.rootId.ifBlank { cur.localRootId } }
    val nextPeerId = parsed.localPeerId.ifBlank { cur.localPeerId }

    val navProfileIds = cur.navStack.entries
        .filterIsInstance<NavRoute.UserProfile>()
        .map { it.peerId }
        .toSet()
    val retainedStubs = ArrayList<FriendProfile>()
    val seenProfileKeys = HashSet<String>()
    for (peer in parsed.peers) {
        seenProfileKeys.add(peer.id)
        if (peer.rootId.isNotBlank()) seenProfileKeys.add(peer.rootId)
    }
    val blockedRootLowerSet = buildSet {
        parsed.blockedRootIds.forEach { if (it.isNotBlank()) add(it.trim().lowercase()) }
        parsed.blockedAccounts.filter { it.isBlocked && it.rootId.isNotBlank() }.forEach { add(it.rootId.trim().lowercase()) }
    }
    for (prev in cur.profiles) {
        if (prev.isFriend || prev.isBlocked) continue
        if (prev.id.lowercase() in blockedRootLowerSet || (prev.rootId.isNotBlank() && prev.rootId.lowercase() in blockedRootLowerSet)) continue
        val referencedInStack = prev.id in navProfileIds ||
            (prev.rootId.isNotBlank() && prev.rootId in navProfileIds)
        if (!referencedInStack) continue
        val alreadyInParsed = prev.id in seenProfileKeys ||
            (prev.rootId.isNotBlank() && prev.rootId in seenProfileKeys)
        if (!alreadyInParsed) {
            retainedStubs.add(prev)
            seenProfileKeys.add(prev.id)
            if (prev.rootId.isNotBlank()) seenProfileKeys.add(prev.rootId)
        }
    }
    val nextProfiles = if (retainedStubs.isEmpty()) parsed.peers else parsed.peers + retainedStubs

    val allParsedConvs = parsed.conversations + parsed.archivedConversations
    val promotedNavStack = cur.navStack.entries.fold(cur.navStack) { stack, route ->
        if (route is NavRoute.ChatThread && route.conversationId.startsWith("draft:dm:")) {
            val draft = route.draftConversation ?: draftConversation?.takeIf { it.id == route.conversationId }
            val draftTarget = route.conversationId.removePrefix("draft:dm:").trim()
            val draftRoot = draft?.partnerRootId?.trim().orEmpty()
            val draftPeer = draft?.partnerPeerId?.trim().orEmpty()
            val draftHandle = draft?.partnerHandle?.trim()?.removePrefix("@").orEmpty()
            val matched = allParsedConvs.find { conv ->
                conv.kind == "dm" && (
                    (draftRoot.isNotBlank() && (conv.partnerRootId == draftRoot || conv.partnerPeerId == draftRoot || draftRoot in conv.participantPeerIds)) ||
                        (draftPeer.isNotBlank() && (conv.partnerPeerId == draftPeer || draftPeer in conv.participantPeerIds)) ||
                        (draftTarget.isNotBlank() && (conv.partnerRootId == draftTarget || conv.partnerPeerId == draftTarget || draftTarget in conv.participantPeerIds)) ||
                        (draftHandle.isNotBlank() && !conv.partnerHandle.isNullOrBlank() && conv.partnerHandle.trim().removePrefix("@").equals(draftHandle, ignoreCase = true))
                    )
            }
            if (matched != null) stack.replaceChatThreadId(route.conversationId, matched.id) else stack
        } else {
            stack
        }
    }

    val nextLocalWalls = lp?.wallPosts ?: cur.localWallNotes
    val nextNavStack = promotedNavStack.popAllMatching { route ->
        when (route) {
            is NavRoute.UserProfile -> {
                val isSelf = route.peerId == LOCAL_PROFILE_ID ||
                    (nextPeerId.isNotBlank() && route.peerId == nextPeerId) ||
                    (nextRootId.isNotBlank() && route.peerId == nextRootId)
                if (isSelf) {
                    false
                } else {
                    val matched = nextProfiles.find { p ->
                        p.id == route.peerId || (p.rootId.isNotBlank() && p.rootId == route.peerId)
                    }
                    matched == null ||
                        matched.isBlocked ||
                        route.peerId.lowercase() in blockedRootLowerSet ||
                        (matched.rootId.isNotBlank() && matched.rootId.lowercase() in blockedRootLowerSet)
                }
            }
            is NavRoute.ChatThread -> {
                val id = route.conversationId
                val exists = parsed.conversations.any { it.id == id } ||
                    parsed.archivedConversations.any { it.id == id } ||
                    route.draftConversation != null ||
                    draftConversation?.id == id
                !exists
            }
            is NavRoute.EventFocus -> {
                val wasInCur = cur.events.any { it.eventId == route.eventId }
                val deletedInParsed = parsed.gatherings.any { it.eventId == route.eventId && it.isDeleted }
                (wasInCur && parsed.gatherings.none { it.eventId == route.eventId }) || deletedInParsed
            }
            is NavRoute.PostThread -> {
                val wasInCur = cur.posts.any { it.id == route.postId } ||
                    cur.localWallNotes.any { it.id == route.postId } ||
                    cur.profiles.any { p -> p.wallPosts.any { it.id == route.postId } }
                val inParsed = parsed.posts.any { it.id == route.postId } ||
                    nextLocalWalls.any { it.id == route.postId } ||
                    nextProfiles.any { p -> p.wallPosts.any { it.id == route.postId } }
                val deletedInParsed = parsed.posts.any { it.id == route.postId && it.isDeleted } ||
                    nextLocalWalls.any { it.id == route.postId && it.isDeleted } ||
                    nextProfiles.any { p -> p.wallPosts.any { it.id == route.postId && it.isDeleted } }
                (wasInCur && !inParsed) || deletedInParsed
            }
            else -> false
        }
    }
    val navSynced = cur.withNavStack(nextNavStack)
    val keepEventFocusCleared = cur.navStack.current is NavRoute.EventFocus &&
        nextNavStack.current == cur.navStack.current &&
        cur.focusedEventId == null
    val nextDest = nextNavStack.current
    val resolvedThreadTree = if (nextDest is NavRoute.PostThread && navSynced.activeThreadTree == null) {
        threadCacheByPostId[nextDest.postId]?.takeIf { it.focal != null }
            ?: parsed.posts.find { it.id == nextDest.postId }?.let { p ->
                ThreadTreeSnapshot(nextDest.postId, p.rootPostId ?: nextDest.postId, focal = p)
            }
            ?: nextLocalWalls.find { it.id == nextDest.postId }?.toFeedPost()?.let { p ->
                ThreadTreeSnapshot(nextDest.postId, nextDest.postId, focal = p)
            }
            ?: nextProfiles.firstNotNullOfOrNull { prof -> prof.wallPosts.find { it.id == nextDest.postId } }?.toFeedPost()?.let { p ->
                ThreadTreeSnapshot(nextDest.postId, nextDest.postId, focal = p)
            }
    } else {
        navSynced.activeThreadTree
    }
    val enrichedCelebration = cur.connectedCelebration?.let { celeb ->
        val matched = nextProfiles.firstOrNull { p ->
            (celeb.rootId.isNotBlank() && (p.rootId.equals(celeb.rootId, ignoreCase = true) || p.id.equals(celeb.rootId, ignoreCase = true))) ||
                (celeb.peerId.isNotBlank() && (p.id.equals(celeb.peerId, ignoreCase = true) || p.rootId.equals(celeb.peerId, ignoreCase = true))) ||
                (celeb.handle.isNotBlank() && canonicalHandleKey(p.canonicalHandle, p.handle) == canonicalHandleKey(null, celeb.handle))
        }
        if (matched != null) {
            celeb.copy(
                peerId = matched.id.ifBlank { celeb.peerId },
                rootId = matched.rootId.ifBlank { celeb.rootId },
                handle = matched.handle.ifBlank { celeb.handle },
                shortTag = matched.shortTag.ifBlank { celeb.shortTag },
                displayName = matched.displayName.ifBlank { celeb.displayName },
                avatarDataUrl = matched.avatarDataUrl ?: celeb.avatarDataUrl,
                avatarColorHex = matched.avatarColorHex,
            )
        } else {
            celeb
        }
    }
    return navSynced.copy(
        focusedEventId = if (keepEventFocusCleared) null else navSynced.focusedEventId,
        activeThreadTree = resolvedThreadTree,
        connectedCelebration = enrichedCelebration,
        localHandle = lp?.handle?.takeIf { it.isNotBlank() } ?: parsed.localHandle.ifBlank { cur.localHandle },
        localCanonicalHandle = lp?.canonicalHandle ?: cur.localCanonicalHandle,
        localPeerId = nextPeerId,
        localRootId = nextRootId,
        localShortTag = lp?.shortTag?.takeIf { it.isNotBlank() } ?: cur.localShortTag,
        rootId = parsed.rootId.ifBlank { parsed.localRootId.ifBlank { cur.rootId } },
        deviceId = parsed.deviceId.ifBlank { cur.deviceId },
        deviceEpoch = parsed.deviceEpoch,
        linkedDevices = parsed.linkedDevices,
        localDisplayName = lp?.displayName?.takeIf { it.isNotBlank() } ?: cur.localDisplayName,
        localBio = lp?.bio ?: cur.localBio, localAvatarBase64 = lp?.avatarDataUrl ?: cur.localAvatarBase64,
        localBannerBase64 = lp?.bannerDataUrl ?: cur.localBannerBase64,
        localAvatarColorHex = lp?.avatarColorHex ?: cur.localAvatarColorHex,
        hasBackup = lp?.hasBackup ?: cur.hasBackup,
        backupRevision = lp?.backupRevision ?: cur.backupRevision, localWallNotes = lp?.wallPosts ?: cur.localWallNotes,
        homeRelayAddr = nextRelay,
        posts = parsed.posts, conversations = parsed.conversations,
        archivedConversations = parsed.archivedConversations,
        chatMessages = parsed.chatMessages, events = parsed.gatherings, profiles = nextProfiles,
        introductions = parsed.introductions,
        pendingFriendInvites = parsed.pendingFriendInvites,
        pendingGroupInductions = parsed.pendingGroupInductions,
        mutedHandles = parsed.mutedHandles, mutedRootIds = parsed.mutedRootIds,
        blockedRootIds = parsed.blockedRootIds,
        blockedAccounts = parsed.blockedAccounts,
        reviewOptedIn = parsed.reviewOptedIn,
        pendingReviewCount = parsed.pendingReviewCount,
        myReachRestrictionTier = parsed.myReachRestrictionTier,
        myRestrictionExpiresAtMs = parsed.myRestrictionExpiresAtMs,
        meshClockOffsetMs = parsed.meshClockOffsetMs,
        privacySettings = parsed.privacySettings,
        emojiPreferences = parsed.emojiPreferences,
        emojiCatalog = if (cur.emojiCatalogVariantSlot == parsed.emojiPreferences.variantSlot) cur.emojiCatalog else emptyList(),
        emojiCatalogVariantSlot = if (cur.emojiCatalogVariantSlot == parsed.emojiPreferences.variantSlot) cur.emojiCatalogVariantSlot else -1,
        groups = parsed.groups,
        localBoardOptedIn = parsed.localBoardOptedIn,
        localDefaultPseudonymous = parsed.localDefaultPseudonymous,
        airShare = parsed.airShare,
        airShareQrMatrix = if (parsed.airShare.receiveWindow == null) null else cur.airShareQrMatrix,
        airShareQrEncodeFailed = if (parsed.airShare.receiveWindow == null) false else cur.airShareQrEncodeFailed,
        feedFilter = if (!parsed.localBoardOptedIn && cur.feedFilter == FeedFilter.LOCAL) FeedFilter.FOLLOWING else navSynced.feedFilter,
    )
}

private fun extractBleLinkIdHexFromVirtualAddr(rawAddr: String): String? {
    val clean = rawAddr.trim().lowercase()
    val host = if (clean.startsWith("[")) clean.substringAfter("[").substringBefore("]") else return null
    if (!host.startsWith("fd4d:5943:424c:4500:")) return null
    val parts = host.split("::")
    if (parts.size > 2) return null
    val left = parts[0].split(":").filter { it.isNotEmpty() }
    val right = if (parts.size == 2) parts[1].split(":").filter { it.isNotEmpty() } else emptyList()
    val missing = 8 - left.size - right.size
    if (missing < 0) return null
    val hextets = left + List(missing) { "0" } + right
    if (hextets.size != 8) return null
    return buildString(16) {
        for (i in 4 until 8) {
            val h = hextets[i]
            if (h.length > 4 || h.any { it !in '0'..'9' && it !in 'a'..'f' }) return null
            append(h.padStart(4, '0'))
        }
    }
}

internal fun isNearbyBlePeerAlreadyFriend(
    ble: NearbyBleFriend,
    profiles: List<FriendProfile>,
): Boolean {
    val bleLink = ble.bleLinkIdHex.trim().lowercase().removePrefix("0x")
    val bleHandle = ble.handle.trim().removePrefix("@").removeSuffix(".myc").lowercase()
    val bleTag = ble.shortTag.trim().removePrefix("#").lowercase().take(4)
    return profiles.any { prof ->
        if (!prof.isFriend) return@any false
        if (bleLink.isNotEmpty() && (
                prof.id.equals(bleLink, ignoreCase = true) ||
                    prof.rootId.equals(bleLink, ignoreCase = true) ||
                    prof.relayAddrs.any { addr -> extractBleLinkIdHexFromVirtualAddr(addr) == bleLink }
                )
        ) {
            return@any true
        }
        val profHandle = prof.handle.trim().removePrefix("@").removeSuffix(".myc").lowercase()
        val profTag = prof.shortTag.trim().removePrefix("#").lowercase()
        bleHandle.isNotBlank() &&
            profHandle.isNotBlank() &&
            bleHandle == profHandle &&
            bleTag.isNotBlank() &&
            profTag.isNotBlank() &&
            bleTag == profTag
    }
}

internal fun filterUnpairedNearbyBleFriends(
    nearby: List<NearbyBleFriend>,
    profiles: List<FriendProfile>,
): List<NearbyBleFriend> = nearby.filterNot { isNearbyBlePeerAlreadyFriend(it, profiles) }

internal fun applyOptimisticRsvp(
    events: List<GatheringEvent>,
    eventId: String,
    status: String,
): List<GatheringEvent> = events.map { ev ->
    if (ev.eventId != eventId) ev
    else {
        val prev = ev.myRsvp
        val goingDelta = when {
            prev != "going" && status == "going" -> 1
            prev == "going" && status != "going" -> -1
            else -> 0
        }
        val maybeDelta = when {
            prev != "maybe" && status == "maybe" -> 1
            prev == "maybe" && status != "maybe" -> -1
            else -> 0
        }
        val notGoingDelta = when {
            prev != "not_going" && status == "not_going" -> 1
            prev == "not_going" && status != "not_going" -> -1
            else -> 0
        }
        ev.copy(
            myRsvp = status,
            goingCount = (ev.goingCount + goingDelta).coerceAtLeast(0),
            maybeCount = (ev.maybeCount + maybeDelta).coerceAtLeast(0),
            notGoingCount = (ev.notGoingCount + notGoingDelta).coerceAtLeast(0),
        )
    }
}

internal fun applyOptimisticRemoveFriend(
    profiles: List<FriendProfile>,
    profileId: String,
): List<FriendProfile> = profiles.map { prof ->
    if (prof.id == profileId || (prof.rootId.isNotBlank() && prof.rootId == profileId)) {
        prof.copy(isFriend = false, isFollowing = false)
    } else {
        prof
    }
}

internal fun applyOptimisticChatReaction(
    messages: List<ChatMessage>,
    messageId: String,
    emoji: String,
    added: Boolean,
): List<ChatMessage> = messages.map { msg ->
    if (msg.id != messageId) msg
    else {
        val hasMine = emoji in msg.myReactions
        if (added == hasMine) return@map msg
        val nextMyReactions = if (added) msg.myReactions + emoji else msg.myReactions.filterNot { it == emoji }
        val nextReactions = msg.reactions.toMutableMap()
        val curCount = nextReactions[emoji] ?: 0
        if (added) {
            nextReactions[emoji] = curCount + 1
        } else if (curCount <= 1) {
            nextReactions.remove(emoji)
        } else {
            nextReactions[emoji] = curCount - 1
        }
        msg.copy(
            reactions = nextReactions,
            myReactions = nextMyReactions,
        )
    }
}

internal fun applyAuthoritativeChatReaction(
    messages: List<ChatMessage>,
    messageId: String,
    reactions: Map<String, Int>,
    myReactions: List<String>,
): List<ChatMessage> = messages.map { msg ->
    if (msg.id != messageId) msg
    else msg.copy(reactions = reactions, myReactions = myReactions)
}

private fun normalizeBaseHandleLookup(raw: String?): String =
    raw?.trim()?.removePrefix("@")?.substringBefore('#')?.removeSuffix(".myc")?.trim()?.lowercase().orEmpty()

private fun extractHandleShortTag(rawHandle: String?, explicitShortTag: String?): String {
    val fromHandle = rawHandle?.trim()?.substringAfter('#', "")?.trim()?.removePrefix("#").orEmpty()
    val chosen = fromHandle.ifBlank { explicitShortTag?.trim()?.removePrefix("#").orEmpty() }
    return chosen.lowercase()
}

internal fun resolveOpenUserProfileState(
    st: MyceliumUiState,
    peerId: String? = null,
    handle: String? = null,
    displayName: String? = null,
    avatarDataUrl: String? = null,
    rootId: String? = null,
    shortTag: String? = null,
    avatarColorHex: Long? = null,
): MyceliumUiState? {
    val pid = peerId?.trim().orEmpty()
    val rid = rootId?.trim().orEmpty()
    val rawHandle = handle?.trim().orEmpty()
    val normH = normalizeBaseHandleLookup(rawHandle)
    val explicitTag = extractHandleShortTag(rawHandle, shortTag)
    val normLocalH = normalizeBaseHandleLookup(st.localHandle)
    val effectiveLocalRoot = st.localRootId.ifBlank { st.rootId }
    val localTag = st.localShortTag.trim().removePrefix("#").lowercase()

    val isExplicitSelf = pid == LOCAL_PROFILE_ID ||
        pid == "local-self" ||
        (pid.isNotBlank() && (
            (st.localPeerId.isNotBlank() && pid.equals(st.localPeerId, ignoreCase = true)) ||
                (effectiveLocalRoot.isNotBlank() && pid.equals(effectiveLocalRoot, ignoreCase = true))
            )) ||
        (rid.isNotBlank() && (
            (effectiveLocalRoot.isNotBlank() && rid.equals(effectiveLocalRoot, ignoreCase = true)) ||
                (st.localPeerId.isNotBlank() && rid.equals(st.localPeerId, ignoreCase = true))
            ))
    val hasExplicitCryptoId = pid.isNotBlank() || rid.isNotBlank()

    val isSelf = when {
        isExplicitSelf -> true
        // Explicit non-matching peerId or rootId proves this is a different cryptographic identity,
        // even when two users share the same base handle (e.g. @alice#7ccf vs @alice#25bb).
        hasExplicitCryptoId -> false
        normH.isNotBlank() && normLocalH.isNotBlank() && normH == normLocalH -> {
            if (explicitTag.isNotBlank()) {
                localTag.isNotBlank() && explicitTag == localTag
            } else {
                st.profiles.none { p ->
                    val isLocalEntry = (effectiveLocalRoot.isNotBlank() && p.rootId.equals(effectiveLocalRoot, ignoreCase = true)) ||
                        (st.localPeerId.isNotBlank() && p.id.equals(st.localPeerId, ignoreCase = true))
                    !isLocalEntry && normalizeBaseHandleLookup(p.handle) == normH
                }
            }
        }
        else -> false
    }

    if (isSelf) {
        return st.withNavStack(st.navStack.push(NavRoute.UserProfile(LOCAL_PROFILE_ID)))
    }

    val existing = if (hasExplicitCryptoId) {
        st.profiles.find { p ->
            (rid.isNotBlank() && (p.rootId.equals(rid, ignoreCase = true) || p.id.equals(rid, ignoreCase = true))) ||
                (pid.isNotBlank() && (p.id.equals(pid, ignoreCase = true) || (p.rootId.isNotBlank() && p.rootId.equals(pid, ignoreCase = true))))
        }
    } else if (normH.isNotBlank()) {
        st.profiles.find { p ->
            normalizeBaseHandleLookup(p.handle) == normH && (
                explicitTag.isBlank() ||
                    p.shortTag.trim().removePrefix("#").lowercase() == explicitTag
                )
        }
    } else {
        null
    }

    val targetId = existing?.id ?: pid.ifBlank { rid.ifBlank { if (normH.isNotBlank()) "handle:$normH" else "" } }
    if (targetId.isBlank()) return null

    val withStub = if (existing == null) {
        val baseRawHandle = rawHandle.substringBefore('#').trim()
        val cleanHandle = when {
            baseRawHandle.isBlank() -> ""
            baseRawHandle.startsWith("@") -> baseRawHandle
            else -> "@$baseRawHandle"
        }
        val cleanName = displayName?.trim()?.takeIf { it.isNotBlank() }
            ?: baseRawHandle.removePrefix("@").ifBlank { "Profile" }
        val stub = FriendProfile(
            id = targetId,
            rootId = rid,
            handle = cleanHandle,
            shortTag = explicitTag.ifBlank { shortTag?.trim()?.removePrefix("#")?.lowercase().orEmpty() },
            displayName = cleanName,
            avatarDataUrl = avatarDataUrl,
            isFriend = false,
            isFollowing = false,
            avatarColorHex = avatarColorHex ?: DefaultAvatarSeedColor,
        )
        val updated = if (st.profiles.any { it.id == stub.id }) st.profiles else st.profiles + stub
        st.copy(profiles = updated)
    } else {
        st
    }
    return withStub.withNavStack(withStub.navStack.push(NavRoute.UserProfile(targetId)))
}

internal fun applyOptimisticLocalProfileUpdate(
    st: MyceliumUiState,
    displayName: String? = null,
    bio: String? = null,
    avatarDataUrl: String? = null,
    bannerDataUrl: String? = null,
): MyceliumUiState {
    val effectiveLocalRoot = st.localRootId.ifBlank { st.rootId }
    fun isLocalAuthor(isFromMe: Boolean, peerId: String, rootId: String): Boolean =
        isFromMe ||
            (effectiveLocalRoot.isNotBlank() && (rootId.equals(effectiveLocalRoot, ignoreCase = true) || peerId.equals(effectiveLocalRoot, ignoreCase = true))) ||
            (st.localPeerId.isNotBlank() && peerId.equals(st.localPeerId, ignoreCase = true))

    fun updateQuoted(q: QuotedPostPreview?): QuotedPostPreview? {
        if (q == null) return null
        return if (isLocalAuthor(false, q.peerId, q.rootId)) {
            q.copy(
                displayName = displayName ?: q.displayName,
                avatarDataUrl = avatarDataUrl ?: q.avatarDataUrl,
            )
        } else {
            q
        }
    }

    fun updatePost(p: FeedPost): FeedPost {
        val nextQuoted = updateQuoted(p.quotedPost)
        val selfAuthored = isLocalAuthor(p.isFromMe, p.peerId, p.rootId)
        val selfReposter = !p.repostedByPeerId.isNullOrBlank() && isLocalAuthor(false, p.repostedByPeerId, "")
        return if (selfAuthored || selfReposter || nextQuoted != p.quotedPost) {
            p.copy(
                displayName = if (selfAuthored && displayName != null) displayName else p.displayName,
                avatarDataUrl = if (selfAuthored && avatarDataUrl != null) avatarDataUrl else p.avatarDataUrl,
                repostedByDisplayName = if (selfReposter && displayName != null) displayName else p.repostedByDisplayName,
                quotedPost = nextQuoted,
            )
        } else {
            p
        }
    }

    val nextTree = st.activeThreadTree?.let { tree ->
        tree.copy(
            focal = tree.focal?.let(::updatePost),
            ancestors = tree.ancestors.map(::updatePost),
            replies = tree.replies.map { r -> r.copy(post = updatePost(r.post)) },
        )
    }
    fun updateWallNote(note: WallNote): WallNote =
        if (isLocalAuthor(false, note.authorPeerId, note.authorRootId)) {
            note.copy(
                authorName = displayName ?: note.authorName,
                authorAvatarDataUrl = avatarDataUrl ?: note.authorAvatarDataUrl,
            )
        } else {
            note
        }
    val nextWallNotes = st.localWallNotes.map(::updateWallNote)
    val nextProfiles = st.profiles.map { prof ->
        if (prof.wallPosts.any { isLocalAuthor(false, it.authorPeerId, it.authorRootId) }) {
            prof.copy(wallPosts = prof.wallPosts.map(::updateWallNote))
        } else {
            prof
        }
    }
    return st.copy(
        localDisplayName = displayName ?: st.localDisplayName,
        localBio = bio ?: st.localBio,
        localAvatarBase64 = avatarDataUrl ?: st.localAvatarBase64,
        localBannerBase64 = bannerDataUrl ?: st.localBannerBase64,
        posts = st.posts.map(::updatePost),
        activeThreadTree = nextTree,
        localWallNotes = nextWallNotes,
        profiles = nextProfiles,
    )
}

internal fun resolveWallNoteTargetPeerId(st: MyceliumUiState, postId: String): String? {
    st.localWallNotes.find { it.id == postId }?.let { note ->
        return note.targetPeerId.ifBlank { st.localPeerId }
    }
    for (prof in st.profiles) {
        prof.wallPosts.find { it.id == postId }?.let { note ->
            return note.targetPeerId.ifBlank { prof.id }
        }
    }
    st.activeThreadTree?.focal?.takeIf { it.id == postId && !it.targetWallPeerId.isNullOrBlank() }?.let { focal ->
        return focal.targetWallPeerId
    }
    return null
}

internal fun applyOptimisticPostLike(
    st: MyceliumUiState,
    postId: String,
    liked: Boolean,
): MyceliumUiState {
    fun updatePost(p: FeedPost): FeedPost {
        if (p.id != postId && !(p.isPureRepost && p.repostOfId == postId)) return p
        if (p.isLikedByMe == liked) return p
        val nextCount = (p.likeCount + if (liked) 1 else -1).coerceAtLeast(0)
        val nextMine = if (liked) {
            if ("❤️" in p.myReactions) p.myReactions else p.myReactions + "❤️"
        } else {
            p.myReactions.filterNot { it == "❤️" }
        }
        return p.copy(
            isLikedByMe = liked,
            likeCount = nextCount,
            myReactions = nextMine,
        )
    }

    fun updateWallNote(n: WallNote): WallNote {
        if (n.id != postId) return n
        if (n.isLikedByMe == liked) return n
        val nextCount = (n.likeCount + if (liked) 1 else -1).coerceAtLeast(0)
        val nextMine = if (liked) {
            if ("❤️" in n.myReactions) n.myReactions else n.myReactions + "❤️"
        } else {
            n.myReactions.filterNot { it == "❤️" }
        }
        val nextReactions = n.reactions.toMutableMap()
        if (liked) {
            nextReactions["❤️"] = (nextReactions["❤️"] ?: 0) + 1
        } else {
            val prev = nextReactions["❤️"] ?: 0
            if (prev <= 1) nextReactions.remove("❤️") else nextReactions["❤️"] = prev - 1
        }
        return n.copy(
            isLikedByMe = liked,
            likeCount = nextCount,
            myReactions = nextMine,
            reactions = nextReactions,
        )
    }

    val nextTree = st.activeThreadTree?.let { tree ->
        tree.copy(
            focal = tree.focal?.let(::updatePost),
            ancestors = tree.ancestors.map(::updatePost),
            replies = tree.replies.map { r -> r.copy(post = updatePost(r.post)) },
        )
    }
    val nextLocalWalls = st.localWallNotes.map(::updateWallNote)
    val nextProfiles = st.profiles.map { prof ->
        if (prof.wallPosts.any { it.id == postId }) {
            prof.copy(wallPosts = prof.wallPosts.map(::updateWallNote))
        } else {
            prof
        }
    }
    return st.copy(
        posts = st.posts.map(::updatePost),
        activeThreadTree = nextTree,
        localWallNotes = nextLocalWalls,
        profiles = nextProfiles,
    )
}

internal fun applyOptimisticContextNoteRating(
    st: MyceliumUiState,
    postId: String,
    noteId: String,
    rating: String,
): MyceliumUiState {
    fun updateNote(n: ContextNoteUi): ContextNoteUi {
        if (n.noteId != noteId) return n
        val prev = n.myRating
        if (prev == rating) return n
        var helpful = n.helpfulCount
        var somewhat = n.somewhatCount
        var notHelpful = n.notHelpfulCount
        when (prev) {
            "helpful" -> helpful = (helpful - 1).coerceAtLeast(0)
            "somewhat" -> somewhat = (somewhat - 1).coerceAtLeast(0)
            "not_helpful" -> notHelpful = (notHelpful - 1).coerceAtLeast(0)
        }
        when (rating) {
            "helpful" -> helpful += 1
            "somewhat" -> somewhat += 1
            "not_helpful" -> notHelpful += 1
        }
        return n.copy(
            helpfulCount = helpful,
            somewhatCount = somewhat,
            notHelpfulCount = notHelpful,
            myRating = rating,
        )
    }

    fun updatePost(p: FeedPost): FeedPost {
        if (p.id != postId && p.canonicalPostId() != postId) return p
        return p.copy(
            contextNote = p.contextNote?.let(::updateNote),
            proposedContextNotes = p.proposedContextNotes.map(::updateNote),
        )
    }

    val nextTree = st.activeThreadTree?.let { tree ->
        tree.copy(
            focal = tree.focal?.let(::updatePost),
            ancestors = tree.ancestors.map(::updatePost),
            replies = tree.replies.map { r -> r.copy(post = updatePost(r.post)) },
        )
    }
    return st.copy(
        posts = st.posts.map(::updatePost),
        activeThreadTree = nextTree,
    )
}

internal fun applyOptimisticPostRepost(
    st: MyceliumUiState,
    postId: String,
    reposted: Boolean,
): MyceliumUiState {
    fun updatePost(p: FeedPost): FeedPost {
        if (p.id != postId && !(p.isPureRepost && p.repostOfId == postId)) return p
        if (p.isRepostedByMe == reposted) return p
        val nextCount = (p.repostCount + if (reposted) 1 else -1).coerceAtLeast(0)
        return p.copy(
            isRepostedByMe = reposted,
            repostCount = nextCount,
        )
    }

    fun updateWallNote(n: WallNote): WallNote {
        if (n.id != postId) return n
        if (n.isRepostedByMe == reposted) return n
        val nextCount = (n.repostCount + if (reposted) 1 else -1).coerceAtLeast(0)
        return n.copy(
            isRepostedByMe = reposted,
            repostCount = nextCount,
        )
    }

    val nextTree = st.activeThreadTree?.let { tree ->
        tree.copy(
            focal = tree.focal?.let(::updatePost),
            ancestors = tree.ancestors.map(::updatePost),
            replies = tree.replies.map { r -> r.copy(post = updatePost(r.post)) },
        )
    }
    val nextLocalWalls = st.localWallNotes.map(::updateWallNote)
    val nextProfiles = st.profiles.map { prof ->
        if (prof.wallPosts.any { it.id == postId }) {
            prof.copy(wallPosts = prof.wallPosts.map(::updateWallNote))
        } else {
            prof
        }
    }
    return st.copy(
        posts = st.posts.map(::updatePost),
        activeThreadTree = nextTree,
        localWallNotes = nextLocalWalls,
        profiles = nextProfiles,
    )
}

internal fun handleThreadLoadFailure(
    st: MyceliumUiState,
    postId: String,
    threadCacheByPostId: MutableMap<String, ThreadTreeSnapshot>? = null,
): MyceliumUiState {
    if (st.activeThreadPostId != postId || st.activeThreadTree?.focal != null) {
        return st
    }
    threadCacheByPostId?.remove(postId)
    val nextStack = st.navStack.popAllMatching { it is NavRoute.PostThread && it.postId == postId }
    val updated = st.withNavStack(nextStack).copy(toastMessage = "Couldn't load thread.")
    val nextDest = updated.navStack.current
    return if (nextDest is NavRoute.PostThread && updated.activeThreadTree == null) {
        val fallback = threadCacheByPostId?.get(nextDest.postId)?.takeIf { it.focal != null }
            ?: updated.posts.find { it.id == nextDest.postId }?.let { p ->
                ThreadTreeSnapshot(nextDest.postId, p.rootPostId ?: nextDest.postId, focal = p)
            }
            ?: updated.localWallNotes.find { it.id == nextDest.postId }?.toFeedPost()?.let { p ->
                ThreadTreeSnapshot(nextDest.postId, nextDest.postId, focal = p)
            }
            ?: updated.profiles.firstNotNullOfOrNull { prof -> prof.wallPosts.find { it.id == nextDest.postId } }?.toFeedPost()?.let { p ->
                ThreadTreeSnapshot(nextDest.postId, nextDest.postId, focal = p)
            }
        updated.copy(activeThreadTree = fallback)
    } else {
        updated
    }
}

internal fun canLocallyEditChatMessage(
    chatMessages: List<ChatMessage>,
    conversationId: String,
    messageId: String,
): Boolean {
    val msg = chatMessages.find { it.id == messageId && it.channel == conversationId }
        ?: chatMessages.find { it.id == messageId }
    if (msg != null && (!msg.isFromMe || !msg.canEdit || msg.isDeleted)) return false
    return true
}

internal fun canLocallyDeleteChatMessage(
    chatMessages: List<ChatMessage>,
    conversationId: String,
    messageId: String,
): Boolean {
    val msg = chatMessages.find { it.id == messageId && it.channel == conversationId }
        ?: chatMessages.find { it.id == messageId }
    if (msg != null && (!msg.isFromMe || !msg.canDelete || msg.isDeleted)) return false
    return true
}

internal const val RECOVERY_INVALID_RELAY_ERROR =
    "Couldn't use that relay address. Check the format and try again."

internal sealed class OnboardingRelayPreflight {
    data object UseDefault : OnboardingRelayPreflight()
    data class Applied(val relayAddr: String) : OnboardingRelayPreflight()
    data class Invalid(val message: String) : OnboardingRelayPreflight()
}

internal fun applyOnboardingCustomRelay(
    rawCustomRelay: String,
    dispatchUpdateRelay: (relayAddr: String) -> Boolean,
): OnboardingRelayPreflight {
    val cleanRelay = rawCustomRelay.trim()
    if (cleanRelay.isEmpty()) return OnboardingRelayPreflight.UseDefault
    return if (dispatchUpdateRelay(cleanRelay)) {
        OnboardingRelayPreflight.Applied(cleanRelay)
    } else {
        OnboardingRelayPreflight.Invalid(RECOVERY_INVALID_RELAY_ERROR)
    }
}

internal fun sanitizeFilename(rawName: String?): String? {
    val leaf = rawName
        ?.trim()
        ?.substringAfterLast('/')
        ?.substringAfterLast('\\')
        ?.replace(Regex("[\\\\/:*?\"<>|\\u0000-\\u001F]"), "_")
        ?.trim()
        ?.trimStart('.')
        ?.take(120)
    return leaf?.takeIf { it.isNotBlank() && it != "." && it != ".." }
}

internal fun deriveSafeAirShareFilename(titleHint: String?, cid: String): String =
    sanitizeFilename(titleHint) ?: "airshare-${cid.trim().take(8).ifBlank { "item" }}.bin"

private val MYC_PAIR_URI_REGEX = Regex("myc://pair/v1/([A-Za-z0-9_=-]+)")
private val FRAGMENT_PAIR_URI_REGEX = Regex("#pair/v1/([A-Za-z0-9_=-]+)")

internal fun extractInvitePairUri(raw: String?): String? {
    val text = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
    MYC_PAIR_URI_REGEX.find(text)?.groupValues?.getOrNull(1)?.takeIf { it.isNotEmpty() }?.let { token ->
        return "myc://pair/v1/$token"
    }
    FRAGMENT_PAIR_URI_REGEX.find(text)?.groupValues?.getOrNull(1)?.takeIf { it.isNotEmpty() }?.let { token ->
        return "myc://pair/v1/$token"
    }
    return null
}

internal fun isNonSelfInviteUri(
    candidateUri: String?,
    ownInviteUri: String?,
    ownShareUrl: String? = null,
): Boolean {
    val candidate = extractInvitePairUri(candidateUri) ?: return false
    val ownFromUri = extractInvitePairUri(ownInviteUri)
    val ownFromShare = extractInvitePairUri(ownShareUrl)
    return candidate != ownFromUri && candidate != ownFromShare
}

internal fun buildViralInviteShareText(shareUrl: String): String =
    "Hey, let's connect on Mycelium! Install the app and tap or paste my invite link:\n${shareUrl.trim()}"

internal fun computeUnreadMessagesBadgeCount(
    activeConversations: List<ConversationSummary>,
): Int = activeConversations.sumOf { it.unreadCount.coerceAtLeast(0) }

internal fun computePendingFriendsBadgeCount(
    pendingFriendInvites: List<PendingFriendInvite>,
    introductions: List<FriendIntroduction>,
    pendingGroupInductions: List<PendingGroupInduction>,
): Int {
    val inboundFriends = pendingFriendInvites.count { it.isInbound }
    val inboundIntros = introductions.count { it.status.equals("pending", ignoreCase = true) && !it.isIntroducer }
    val inboundGroupInvites = pendingGroupInductions.count { it.isInbound }
    return inboundFriends + inboundIntros + inboundGroupInvites
}

internal fun sortConversationsByPinAndActivity(
    conversations: List<ConversationSummary>,
): List<ConversationSummary> = conversations.sortedWith(
    compareByDescending<ConversationSummary> { it.isPinned }
        .thenByDescending { if (it.isPinned) (it.pinnedUnixS ?: 0L) else 0L }
        .thenByDescending { it.lastActivityMs }
        .thenByDescending { it.lastActivityUnixS }
        .thenByDescending { it.hlcLogical },
)

internal fun applyOptimisticConversationPinToggle(
    conversations: List<ConversationSummary>,
    conversationId: String,
    nowUnixS: Long = System.currentTimeMillis() / 1000L,
): List<ConversationSummary> {
    val updated = conversations.map { conv ->
        if (conv.id != conversationId) conv
        else {
            val nextPinned = !conv.isPinned
            conv.copy(
                isPinned = nextPinned,
                pinnedUnixS = if (nextPinned) nowUnixS else null,
            )
        }
    }
    return sortConversationsByPinAndActivity(updated)
}

internal fun insertOptimisticChatSendState(
    cur: MyceliumUiState,
    channelId: String,
    optimisticId: String,
    body: String,
    replyTarget: ChatMessage? = cur.replyingToMessage,
    localMediaUri: String? = null,
    localMediaMime: String? = null,
    localMediaFilename: String? = null,
    localMediaKind: String? = null,
    nowMs: Long = System.currentTimeMillis() + cur.meshClockOffsetMs,
): MyceliumUiState {
    val replySnippet = replyTarget?.let { t ->
        when {
            t.isDeleted -> "Message deleted"
            t.body.isNotBlank() -> t.body
            !t.mediaFilename.isNullOrBlank() -> t.mediaFilename
            t.mediaKind == "video" || t.mediaMime?.startsWith("video/") == true -> "Video"
            t.mediaKind == "image" || t.mediaMime?.startsWith("image/") == true || !t.mediaDataUrl.isNullOrBlank() -> "Photo"
            t.sharedPost != null -> "Shared post"
            else -> null
        }
    }
    val optimisticMsg = ChatMessage(
        id = optimisticId,
        channel = channelId,
        senderPeerId = cur.localPeerId,
        senderRootId = cur.localRootId,
        senderHandle = cur.localHandle,
        shortTag = cur.localShortTag,
        senderDisplayName = cur.localDisplayName.ifBlank { "You" },
        senderAvatarDataUrl = cur.localAvatarBase64,
        isFromMe = true,
        body = body,
        relativeTime = "Just now",
        deliveryStatus = "sending",
        timestampUnixS = nowMs / 1000L,
        timestampMs = nowMs,
        displayTimestampMs = nowMs,
        replyToId = replyTarget?.id?.takeIf { it.isNotBlank() },
        replyPreviewText = replySnippet,
        replyAuthorIsMe = replyTarget?.isFromMe == true,
        replySenderDisplayName = replyTarget?.let { if (it.isFromMe) "You" else it.senderDisplayName.ifBlank { it.senderHandle } },
        replySenderHandle = replyTarget?.senderHandle?.takeIf { it.isNotBlank() },
        replySenderPeerId = replyTarget?.senderPeerId?.takeIf { it.isNotBlank() },
        replyIsDeleted = replyTarget?.isDeleted == true,
        mediaUri = localMediaUri,
        mediaMime = localMediaMime,
        mediaFilename = localMediaFilename,
        mediaKind = localMediaKind,
        avatarColorHex = cur.localAvatarColorHex,
    )
    return cur.copy(
        replyingToMessage = null,
        chatMessages = cur.chatMessages + optimisticMsg,
    )
}

internal fun migrateOptimisticChatSendState(
    cur: MyceliumUiState,
    oldChannelId: String,
    canonicalChannelId: String,
    optimisticId: String,
    draftConv: ConversationSummary? = null,
): MyceliumUiState {
    if (canonicalChannelId.isBlank() || oldChannelId == canonicalChannelId) {
        return cur
    }
    val migratedMessages = cur.chatMessages.map { msg ->
        if (msg.channel == oldChannelId || msg.id == optimisticId) {
            msg.copy(channel = canonicalChannelId)
        } else {
            msg
        }
    }
    val sentMsg = migratedMessages.lastOrNull { it.id == optimisticId }
    val preview = sentMsg?.body?.takeIf { it.isNotBlank() }
        ?: sentMsg?.mediaFilename?.takeIf { it.isNotBlank() }
        ?: if (sentMsg?.mediaUri != null) "Attachment" else ""
    val nextConversations = if (draftConv != null &&
        cur.conversations.none { it.id == canonicalChannelId } &&
        cur.archivedConversations.none { it.id == canonicalChannelId }
    ) {
        val promoted = draftConv.copy(
            id = canonicalChannelId,
            lastMessagePreview = preview.ifBlank { draftConv.lastMessagePreview },
            relativeTime = "Just now",
            lastActivityMs = sentMsg?.timestampMs ?: draftConv.lastActivityMs,
            lastActivityUnixS = sentMsg?.timestampUnixS ?: draftConv.lastActivityUnixS,
        )
        sortConversationsByPinAndActivity(listOf(promoted) + cur.conversations)
    } else {
        cur.conversations
    }
    val nextStack = cur.navStack.replaceChatThreadId(oldChannelId, canonicalChannelId)
    val base = cur.copy(
        conversations = nextConversations,
        chatMessages = migratedMessages,
    )
    return if (nextStack != base.navStack) base.withNavStack(nextStack) else base
}

internal fun rollbackOptimisticChatSendState(
    cur: MyceliumUiState,
    optimisticId: String,
    errorToast: String? = null,
    failedDraft: FailedChatDraft? = null,
): MyceliumUiState {
    val nextFailedDrafts = if (failedDraft != null && failedDraft.conversationId.isNotBlank() &&
        (failedDraft.body.isNotBlank() || !failedDraft.mediaUriString.isNullOrBlank())
    ) {
        cur.failedChatDraftsByChannel + (failedDraft.conversationId to failedDraft)
    } else {
        cur.failedChatDraftsByChannel
    }
    return cur.copy(
        chatMessages = cur.chatMessages.filterNot { it.id == optimisticId },
        failedChatDraftsByChannel = nextFailedDrafts,
        toastMessage = errorToast ?: cur.toastMessage,
    )
}

internal fun selectRecoveryIpcCommand(initOrStatusJson: JSONObject?): String =
    if (
        initOrStatusJson != null &&
        (!initOrStatusJson.optBoolean("needsOnboarding", true) ||
            initOrStatusJson.optString("state") == "active")
    ) {
        "profile_backup_restore"
    } else {
        "account_recover"
    }

internal data class CachedQr(
    val uri: String,
    val matrix: QrMatrixData,
)

internal fun resolveAirShareQrEncoding(
    receiveWindow: AirShareReceiveWindow?,
    currentCache: CachedQr?,
    encodeFn: (String) -> QrMatrixData?,
): Triple<QrMatrixData?, Boolean, CachedQr?> {
    if (receiveWindow == null) {
        return Triple(null, false, null)
    }
    val qrUri = receiveWindow.qrUri.trim()
    if (qrUri.isEmpty()) {
        return Triple(currentCache?.matrix, currentCache == null, currentCache)
    }
    if (currentCache != null && currentCache.uri == qrUri) {
        return Triple(currentCache.matrix, false, currentCache)
    }
    val encoded = encodeFn(qrUri)
    return if (encoded != null) {
        val nextCache = CachedQr(uri = qrUri, matrix = encoded)
        Triple(encoded, false, nextCache)
    } else {
        Triple(null, true, null)
    }
}

internal fun shouldApplyMintedInviteTicket(
    mintStartGen: Long,
    currentInviteGen: Long,
): Boolean = mintStartGen == currentInviteGen

internal sealed interface AirShareReceiveState {
    data object Closed : AirShareReceiveState
    data class Starting(val gen: Long) : AirShareReceiveState
    data class Open(val gen: Long, val server: AirShareL2capServerHandle?) : AirShareReceiveState
}

internal class AirShareReceiveController {
    private val lock = Any()
    private var genCounter: Long = 0L

    @Volatile
    var state: AirShareReceiveState = AirShareReceiveState.Closed
        private set

    fun beginStart(): Long? = synchronized(lock) {
        when (state) {
            is AirShareReceiveState.Starting,
            is AirShareReceiveState.Open,
            -> null
            AirShareReceiveState.Closed -> {
                val nextGen = ++genCounter
                state = AirShareReceiveState.Starting(nextGen)
                nextGen
            }
        }
    }

    fun isStartingGen(expectedGen: Long): Boolean = synchronized(lock) {
        val cur = state
        cur is AirShareReceiveState.Starting && cur.gen == expectedGen
    }

    fun isStartingAny(): Boolean = synchronized(lock) {
        state is AirShareReceiveState.Starting
    }

    fun abortIfStartingGen(expectedGen: Long) {
        synchronized(lock) {
            val cur = state
            if (cur is AirShareReceiveState.Starting && cur.gen == expectedGen) {
                state = AirShareReceiveState.Closed
            }
        }
    }

    fun commitOpen(expectedGen: Long, server: AirShareL2capServerHandle?): Boolean = synchronized(lock) {
        val cur = state
        if (cur is AirShareReceiveState.Starting && cur.gen == expectedGen) {
            state = AirShareReceiveState.Open(expectedGen, server)
            true
        } else {
            false
        }
    }

    fun closeAndReset(): AirShareL2capServerHandle? = synchronized(lock) {
        genCounter++
        val existingServer = (state as? AirShareReceiveState.Open)?.server
        state = AirShareReceiveState.Closed
        existingServer
    }
}

/**
 * Single-flight refresh coalescer ensuring `executeRefreshPass()` never executes concurrently
 * (even under `urgent = true`), while guaranteeing urgent callers await a pass that began after
 * their request was registered.
 */
internal class SingleFlightRefreshCoordinator {
    private val runnerMutex = Mutex()
    private val requestedSeq = AtomicLong(0L)
    private val completedSeq = MutableStateFlow(0L)

    suspend fun requestRefresh(
        urgent: Boolean,
        executePass: suspend () -> Unit,
    ) {
        val mySeq = requestedSeq.incrementAndGet()
        if (runnerMutex.tryLock()) {
            try {
                drainPendingPassesLocked(executePass)
            } finally {
                runnerMutex.unlock()
            }
            if (!urgent) return
        } else if (!urgent) {
            // Re-check once after tryLock failure in case the prior holder unlocked right after
            // observing the old requestedSeq.
            if (completedSeq.value < mySeq && runnerMutex.tryLock()) {
                try {
                    drainPendingPassesLocked(executePass)
                } finally {
                    runnerMutex.unlock()
                }
            }
            return
        }

        // Urgent caller: ensure a pass starting >= mySeq runs and finishes under single-flight serialization.
        while (completedSeq.value < mySeq) {
            if (runnerMutex.tryLock()) {
                try {
                    if (completedSeq.value < mySeq) {
                        val passSeq = maxOf(mySeq, requestedSeq.get())
                        executePass()
                        advanceCompletedSeq(passSeq)
                    }
                    drainPendingPassesLocked(executePass)
                } finally {
                    runnerMutex.unlock()
                }
            } else {
                completedSeq.first { it >= mySeq }
            }
        }
    }

    private suspend fun drainPendingPassesLocked(executePass: suspend () -> Unit) {
        while (true) {
            val targetSeq = requestedSeq.get()
            if (completedSeq.value >= targetSeq) break
            executePass()
            advanceCompletedSeq(targetSeq)
        }
    }

    private fun advanceCompletedSeq(seq: Long) {
        if (seq > completedSeq.value) {
            completedSeq.value = seq
        }
    }
}

internal fun buildFreshAccountUiState(
    previous: MyceliumUiState,
    isOnboarded: Boolean,
    pendingOnboardingRecoveryCode: String? = null,
    homeRelayAddr: String,
    localDisplayName: String,
    localHandle: String,
    localBio: String = "",
    localAvatarBase64: String? = null,
    localBannerBase64: String? = null,
    hasBackupDefault: Boolean = false,
    backupRevisionDefault: Int = 0,
    parsed: ParsedInitialState? = null,
    pendingDeferredInviteUri: String? = null,
    toastMessage: String? = null,
): MyceliumUiState {
    val lp = parsed?.localProfile
    val fresh = MyceliumUiState(
        isCheckingOnboarding = false,
        isOnboarded = isOnboarded,
        pendingOnboardingRecoveryCode = pendingOnboardingRecoveryCode,
        appearanceMode = previous.appearanceMode,
        apkUpdate = ApkUpdateUiState(
            installedVersionCode = previous.apkUpdate.installedVersionCode,
        ),
        modalDismissEpoch = previous.modalDismissEpoch + 1L,
        homeRelayAddr = homeRelayAddr,
        localDisplayName = localDisplayName,
        localHandle = localHandle,
        localCanonicalHandle = lp?.canonicalHandle,
        localShortTag = lp?.shortTag.orEmpty(),
        localPeerId = parsed?.localPeerId.orEmpty(),
        localRootId = parsed?.localRootId.orEmpty(),
        rootId = parsed?.rootId.orEmpty(),
        deviceId = parsed?.deviceId.orEmpty(),
        deviceEpoch = parsed?.deviceEpoch ?: 0L,
        localBio = localBio,
        localAvatarBase64 = localAvatarBase64,
        localBannerBase64 = localBannerBase64,
        localAvatarColorHex = lp?.avatarColorHex ?: DefaultAvatarSeedColor,
        hasBackup = lp?.hasBackup ?: hasBackupDefault,
        backupRevision = lp?.backupRevision ?: backupRevisionDefault,
        pendingDeferredInviteUri = pendingDeferredInviteUri,
        toastMessage = toastMessage,
    )
    return if (parsed != null) mergeParsedUiState(fresh, parsed) else fresh
}

internal fun rollbackOptimisticRsvp(
    events: List<GatheringEvent>,
    eventId: String,
    attemptedStatus: String,
    priorStatus: String,
): List<GatheringEvent> = events.map { ev ->
    if (ev.eventId != eventId || ev.myRsvp != attemptedStatus) {
        ev
    } else {
        val goingDelta = when {
            attemptedStatus != "going" && priorStatus == "going" -> 1
            attemptedStatus == "going" && priorStatus != "going" -> -1
            else -> 0
        }
        val maybeDelta = when {
            attemptedStatus != "maybe" && priorStatus == "maybe" -> 1
            attemptedStatus == "maybe" && priorStatus != "maybe" -> -1
            else -> 0
        }
        val notGoingDelta = when {
            attemptedStatus != "not_going" && priorStatus == "not_going" -> 1
            attemptedStatus == "not_going" && priorStatus != "not_going" -> -1
            else -> 0
        }
        ev.copy(
            myRsvp = priorStatus,
            goingCount = (ev.goingCount + goingDelta).coerceAtLeast(0),
            maybeCount = (ev.maybeCount + maybeDelta).coerceAtLeast(0),
            notGoingCount = (ev.notGoingCount + notGoingDelta).coerceAtLeast(0),
        )
    }
}

internal fun rollbackOptimisticRemoveFriend(
    profiles: List<FriendProfile>,
    profileId: String,
    priorIsFriend: Boolean,
    priorIsFollowing: Boolean,
    fallbackProfile: FriendProfile? = null,
): List<FriendProfile> {
    var matched = false
    val updated = profiles.map { prof ->
        if (prof.id == profileId || (prof.rootId.isNotBlank() && prof.rootId == profileId)) {
            matched = true
            prof.copy(
                isFriend = priorIsFriend,
                isFollowing = priorIsFollowing,
            )
        } else {
            prof
        }
    }
    return if (matched || fallbackProfile == null) {
        updated
    } else {
        updated + fallbackProfile.copy(isFriend = priorIsFriend, isFollowing = priorIsFollowing)
    }
}

internal fun applySavedHomeRelayToUiState(
    current: MyceliumUiState,
    resolvedHomeRelayAddr: String,
    remintedTicket: ParsedPairTicket?,
    remintedQrMatrix: QrMatrixData?,
    hasNewerConcurrentTicketGen: Boolean,
): MyceliumUiState {
    val toast = if (resolvedHomeRelayAddr.isBlank()) "Home relay cleared" else "Home relay saved"
    if (hasNewerConcurrentTicketGen) {
        return current.copy(
            homeRelayAddr = resolvedHomeRelayAddr,
            toastMessage = toast,
        )
    }
    return if (remintedTicket != null && remintedTicket.uri.isNotBlank()) {
        current.copy(
            homeRelayAddr = resolvedHomeRelayAddr,
            qrInviteUri = remintedTicket.uri,
            qrShareUrl = remintedTicket.shareUrl.ifBlank { remintedTicket.uri },
            qrMatrix = remintedQrMatrix,
            toastMessage = toast,
        )
    } else {
        current.copy(
            homeRelayAddr = resolvedHomeRelayAddr,
            qrInviteUri = "",
            qrShareUrl = "",
            qrMatrix = null,
            toastMessage = toast,
        )
    }
}

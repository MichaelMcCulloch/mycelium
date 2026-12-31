package com.mycelium.app.ui.components

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.view.HapticFeedbackConstants
import android.view.Window
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.automirrored.rounded.VolumeUp
import androidx.compose.material.icons.rounded.Bluetooth
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Mic
import androidx.compose.material.icons.rounded.PhotoCamera
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.SwapHoriz
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.mycelium.app.model.AirShareState
import com.mycelium.app.model.ConnectedFriendCelebration
import com.mycelium.app.model.QrMatrixData
import com.mycelium.app.net.BleProximityMeshManager
import com.mycelium.app.net.MulticastLockHandle
import com.mycelium.app.net.NearbyBleFriend
import com.mycelium.app.ui.theme.LocalMyceliumColors
import com.mycelium.app.ui.util.ImagePickerUtil
import com.mycelium.app.ui.util.SonicPairAudioController
import com.mycelium.app.ui.util.formatByteSize
import com.mycelium.app.ui.util.shareMyceliumApk
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private enum class TopQrTab(val label: String) {
    PAIR("Pair"),
    AIRSHARE("AirShare"),
}

private enum class AddFriendMode(val label: String, val icon: ImageVector) {
    QR_CODE("QR", Icons.Rounded.QrCode2),
    SOUND("Sound", Icons.Rounded.GraphicEq),
    LINK("Link", Icons.Rounded.Link),
}

private tailrec fun Context.findHostActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findHostActivity()
    else -> null
}

private data class SavedWindowQrDisplayState(
    val window: Window,
    val hadKeepScreenOn: Boolean,
    val previousBrightness: Float,
)

@Composable
fun KeepScreenAwakeBrightQrEffect(active: Boolean) {
    val context = LocalContext.current
    val view = LocalView.current
    DisposableEffect(active, view, context) {
        if (!active) {
            onDispose { }
        } else {
            val dialogWindow = (view.parent as? DialogWindowProvider)?.window
            val activityWindow = context.findHostActivity()?.window
            val windows = listOfNotNull(dialogWindow, activityWindow).distinct()
            val savedStates = windows.map { window ->
                val attrs = window.attributes
                val saved = SavedWindowQrDisplayState(
                    window = window,
                    hadKeepScreenOn = (attrs.flags and WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) != 0,
                    previousBrightness = attrs.screenBrightness,
                )
                window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                val updated = window.attributes
                updated.screenBrightness = 1.0f
                window.attributes = updated
                saved
            }
            onDispose {
                savedStates.forEach { state ->
                    if (!state.hadKeepScreenOn) {
                        state.window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    }
                    val restored = state.window.attributes
                    restored.screenBrightness = state.previousBrightness
                    state.window.attributes = restored
                }
            }
        }
    }
}

internal enum class PendingPermissionIntent {
    NONE,
    PAIR_QR_SCAN,
    AIRSHARE_QR_SCAN,
    PAIR_SONIC_LISTEN,
}

internal fun shouldFulfillPermissionIntent(
    pending: PendingPermissionIntent,
    isPairTab: Boolean,
    isQrMode: Boolean,
    isSoundMode: Boolean,
    hasConnectedCelebration: Boolean,
): PendingPermissionIntent {
    if (hasConnectedCelebration) return PendingPermissionIntent.NONE
    return when (pending) {
        PendingPermissionIntent.PAIR_QR_SCAN ->
            if (isPairTab && isQrMode) PendingPermissionIntent.PAIR_QR_SCAN else PendingPermissionIntent.NONE
        PendingPermissionIntent.AIRSHARE_QR_SCAN ->
            if (!isPairTab) PendingPermissionIntent.AIRSHARE_QR_SCAN else PendingPermissionIntent.NONE
        PendingPermissionIntent.PAIR_SONIC_LISTEN ->
            if (isPairTab && isSoundMode) PendingPermissionIntent.PAIR_SONIC_LISTEN else PendingPermissionIntent.NONE
        PendingPermissionIntent.NONE -> PendingPermissionIntent.NONE
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AddFriendQrDialog(
    inviteUri: String,
    shareUrl: String = "",
    qrMatrix: QrMatrixData?,
    nearbyBleFriends: List<NearbyBleFriend> = emptyList(),
    connectBannerMessage: String?,
    connectedCelebration: ConnectedFriendCelebration? = null,
    isConnecting: Boolean,
    initialTab: Int = 0,
    airShareState: AirShareState = AirShareState(),
    airShareQrMatrix: QrMatrixData? = null,
    airShareQrEncodeFailed: Boolean = false,
    airShareStatusMessage: String? = null,
    prefilledAirShareReceiverUri: String = "",
    pendingAirShareSendUris: List<String> = emptyList(),
    pendingAirShareSendText: String? = null,
    isTogglingAirShareReceive: Boolean = false,
    busyAirShareOfferIds: Set<String> = emptySet(),
    isSendingAirShareOffer: Boolean = false,
    onDismiss: () -> Unit,
    onConnectInvite: (String) -> Unit,
    onSayHello: () -> Unit = {},
    onShareInvite: () -> Unit = {},
    onRotateInviteCode: () -> Unit = {},
    onBlePermissionsGranted: () -> Unit = {},
    onStartAirShareReceive: () -> Unit = {},
    onStopAirShareReceive: () -> Unit = {},
    onRefreshAirShareStatus: () -> Unit = {},
    onCreateAirShareOffer: (receiverUri: String, uris: List<Uri>, textNote: String?) -> Unit = { _, _, _ -> },
    onAcceptAirShareOffer: (String) -> Unit = {},
    onDeclineAirShareOffer: (String) -> Unit = {},
    onSaveAirShareItem: (transferId: String, cid: String) -> Unit = { _, _ -> },
    onShareAirShareItem: (transferId: String, cid: String) -> Unit = { _, _ -> },
    onCopyAirShareItemText: (transferId: String, cid: String) -> Unit = { _, _ -> },
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()

    var activeTopTab by remember(initialTab) { mutableStateOf(if (initialTab == 1) TopQrTab.AIRSHARE else TopQrTab.PAIR) }
    var mode by remember { mutableStateOf(AddFriendMode.QR_CODE) }
    var isScanningQr by remember { mutableStateOf(false) }
    var isScanningAirShareQr by remember { mutableStateOf(false) }
    var pendingPermissionIntent by remember { mutableStateOf(PendingPermissionIntent.NONE) }
    var hasCameraPermission by remember {
        mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    var cameraDenied by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) }
    var isPlayingSound by remember { mutableStateOf(false) }
    var isListeningSound by remember { mutableStateOf(false) }
    var micDenied by remember { mutableStateOf(false) }
    var pasteInput by remember { mutableStateOf("") }
    var copiedFeedback by remember { mutableStateOf(false) }

    fun copyInvite() {
        if (inviteUri.isBlank()) return
        scope.launch {
            clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("Mycelium Invite Link", inviteUri)))
            copiedFeedback = true
        }
    }

    val audioController = remember(context) { SonicPairAudioController(context.applicationContext ?: context) }
    val sonicRmsLevel by audioController.rmsLevel.collectAsState()
    val sonicIsDecodingPulse by audioController.isDecodingPulse.collectAsState()
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        var lock: MulticastLockHandle? = if (lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            MulticastLockHandle.acquire(context, "mycelium:add_friend_dialog")
        } else {
            null
        }
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> {
                    if (lock == null) {
                        lock = MulticastLockHandle.acquire(context, "mycelium:add_friend_dialog")
                    }
                }
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP, Lifecycle.Event.ON_DESTROY -> {
                    audioController.stopAll()
                    isPlayingSound = false
                    isListeningSound = false
                    lock?.release()
                    lock = null
                }
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            audioController.close()
            lock?.release()
            lock = null
        }
    }

    fun startSonicListening() {
        isPlayingSound = false; micDenied = false; notice = null; isListeningSound = true
        audioController.listenForFriendTone(
            onInviteDetected = { isListeningSound = false; onConnectInvite(it) },
            onError = { isListeningSound = false; notice = it },
        )
    }

    val camPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val resolved = shouldFulfillPermissionIntent(
            pending = pendingPermissionIntent,
            isPairTab = activeTopTab == TopQrTab.PAIR,
            isQrMode = mode == AddFriendMode.QR_CODE,
            isSoundMode = mode == AddFriendMode.SOUND,
            hasConnectedCelebration = connectedCelebration != null,
        )
        pendingPermissionIntent = PendingPermissionIntent.NONE
        hasCameraPermission = granted
        cameraDenied = !granted
        if (granted) {
            when (resolved) {
                PendingPermissionIntent.PAIR_QR_SCAN -> {
                    isScanningQr = true
                    notice = null
                }
                PendingPermissionIntent.AIRSHARE_QR_SCAN -> {
                    isScanningAirShareQr = true
                    notice = null
                }
                else -> Unit
            }
        }
    }
    val micPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val resolved = shouldFulfillPermissionIntent(
            pending = pendingPermissionIntent,
            isPairTab = activeTopTab == TopQrTab.PAIR,
            isQrMode = mode == AddFriendMode.QR_CODE,
            isSoundMode = mode == AddFriendMode.SOUND,
            hasConnectedCelebration = connectedCelebration != null,
        )
        val wasListeningIntent = pendingPermissionIntent == PendingPermissionIntent.PAIR_SONIC_LISTEN
        pendingPermissionIntent = PendingPermissionIntent.NONE
        if (granted) {
            if (resolved == PendingPermissionIntent.PAIR_SONIC_LISTEN) {
                startSonicListening()
            }
        } else if (wasListeningIntent) {
            isListeningSound = false
            micDenied = true
        }
    }
    val blePermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { res ->
        if (res.values.all { it } || BleProximityMeshManager.hasBlePermissions(context)) onBlePermissionsGranted()
    }

    LaunchedEffect(Unit) {
        if (BleProximityMeshManager.hasBlePermissions(context)) onBlePermissionsGranted()
        else blePermLauncher.launch(BleProximityMeshManager.requiredBlePermissions())
    }

    fun dismissDialogCleanly() {
        pendingPermissionIntent = PendingPermissionIntent.NONE
        isScanningQr = false
        isScanningAirShareQr = false
        audioController.stopAll()
        onDismiss()
    }

    Dialog(
        onDismissRequest = ::dismissDialogCleanly,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        val shouldBoostQrDisplay = (connectedCelebration == null &&
            activeTopTab == TopQrTab.PAIR &&
            mode == AddFriendMode.QR_CODE &&
            !isScanningQr) ||
            (connectedCelebration == null &&
                activeTopTab == TopQrTab.AIRSHARE &&
                airShareState.active &&
                airShareState.receiveWindow != null)
        KeepScreenAwakeBrightQrEffect(active = shouldBoostQrDisplay)

        val dialogView = LocalView.current
        LaunchedEffect(connectedCelebration) {
            if (connectedCelebration != null) {
                pendingPermissionIntent = PendingPermissionIntent.NONE
                isScanningQr = false
                isScanningAirShareQr = false
                isPlayingSound = false
                isListeningSound = false
                audioController.stopAll()
                val hapticCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    HapticFeedbackConstants.CONFIRM
                } else {
                    HapticFeedbackConstants.LONG_PRESS
                }
                dialogView.performHapticFeedback(hapticCode)
            }
        }

        Box(
            modifier = Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().imePadding(),
            contentAlignment = Alignment.Center,
        ) {
            Surface(
                modifier = Modifier.widthIn(max = 460.dp).fillMaxWidth().padding(horizontal = 20.dp),
                shape = RoundedCornerShape(24.dp),
                color = colors.elevated,
                tonalElevation = 6.dp,
            ) {
                Column(
                modifier = Modifier.verticalScroll(rememberScrollState()).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text(if (activeTopTab == TopQrTab.PAIR || connectedCelebration != null) "Add a Friend" else "AirShare", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
                    IconButton(onClick = ::dismissDialogCleanly) {
                        Icon(Icons.Rounded.Close, "Close", tint = colors.inkSecondary)
                    }
                }

                if (connectedCelebration != null) {
                    PeakConnectionCelebrationCard(
                        celebration = connectedCelebration,
                        onSayHello = {
                            pendingPermissionIntent = PendingPermissionIntent.NONE
                            isScanningQr = false
                            isScanningAirShareQr = false
                            audioController.stopAll()
                            onSayHello()
                        },
                        onDone = ::dismissDialogCleanly,
                    )
                } else {
                // Top segmented tabs: Pair | AirShare
                Surface(shape = RoundedCornerShape(999.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(999.dp))) {
                    Row(modifier = Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        TopQrTab.entries.forEach { tab ->
                            val selected = tab == activeTopTab
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = if (selected) colors.brandPrimary else Color.Transparent,
                                modifier = Modifier.weight(1f).clip(RoundedCornerShape(999.dp)).clickable {
                                    if (tab != activeTopTab) {
                                        pendingPermissionIntent = PendingPermissionIntent.NONE
                                        isScanningQr = false
                                        isScanningAirShareQr = false
                                        audioController.stopAll()
                                        isPlayingSound = false
                                        isListeningSound = false
                                        notice = null
                                        activeTopTab = tab
                                        if (tab == TopQrTab.AIRSHARE) onRefreshAirShareStatus()
                                    }
                                },
                            ) {
                                Row(modifier = Modifier.padding(vertical = 8.dp), horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        if (tab == TopQrTab.PAIR) Icons.Rounded.QrCode2 else Icons.Rounded.SwapHoriz,
                                        null,
                                        tint = if (selected) Color.White else colors.inkSecondary,
                                        modifier = Modifier.size(16.dp),
                                    )
                                    Spacer(Modifier.width(5.dp))
                                    Text(tab.label, style = MaterialTheme.typography.labelLarge, fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium, color = if (selected) Color.White else colors.inkSecondary, maxLines = 1, softWrap = false)
                                }
                            }
                        }
                    }
                }

                if (activeTopTab == TopQrTab.AIRSHARE) {
                    AirShareTabContent(
                        airShareState = airShareState,
                        airShareQrMatrix = airShareQrMatrix,
                        airShareQrEncodeFailed = airShareQrEncodeFailed,
                        airShareStatusMessage = airShareStatusMessage,
                        prefilledReceiverUri = prefilledAirShareReceiverUri,
                        pendingSendUris = pendingAirShareSendUris,
                        pendingSendText = pendingAirShareSendText,
                        isTogglingReceive = isTogglingAirShareReceive,
                        busyOfferIds = busyAirShareOfferIds,
                        isSendingOffer = isSendingAirShareOffer,
                        isScanningAirShareQr = isScanningAirShareQr,
                        onSetScanningAirShareQr = { scanning -> isScanningAirShareQr = scanning },
                        hasCamPerm = hasCameraPermission,
                        onRequestCamPerm = {
                            pendingPermissionIntent = PendingPermissionIntent.AIRSHARE_QR_SCAN
                            camPermLauncher.launch(Manifest.permission.CAMERA)
                        },
                        onStartReceive = onStartAirShareReceive,
                        onStopReceive = onStopAirShareReceive,
                        onCreateOffer = onCreateAirShareOffer,
                        onAcceptOffer = onAcceptAirShareOffer,
                        onDeclineOffer = onDeclineAirShareOffer,
                        onSaveAirShareItem = onSaveAirShareItem,
                        onShareAirShareItem = onShareAirShareItem,
                        onCopyAirShareItemText = onCopyAirShareItemText,
                    )
                } else {
                    // 3-segment pill selector for Pair mode
                    Surface(shape = RoundedCornerShape(999.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(999.dp))) {
                        Row(modifier = Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            AddFriendMode.entries.forEach { m ->
                                val selected = m == mode
                                Surface(
                                    shape = RoundedCornerShape(999.dp),
                                    color = if (selected) colors.brandPrimary else Color.Transparent,
                                    modifier = Modifier.weight(1f).clip(RoundedCornerShape(999.dp)).clickable {
                                        if (m != mode) {
                                            pendingPermissionIntent = PendingPermissionIntent.NONE
                                            isScanningQr = false
                                            audioController.stopAll()
                                            isPlayingSound = false
                                            isListeningSound = false
                                            notice = null
                                            mode = m
                                        }
                                    },
                                ) {
                                    Row(modifier = Modifier.padding(vertical = 9.dp, horizontal = 6.dp), horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
                                        Icon(m.icon, null, tint = if (selected) Color.White else colors.inkSecondary, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(5.dp))
                                        Text(m.label, style = MaterialTheme.typography.labelLarge, fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium, color = if (selected) Color.White else colors.inkSecondary, maxLines = 1, softWrap = false)
                                    }
                                }
                            }
                        }
                    }

                    if (nearbyBleFriends.isNotEmpty()) {
                        Surface(shape = RoundedCornerShape(16.dp), color = colors.brandTint, modifier = Modifier.fillMaxWidth().border(1.dp, colors.brandPrimary.copy(alpha = 0.25f), RoundedCornerShape(16.dp))) {
                            Column(modifier = Modifier.padding(12.dp, 10.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Icon(Icons.Rounded.Bluetooth, null, tint = colors.brandPrimary, modifier = Modifier.size(16.dp))
                                    Text("Nearby", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold, color = colors.inkPrimary)
                                }
                                FlowRow(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    nearbyBleFriends.forEach { friend ->
                                        val h = friend.handle.trim().let { if (it.isBlank()) "@friend" else if (it.startsWith("@")) it else "@$it" }
                                        val tag = friend.shortTag.trim().removePrefix("#").lowercase().take(4)
                                        val connectLabel = if (tag.isNotBlank()) "Connect with $h#$tag" else "Connect with $h"
                                        Button(onClick = { onConnectInvite(friend.pairUri) }, enabled = !isConnecting, shape = RoundedCornerShape(999.dp), colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White)) {
                                            Icon(Icons.Rounded.Bluetooth, null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(6.dp))
                                            Text(connectLabel, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        }
                                    }
                                }
                            }
                        }
                    }

                    val bannerText = connectBannerMessage ?: notice
                    if (bannerText != null || isConnecting) {
                        val isOk = bannerText?.startsWith("✓") == true
                        Surface(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp), color = if (isOk) colors.addressBg else colors.subtle) {
                            Row(modifier = Modifier.padding(14.dp, 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                if (isConnecting) {
                                    CircularProgressIndicator(color = colors.brandPrimary, strokeWidth = 2.dp, modifier = Modifier.size(18.dp))
                                    Text("Connecting with your friend...", color = colors.inkPrimary, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyMedium)
                                } else if (bannerText != null) {
                                    if (isOk) Icon(Icons.Rounded.CheckCircle, null, tint = colors.addressInk, modifier = Modifier.size(18.dp))
                                    Text(bannerText, color = if (isOk) colors.addressInk else colors.inkPrimary, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyMedium)
                                }
                            }
                        }
                    }

                    when (mode) {
                        AddFriendMode.QR_CODE -> QrCodeContent(
                            inviteUri = inviteUri, qrMatrix = qrMatrix, isScanning = isScanningQr, hasCamPerm = hasCameraPermission, camDenied = cameraDenied, copied = copiedFeedback,
                            onRequestScan = {
                                notice = null
                                hasCameraPermission = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
                                if (hasCameraPermission) {
                                    isScanningQr = true
                                } else {
                                    isScanningQr = true
                                    pendingPermissionIntent = PendingPermissionIntent.PAIR_QR_SCAN
                                    camPermLauncher.launch(Manifest.permission.CAMERA)
                                }
                            },
                            onRetryCam = {
                                pendingPermissionIntent = PendingPermissionIntent.PAIR_QR_SCAN
                                camPermLauncher.launch(Manifest.permission.CAMERA)
                            },
                            onShowMyCode = {
                                pendingPermissionIntent = PendingPermissionIntent.NONE
                                isScanningQr = false
                                notice = null
                            },
                            onQrDetected = { raw ->
                                val clean = raw.trim()
                                isScanningQr = false
                                notice = null
                                onConnectInvite(clean)
                            },
                            onQrRejected = {
                                notice = "That QR code isn't a Mycelium invite link."
                            },
                            onCopy = ::copyInvite,
                            onRotateCode = { copiedFeedback = false; onRotateInviteCode() },
                            onShareApk = { shareMyceliumApk(context) },
                        )
                        AddFriendMode.SOUND -> SoundContent(
                            isPlaying = isPlayingSound,
                            isListening = isListeningSound,
                            micDenied = micDenied,
                            rmsLevel = sonicRmsLevel,
                            isDecodingPulse = sonicIsDecodingPulse,
                            onTogglePlay = {
                                pendingPermissionIntent = PendingPermissionIntent.NONE
                                if (isPlayingSound) { audioController.stopPlaying(); isPlayingSound = false }
                                else {
                                    audioController.stopListening(); isListeningSound = false; notice = null; isPlayingSound = true
                                    audioController.playSharingTone(inviteUri, onFinished = { isPlayingSound = false }, onError = { isPlayingSound = false; notice = it })
                                }
                            },
                            onToggleListen = {
                                if (isListeningSound) {
                                    pendingPermissionIntent = PendingPermissionIntent.NONE
                                    audioController.stopListening()
                                    isListeningSound = false
                                } else if (ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
                                    startSonicListening()
                                } else {
                                    pendingPermissionIntent = PendingPermissionIntent.PAIR_SONIC_LISTEN
                                    micPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
                                }
                            },
                            onRequestMic = {
                                pendingPermissionIntent = PendingPermissionIntent.PAIR_SONIC_LISTEN
                                micPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
                            },
                        )
                        AddFriendMode.LINK -> LinkContent(
                            inviteUri = inviteUri,
                            shareUrl = shareUrl,
                            pasteInput = pasteInput,
                            onPasteChange = { pasteInput = it },
                            copied = copiedFeedback,
                            isConnecting = isConnecting,
                            onCopy = ::copyInvite,
                            onShareInvite = onShareInvite,
                            onRotateCode = { copiedFeedback = false; onRotateInviteCode() },
                            onConnect = { onConnectInvite(pasteInput) },
                        )
                    }
                }
                }
            }
            }
        }
    }
}

@Composable
private fun PeakConnectionCelebrationCard(
    celebration: ConnectedFriendCelebration,
    onSayHello: () -> Unit,
    onDone: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    var entered by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { entered = true }
    val cardScale by animateFloatAsState(
        targetValue = if (entered) 1f else 0.84f,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessMediumLow,
        ),
        label = "celebrationScale",
    )

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .scale(cardScale)
            .padding(vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Box(contentAlignment = Alignment.BottomEnd) {
            FriendAvatar(
                name = celebration.displayName,
                colorHex = celebration.avatarColorHex,
                size = 76.dp,
                avatarData = celebration.avatarDataUrl,
            )
            Surface(
                shape = CircleShape,
                color = colors.repostEmerald,
                modifier = Modifier
                    .size(28.dp)
                    .border(2.dp, colors.elevated, CircleShape),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Text(
                        text = "✓",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.Bold,
                        color = Color.White,
                    )
                }
            }
        }
        Text(
            text = "${celebration.displayName} connected!",
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.Bold,
            color = colors.inkPrimary,
            textAlign = TextAlign.Center,
        )
        if (celebration.handle.isNotBlank()) {
            HandleWithTag(
                handle = celebration.handle,
                shortTag = celebration.shortTag,
                style = MaterialTheme.typography.bodyMedium,
                color = colors.inkSecondary,
            )
        }
        Button(
            onClick = onSayHello,
            modifier = Modifier.fillMaxWidth().height(48.dp),
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = colors.brandPrimary,
                contentColor = Color.White,
            ),
        ) {
            Icon(Icons.AutoMirrored.Rounded.Send, null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Say hello", fontWeight = FontWeight.SemiBold)
        }
        OutlinedButton(
            onClick = onDone,
            modifier = Modifier.fillMaxWidth().height(44.dp),
            shape = RoundedCornerShape(999.dp),
        ) {
            Text("Done", fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun QrCodeContent(
    inviteUri: String,
    qrMatrix: QrMatrixData?,
    isScanning: Boolean,
    hasCamPerm: Boolean,
    camDenied: Boolean,
    copied: Boolean,
    onRequestScan: () -> Unit,
    onRetryCam: () -> Unit,
    onShowMyCode: () -> Unit,
    onQrDetected: (String) -> Unit,
    onQrRejected: () -> Unit,
    onCopy: () -> Unit,
    onRotateCode: () -> Unit,
    onShareApk: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    if (!isScanning) {
        Text("Scan to connect", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, textAlign = TextAlign.Center)
        Box(modifier = Modifier.size(224.dp).clip(RoundedCornerShape(22.dp)).background(Color.White).border(1.dp, colors.hairline, RoundedCornerShape(22.dp)).padding(14.dp), contentAlignment = Alignment.Center) {
            if (qrMatrix != null) QrMatrixCanvas(qrMatrix, modifier = Modifier.size(196.dp))
            else CircularProgressIndicator(color = colors.brandPrimary, modifier = Modifier.size(32.dp))
        }
        Button(onClick = onRequestScan, modifier = Modifier.fillMaxWidth().height(48.dp), shape = RoundedCornerShape(999.dp), colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White)) {
            Icon(Icons.Rounded.QrCodeScanner, null, modifier = Modifier.size(19.dp)); Spacer(Modifier.width(8.dp)); Text("Scan Friend's QR", fontWeight = FontWeight.SemiBold)
        }
        OutlinedButton(onClick = onCopy, enabled = inviteUri.isNotBlank(), modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(999.dp)) {
            Icon(if (copied) Icons.Rounded.Check else Icons.Rounded.ContentCopy, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
            Text(if (copied) "Invite Link Copied" else "Copy Invite Link", fontWeight = FontWeight.SemiBold)
        }
        OutlinedButton(onClick = onRotateCode, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(999.dp)) {
            Icon(Icons.Rounded.Refresh, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
            Text("Rotate Code", fontWeight = FontWeight.SemiBold)
        }
        OutlinedButton(onClick = onShareApk, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(999.dp)) {
            Icon(Icons.Rounded.Share, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Send app installer", fontWeight = FontWeight.SemiBold)
        }
    } else if (hasCamPerm) {
        Text("Point your camera at your friend's QR code", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, color = colors.inkPrimary, textAlign = TextAlign.Center)
        CameraQrScannerView(
            acceptPredicate = { raw ->
                val clean = raw.trim()
                clean.startsWith("myc://pair/") || "#pair/v1/" in clean
            },
            onQrDetected = onQrDetected,
            onQrRejected = { onQrRejected() },
            modifier = Modifier.fillMaxWidth().height(256.dp),
        )
        OutlinedButton(onClick = onShowMyCode, modifier = Modifier.fillMaxWidth().height(46.dp), shape = RoundedCornerShape(999.dp)) {
            Icon(Icons.Rounded.QrCode2, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Show My Code", fontWeight = FontWeight.SemiBold)
        }
    } else {
        Surface(shape = RoundedCornerShape(20.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(20.dp))) {
            Column(modifier = Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(52.dp)) {
                    Box(contentAlignment = Alignment.Center) { Icon(Icons.Rounded.PhotoCamera, null, tint = colors.brandPrimary, modifier = Modifier.size(26.dp)) }
                }
                Text("Allow Camera Access", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, textAlign = TextAlign.Center)
                Text(if (camDenied) "Allow camera access so Mycelium can scan your friend's QR code." else "Opening camera permission prompt...", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, textAlign = TextAlign.Center)
                Button(onClick = onRetryCam, shape = RoundedCornerShape(999.dp), colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White), modifier = Modifier.fillMaxWidth()) {
                    Text("Allow Camera", fontWeight = FontWeight.SemiBold)
                }
            }
        }
        OutlinedButton(onClick = onShowMyCode, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(999.dp)) { Text("Show My Code", fontWeight = FontWeight.SemiBold) }
    }
}

@Composable
private fun SoundContent(
    isPlaying: Boolean,
    isListening: Boolean,
    micDenied: Boolean,
    rmsLevel: Float,
    isDecodingPulse: Boolean,
    onTogglePlay: () -> Unit,
    onToggleListen: () -> Unit,
    onRequestMic: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    Text("Connect Nearby with Sound", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = colors.inkPrimary, textAlign = TextAlign.Center)
    if (isListening) {
        SonicListeningHalo(
            rmsLevel = rmsLevel,
            isDecodingPulse = isDecodingPulse,
        )
    }
    SonicActionCard("Play My Sound", if (isPlaying) "Playing your chime · Tap to stop" else "Broadcasts a short chime nearby friends can join", isPlaying, if (isPlaying) Icons.Rounded.Stop else Icons.AutoMirrored.Rounded.VolumeUp, onTogglePlay)
    SonicActionCard(
        title = "Listen for Friend",
        subtitle = if (isListening) "Listening… · Tap to stop" else "Hears a friend's chime and adds them automatically",
        active = isListening,
        icon = if (isListening) Icons.Rounded.Stop else Icons.Rounded.Mic,
        accentColor = if (isDecodingPulse) colors.repostEmerald else colors.brandPrimary,
        onClick = onToggleListen,
    )
    if (micDenied) {
        OutlinedButton(onClick = onRequestMic, shape = RoundedCornerShape(999.dp)) { Text("Allow Microphone", fontWeight = FontWeight.SemiBold) }
    }
}

@Composable
private fun SonicListeningHalo(
    rmsLevel: Float,
    isDecodingPulse: Boolean,
) {
    val colors = LocalMyceliumColors.current
    val inf = rememberInfiniteTransition(label = "sonicHaloBreath")
    val breath by inf.animateFloat(
        initialValue = 0.96f,
        targetValue = 1.08f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "breath",
    )
    val animatedRms by animateFloatAsState(
        targetValue = rmsLevel.coerceIn(0f, 1f),
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioNoBouncy,
            stiffness = Spring.StiffnessMedium,
        ),
        label = "sonicRms",
    )
    val haloTint = if (isDecodingPulse) colors.repostEmerald else colors.brandPrimary
    val outerScale = (breath + animatedRms * 0.36f + if (isDecodingPulse) 0.10f else 0f).coerceIn(0.92f, 1.55f)
    val midScale = (0.94f + (breath - 0.96f) * 0.6f + animatedRms * 0.22f).coerceIn(0.90f, 1.35f)

    Column(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(
            modifier = Modifier.size(116.dp),
            contentAlignment = Alignment.Center,
        ) {
            Box(
                modifier = Modifier
                    .size(96.dp)
                    .scale(outerScale)
                    .clip(CircleShape)
                    .background(haloTint.copy(alpha = if (isDecodingPulse) 0.24f else 0.14f + animatedRms * 0.12f)),
            )
            Box(
                modifier = Modifier
                    .size(74.dp)
                    .scale(midScale)
                    .clip(CircleShape)
                    .border(
                        width = if (isDecodingPulse) 2.dp else 1.5.dp,
                        color = haloTint.copy(alpha = if (isDecodingPulse) 0.72f else 0.36f + animatedRms * 0.28f),
                        shape = CircleShape,
                    )
                    .background(haloTint.copy(alpha = if (isDecodingPulse) 0.18f else 0.10f)),
            )
            Surface(
                shape = CircleShape,
                color = haloTint,
                modifier = Modifier.size(48.dp),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        imageVector = Icons.Rounded.GraphicEq,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(24.dp),
                    )
                }
            }
        }
        Text(
            text = if (isDecodingPulse) "Decoding chime…" else "Listening…",
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = haloTint,
        )
    }
}

@Composable
private fun SonicActionCard(
    title: String,
    subtitle: String,
    active: Boolean,
    icon: ImageVector,
    onClick: () -> Unit,
    accentColor: Color = LocalMyceliumColors.current.brandPrimary,
) {
    val colors = LocalMyceliumColors.current
    val inf = rememberInfiniteTransition(label = "sonic")
    val pulseScale by inf.animateFloat(1f, 1.32f, infiniteRepeatable(tween(1100, easing = FastOutSlowInEasing), RepeatMode.Restart), label = "s")
    val pulseAlpha by inf.animateFloat(0.42f, 0f, infiniteRepeatable(tween(1100, easing = FastOutSlowInEasing), RepeatMode.Restart), label = "a")

    Surface(
        shape = RoundedCornerShape(20.dp),
        color = if (active) colors.brandTint else colors.subtle,
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(20.dp)).border(if (active) 1.5.dp else 1.dp, if (active) accentColor else colors.hairline, RoundedCornerShape(20.dp)).clickable(onClick = onClick),
    ) {
        Row(modifier = Modifier.fillMaxWidth().padding(16.dp, 14.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            Box(modifier = Modifier.size(52.dp), contentAlignment = Alignment.Center) {
                if (active) Box(modifier = Modifier.size(46.dp).scale(pulseScale).clip(CircleShape).background(accentColor.copy(alpha = pulseAlpha)))
                Surface(shape = CircleShape, color = if (active) accentColor else colors.brandTint, modifier = Modifier.size(44.dp)) {
                    Box(contentAlignment = Alignment.Center) { Icon(icon, null, tint = if (active) Color.White else colors.brandPrimary, modifier = Modifier.size(22.dp)) }
                }
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = colors.inkPrimary)
                Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = if (active) accentColor else colors.inkSecondary)
            }
        }
    }
}

@Composable
private fun LinkContent(
    inviteUri: String,
    shareUrl: String,
    pasteInput: String,
    onPasteChange: (String) -> Unit,
    copied: Boolean,
    isConnecting: Boolean,
    onCopy: () -> Unit,
    onShareInvite: () -> Unit,
    onRotateCode: () -> Unit,
    onConnect: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val canShare = shareUrl.isNotBlank() || inviteUri.isNotBlank()
    Text("Connect from Anywhere", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = colors.inkPrimary, textAlign = TextAlign.Center)
    Button(
        onClick = onShareInvite,
        enabled = canShare,
        modifier = Modifier.fillMaxWidth().height(48.dp),
        shape = RoundedCornerShape(999.dp),
        colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
    ) {
        Icon(Icons.Rounded.Share, null, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(8.dp))
        Text("Share Invite", fontWeight = FontWeight.SemiBold)
    }
    OutlinedButton(onClick = onCopy, enabled = inviteUri.isNotBlank(), modifier = Modifier.fillMaxWidth().height(46.dp), shape = RoundedCornerShape(999.dp)) {
        Icon(if (copied) Icons.Rounded.Check else Icons.Rounded.ContentCopy, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
        Text(if (copied) "Invite Link Copied" else "Copy My Invite Link", fontWeight = FontWeight.SemiBold)
    }
    OutlinedButton(onClick = onRotateCode, modifier = Modifier.fillMaxWidth().height(44.dp), shape = RoundedCornerShape(999.dp)) {
        Icon(Icons.Rounded.Refresh, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
        Text("Rotate Code", fontWeight = FontWeight.SemiBold)
    }
    OutlinedTextField(
        value = pasteInput, onValueChange = onPasteChange, modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
        placeholder = { Text("Paste invite link...", color = colors.inkTertiary) }, singleLine = true, shape = RoundedCornerShape(14.dp),
        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = colors.brandPrimary, unfocusedBorderColor = colors.hairline, focusedContainerColor = colors.subtle, unfocusedContainerColor = colors.subtle, focusedTextColor = colors.inkPrimary, unfocusedTextColor = colors.inkPrimary),
    )
    Button(
        onClick = onConnect, enabled = pasteInput.isNotBlank() && !isConnecting, modifier = Modifier.fillMaxWidth().height(48.dp), shape = RoundedCornerShape(999.dp),
        colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
    ) {
        if (isConnecting) CircularProgressIndicator(color = Color.White, strokeWidth = 2.dp, modifier = Modifier.size(18.dp))
        else Text("Connect", fontWeight = FontWeight.SemiBold)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AirShareTabContent(
    airShareState: AirShareState,
    airShareQrMatrix: QrMatrixData?,
    airShareQrEncodeFailed: Boolean,
    airShareStatusMessage: String?,
    prefilledReceiverUri: String,
    pendingSendUris: List<String>,
    pendingSendText: String?,
    isTogglingReceive: Boolean,
    busyOfferIds: Set<String>,
    isSendingOffer: Boolean,
    isScanningAirShareQr: Boolean,
    onSetScanningAirShareQr: (Boolean) -> Unit,
    hasCamPerm: Boolean,
    onRequestCamPerm: () -> Unit,
    onStartReceive: () -> Unit,
    onStopReceive: () -> Unit,
    onCreateOffer: (receiverUri: String, uris: List<Uri>, textNote: String?) -> Unit,
    onAcceptOffer: (String) -> Unit,
    onDeclineOffer: (String) -> Unit,
    onSaveAirShareItem: (transferId: String, cid: String) -> Unit,
    onShareAirShareItem: (transferId: String, cid: String) -> Unit,
    onCopyAirShareItemText: (transferId: String, cid: String) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    val meshClockOffsetMs = LocalMeshClockOffsetMs.current

    var receiverUriInput by remember(prefilledReceiverUri) { mutableStateOf(prefilledReceiverUri) }
    var selectedUris by remember(pendingSendUris) {
        mutableStateOf(pendingSendUris.mapNotNull { runCatching { Uri.parse(it) }.getOrNull() })
    }
    var sendNoteText by remember(pendingSendText) { mutableStateOf(pendingSendText.orEmpty()) }
    var copiedShareUri by remember(airShareState.receiveWindow?.qrUri) { mutableStateOf(false) }
    var localReceiveLatch by remember(airShareState.active, isTogglingReceive) { mutableStateOf(false) }
    var localBusyOfferIds by remember(airShareState.pendingOffers, busyOfferIds) { mutableStateOf<Set<String>>(emptySet()) }

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNotEmpty()) {
            selectedUris = (selectedUris + uris).distinct()
        }
    }

    if (!airShareStatusMessage.isNullOrBlank()) {
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = colors.brandTint,
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, colors.brandPrimary.copy(alpha = 0.28f), RoundedCornerShape(14.dp)),
        ) {
            Text(
                text = airShareStatusMessage,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
                color = colors.inkPrimary,
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            )
        }
    }

    // 1. Receive Nearby
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = colors.subtle,
        modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(18.dp)),
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Receive Nearby", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
                }
                Switch(
                    checked = airShareState.active,
                    enabled = !isTogglingReceive && !localReceiveLatch,
                    onCheckedChange = { enabled ->
                        if (!isTogglingReceive && !localReceiveLatch) {
                            localReceiveLatch = true
                            if (enabled) onStartReceive() else onStopReceive()
                        }
                    },
                    colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = colors.brandPrimary),
                )
            }
            val rw = airShareState.receiveWindow
            if (airShareState.active && rw != null) {
                var nowUnixS by remember(rw.expiresAtUnixS) {
                    mutableLongStateOf((System.currentTimeMillis() + meshClockOffsetMs) / 1000L)
                }
                LaunchedEffect(rw.expiresAtUnixS, meshClockOffsetMs) {
                    while (true) {
                        val current = (System.currentTimeMillis() + meshClockOffsetMs) / 1000L
                        nowUnixS = current
                        if (rw.expiresAtUnixS > 0L && current >= rw.expiresAtUnixS) {
                            onStopReceive()
                            break
                        }
                        delay(1_000L)
                    }
                }
                val remS = if (rw.expiresAtUnixS > 0L) (rw.expiresAtUnixS - nowUnixS).coerceAtLeast(0L) else 300L
                val mins = remS / 60L
                val secs = (remS % 60L).toString().padStart(2, '0')
                val windowSubtitle = "Listening... ${mins}:${secs}"
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = colors.brandTint,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text("Verification code", style = MaterialTheme.typography.labelSmall, color = colors.brandPrimary)
                        Text(rw.sasCode, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = colors.inkPrimary)
                        Text(windowSubtitle, style = MaterialTheme.typography.labelSmall, color = colors.inkSecondary)
                    }
                }
                Box(
                    modifier = Modifier
                        .size(192.dp)
                        .align(Alignment.CenterHorizontally)
                        .clip(RoundedCornerShape(18.dp))
                        .background(Color.White)
                        .border(1.dp, colors.hairline, RoundedCornerShape(18.dp))
                        .padding(10.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    if (airShareQrMatrix != null) {
                        QrMatrixCanvas(
                            matrix = airShareQrMatrix,
                            modifier = Modifier
                                .size(172.dp)
                                .semantics { contentDescription = "AirShare QR code" },
                        )
                    } else if (airShareQrEncodeFailed) {
                        Text(
                            text = "Use Copy Receive Link below",
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.Medium,
                            color = Color(0xFF0F1419),
                            textAlign = TextAlign.Center,
                            modifier = Modifier.padding(horizontal = 10.dp),
                        )
                    } else {
                        CircularProgressIndicator(color = colors.brandPrimary, modifier = Modifier.size(28.dp))
                    }
                }
                OutlinedButton(
                    onClick = {
                        scope.launch {
                            clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("AirShare Link", rw.qrUri)))
                            copiedShareUri = true
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(999.dp),
                ) {
                    Icon(if (copiedShareUri) Icons.Rounded.Check else Icons.Rounded.ContentCopy, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (copiedShareUri) "Share Link Copied" else "Copy Receive Link", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }

    // 2. Pending Offers
    if (airShareState.pendingOffers.isNotEmpty()) {
        Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Incoming Offers", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
            airShareState.pendingOffers.forEach { offer ->
                val itemNames = offer.items.mapNotNull { it.titleHint.trim().takeIf(String::isNotEmpty) }
                val effectiveCount = if (offer.itemCount > 0) offer.itemCount else offer.items.size.coerceAtLeast(1)
                val countLabel = "$effectiveCount ${if (effectiveCount == 1) "item" else "items"}"
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.brandTint,
                    modifier = Modifier.fillMaxWidth().border(1.dp, colors.brandPrimary.copy(alpha = 0.3f), RoundedCornerShape(16.dp)),
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = offer.sasCode.ifBlank { "Nearby sender" },
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                color = colors.inkPrimary,
                            )
                            Text(
                                text = "$countLabel · ${formatByteSize(offer.totalBytes)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.inkSecondary,
                            )
                        }
                        if (itemNames.isNotEmpty()) {
                            val namesPreview = itemNames.take(3).joinToString(", ") +
                                if (itemNames.size > 3) " +${itemNames.size - 3} more" else ""
                            Text(
                                text = namesPreview,
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium,
                                color = colors.inkPrimary,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        } else {
                            val types = offer.mimeTypes
                                .map { it.substringBefore(';').trim() }
                                .filter { it.isNotEmpty() }
                                .distinct()
                                .joinToString(", ")
                                .ifBlank { "Shared files" }
                            Text(
                                text = types,
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.inkSecondary,
                            )
                        }
                        val isOfferBusy = offer.transferId in busyOfferIds || offer.transferId in localBusyOfferIds
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = {
                                    if (!isOfferBusy) {
                                        localBusyOfferIds = localBusyOfferIds + offer.transferId
                                        onDeclineOffer(offer.transferId)
                                    }
                                },
                                enabled = !isOfferBusy,
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(999.dp),
                            ) { Text("Decline", fontWeight = FontWeight.SemiBold) }
                            Button(
                                onClick = {
                                    if (!isOfferBusy) {
                                        localBusyOfferIds = localBusyOfferIds + offer.transferId
                                        onAcceptOffer(offer.transferId)
                                    }
                                },
                                enabled = !isOfferBusy,
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                            ) { Text("Accept", fontWeight = FontWeight.SemiBold) }
                        }
                    }
                }
            }
        }
    }

    // 3. Active Transfers
    if (airShareState.activeTransfers.isNotEmpty()) {
        Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Transfers", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
            airShareState.activeTransfers.forEach { tr ->
                val isOutbound = tr.direction == "outbound"
                val smoothProgress by animateFloatAsState(
                    targetValue = tr.progressFraction,
                    label = "airShareProgress",
                )
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.subtle,
                    modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = "${if (isOutbound) "Sending" else "Receiving"} · ${tr.sasCode}",
                                style = MaterialTheme.typography.labelLarge,
                                color = colors.inkPrimary,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Spacer(Modifier.width(8.dp))
                            if (tr.completed) {
                                Surface(
                                    shape = RoundedCornerShape(999.dp),
                                    color = colors.onlineGreen.copy(alpha = 0.16f),
                                ) {
                                    Text(
                                        text = if (isOutbound) "Sent" else "Complete",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.Bold,
                                        color = colors.onlineGreen,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                    )
                                }
                            } else {
                                Text(
                                    text = "${formatByteSize(tr.receivedBytes)} / ${formatByteSize(tr.totalBytes)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = colors.inkSecondary,
                                )
                            }
                        }
                        LinearProgressIndicator(
                            progress = { smoothProgress },
                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(999.dp)),
                            color = if (tr.completed) colors.onlineGreen else colors.brandPrimary,
                            trackColor = colors.hairline,
                        )
                    }
                }
            }
        }
    }

    // 4. Received Items
    if (airShareState.completedItems.isNotEmpty()) {
        Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Received Items", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
            airShareState.completedItems.forEach { item ->
                val itemTitle = item.titleHint.trim().ifBlank {
                    "airshare-${item.cid.trim().take(8).ifBlank { "item" }}.bin"
                }
                val isTextItem = item.textPreview != null || item.mime.startsWith("text/", ignoreCase = true)
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.subtle,
                    modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(16.dp)),
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = itemTitle,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.inkPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = formatByteSize(item.byteLen),
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.inkSecondary,
                            )
                        }
                        if (item.sasCode.isNotBlank()) {
                            Text(
                                text = item.sasCode,
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.inkSecondary,
                            )
                        }
                        if (item.textPreview != null) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = colors.canvas,
                                modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(10.dp)),
                            ) {
                                Text(
                                    text = item.textPreview,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.inkPrimary,
                                    maxLines = 6,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(10.dp),
                                )
                            }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Button(
                                onClick = { onSaveAirShareItem(item.transferId, item.cid) },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(999.dp),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = colors.brandPrimary,
                                    contentColor = Color.White,
                                ),
                            ) {
                                Icon(Icons.Rounded.Download, null, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Save", fontWeight = FontWeight.SemiBold, maxLines = 1)
                            }
                            OutlinedButton(
                                onClick = { onShareAirShareItem(item.transferId, item.cid) },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(999.dp),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                            ) {
                                Icon(Icons.Rounded.Share, null, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Share", fontWeight = FontWeight.SemiBold, maxLines = 1)
                            }
                            if (isTextItem) {
                                OutlinedButton(
                                    onClick = { onCopyAirShareItemText(item.transferId, item.cid) },
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(999.dp),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                ) {
                                    Icon(Icons.Rounded.ContentCopy, null, modifier = Modifier.size(15.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Copy", fontWeight = FontWeight.SemiBold, maxLines = 1)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 5. Send Nearby
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = colors.subtle,
        modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(18.dp)),
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Send Nearby", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
            if (airShareState.nearbyReceivers.isNotEmpty()) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = "Nearby receivers",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.inkSecondary,
                    )
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        airShareState.nearbyReceivers.forEach { rx ->
                            val isSelected = receiverUriInput.trim() == rx.qrUri.trim()
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = if (isSelected) colors.brandPrimary else colors.brandTint,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(999.dp))
                                    .border(
                                        width = 1.dp,
                                        color = if (isSelected) colors.brandPrimary else colors.brandPrimary.copy(alpha = 0.35f),
                                        shape = RoundedCornerShape(999.dp),
                                    )
                                    .clickable {
                                        receiverUriInput = rx.qrUri
                                        onSetScanningAirShareQr(false)
                                    },
                            ) {
                                Text(
                                    text = rx.sasCode.ifBlank { "Nearby device" },
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (isSelected) Color.White else colors.brandPrimary,
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                                )
                            }
                        }
                    }
                }
            }
            if (isScanningAirShareQr && hasCamPerm) {
                CameraQrScannerView(
                    acceptPredicate = { raw ->
                        val clean = raw.trim()
                        clean.startsWith("myc://airshare/v1/") || "#airshare/v1/" in clean
                    },
                    onQrDetected = { raw ->
                        val clean = Regex("myc://airshare/v1/[A-Za-z0-9_=-]+").find(raw)?.value
                            ?: Regex("#airshare/v1/([A-Za-z0-9_=-]+)").find(raw)?.groupValues?.getOrNull(1)?.let { "myc://airshare/v1/$it" }
                            ?: raw.trim()
                        if (clean.startsWith("myc://airshare/v1/")) {
                            receiverUriInput = clean
                            onSetScanningAirShareQr(false)
                        }
                    },
                    modifier = Modifier.fillMaxWidth().height(200.dp),
                )
                OutlinedButton(
                    onClick = { onSetScanningAirShareQr(false) },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(999.dp),
                ) { Text("Cancel Scan") }
            } else {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = receiverUriInput,
                        onValueChange = { receiverUriInput = it },
                        modifier = Modifier.weight(1f).keepAboveKeyboard(16.dp),
                        placeholder = { Text("Paste share link...", color = colors.inkTertiary) },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = colors.brandPrimary,
                            unfocusedBorderColor = colors.hairline,
                            focusedContainerColor = colors.canvas,
                            unfocusedContainerColor = colors.canvas,
                            focusedTextColor = colors.inkPrimary,
                            unfocusedTextColor = colors.inkPrimary,
                        ),
                    )
                    IconButton(onClick = {
                        if (hasCamPerm) onSetScanningAirShareQr(true)
                        else onRequestCamPerm()
                    }) {
                        Icon(Icons.Rounded.QrCodeScanner, "Scan receiver QR", tint = colors.brandPrimary)
                    }
                }
            }

            OutlinedButton(
                onClick = { filePicker.launch(arrayOf("*/*")) },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(999.dp),
            ) {
                Icon(Icons.Rounded.Share, null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(
                    text = if (selectedUris.isEmpty()) "Choose Photos or Files" else "${selectedUris.size} selected · Add more",
                    fontWeight = FontWeight.SemiBold,
                )
            }
            if (selectedUris.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    selectedUris.forEach { uri ->
                        val name = ImagePickerUtil.queryDisplayName(context, uri) ?: uri.lastPathSegment ?: "File"
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(name, style = MaterialTheme.typography.bodySmall, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                            IconButton(onClick = { selectedUris = selectedUris - uri }, modifier = Modifier.size(24.dp)) {
                                Icon(Icons.Rounded.Close, "Remove file", tint = colors.inkSecondary, modifier = Modifier.size(14.dp))
                            }
                        }
                    }
                }
            }

            OutlinedTextField(
                value = sendNoteText,
                onValueChange = { if (it.length <= 2000) sendNoteText = it },
                modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                placeholder = { Text("Add a text note (optional)", color = colors.inkTertiary) },
                maxLines = 3,
                shape = RoundedCornerShape(14.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = colors.brandPrimary,
                    unfocusedBorderColor = colors.hairline,
                    focusedContainerColor = colors.canvas,
                    unfocusedContainerColor = colors.canvas,
                    focusedTextColor = colors.inkPrimary,
                    unfocusedTextColor = colors.inkPrimary,
                ),
            )

            val hasValidReceiverUri = receiverUriInput.trim().let {
                it.startsWith("myc://airshare/v1/") || "#airshare/v1/" in it
            }
            Button(
                onClick = { onCreateOffer(receiverUriInput.trim(), selectedUris, sendNoteText.trim().takeIf { it.isNotEmpty() }) },
                enabled = !isSendingOffer && hasValidReceiverUri && (selectedUris.isNotEmpty() || sendNoteText.isNotBlank()),
                modifier = Modifier.fillMaxWidth().height(46.dp),
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
            ) {
                if (isSendingOffer) {
                    CircularProgressIndicator(color = Color.White, strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Sending…", fontWeight = FontWeight.SemiBold)
                } else {
                    Icon(Icons.AutoMirrored.Rounded.Send, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Send Nearby", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
fun QrMatrixCanvas(matrix: QrMatrixData, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val quiet = 4
        val total = matrix.size + quiet * 2
        if (total <= 0) return@Canvas
        drawRect(color = Color.White, topLeft = Offset.Zero, size = size)
        val cw = size.width / total.toFloat()
        val ch = size.height / total.toFloat()
        for (r in 0 until matrix.size) {
            for (c in 0 until matrix.size) {
                if (matrix.isDark(r, c)) {
                    drawRect(Color(0xFF0F1419), Offset((c + quiet) * cw, (r + quiet) * ch), Size(cw + 0.5f, ch + 0.5f))
                }
            }
        }
    }
}

package com.mycelium.app.ui.screens

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.rounded.VolumeOff
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.rounded.BrightnessAuto
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.EmojiEmotions
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Gavel
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.PersonAdd
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Popup
import androidx.compose.ui.window.PopupProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.mycelium.app.model.ApkUpdateUiState
import com.mycelium.app.model.AppearanceMode
import com.mycelium.app.model.BlockedAccountEntry
import com.mycelium.app.model.EMOJI_SKIN_TONE_OPTIONS
import com.mycelium.app.model.EmojiPreferences
import com.mycelium.app.model.FeedPost
import com.mycelium.app.model.FriendProfile
import com.mycelium.app.model.LinkedDeviceItem
import com.mycelium.app.model.MutedAccountEntry
import com.mycelium.app.model.PrivacySettings
import com.mycelium.app.model.formatCooldownRemaining
import com.mycelium.app.model.resolveBlockedAccountEntries
import com.mycelium.app.model.resolveMutedAccountEntries
import com.mycelium.app.ui.components.LocalMeshClockOffsetMs
import com.mycelium.app.ui.components.SyncModalSheetSystemBars
import com.mycelium.app.ui.components.keepAboveKeyboard
import com.mycelium.app.ui.theme.LocalMyceliumColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsBottomSheet(
    appearanceMode: AppearanceMode,
    privacySettings: PrivacySettings,
    emojiPreferences: EmojiPreferences = EmojiPreferences(),
    localBoardOptedIn: Boolean = true,
    localDefaultPseudonymous: Boolean = true,
    mutedHandles: List<String>,
    mutedRootIds: List<String> = emptyList(),
    blockedRootIds: List<String> = emptyList(),
    blockedAccounts: List<BlockedAccountEntry> = emptyList(),
    profiles: List<FriendProfile> = emptyList(),
    posts: List<FeedPost> = emptyList(),
    reviewOptedIn: Boolean = false,
    pendingReviewCount: Int = 0,
    myReachRestrictionTier: Int = 0,
    myRestrictionExpiresAtMs: Long = 0L,
    homeRelayAddr: String,
    apkUpdate: ApkUpdateUiState,
    linkedDevices: List<LinkedDeviceItem> = emptyList(),
    onDismiss: () -> Unit,
    onViewRecoveryCode: () -> Unit,
    onShareInvite: () -> Unit = {},
    onSignInWithRecoveryKey: (
        recoveryCode: String,
        deviceLabel: String,
        customRelay: String,
        onComplete: (Boolean) -> Unit,
    ) -> Unit = { _, _, _, cb -> cb(false) },
    isRestoringAccount: Boolean = false,
    restoreErrorMessage: String? = null,
    onClearRestoreError: () -> Unit = {},
    onExportAccountBackup: (passphrase: String, onResult: (bytes: ByteArray?, filename: String, error: String?) -> Unit) -> Unit = { _, cb -> cb(null, "mycelium-backup.mycbak", "Unavailable") },
    onImportAccountBackup: (passphrase: String, backupBytes: ByteArray, onComplete: (ok: Boolean, error: String?) -> Unit) -> Unit = { _, _, cb -> cb(false, "Unavailable") },
    onShowToast: (String) -> Unit = {},
    @Suppress("UNUSED_PARAMETER") onEditProfile: () -> Unit = {},
    onSelectAppearanceMode: (AppearanceMode) -> Unit,
    onUpdatePrivacySettings: (Boolean) -> Unit,
    onUpdateEmojiPreferences: (sex: String, skinToneIndex: Int) -> Unit = { _, _ -> },
    onUpdateLocalBoardPrefs: (optedIn: Boolean?, defaultPseudonymous: Boolean?) -> Unit = { _, _ -> },
    onToggleMuteHandle: (String) -> Unit = {},
    onUnmuteAccount: (MutedAccountEntry) -> Unit = { entry -> onToggleMuteHandle(entry.handle.ifBlank { entry.rootId }) },
    onUnblockAccount: (rootId: String, displayLabel: String) -> Unit = { _, _ -> },
    onSetReviewOptIn: (Boolean) -> Unit = {},
    onOpenCommunityReview: () -> Unit = {},
    onSaveHomeRelay: (String) -> Unit,
    onTriggerAppUpdate: () -> Unit,
    onShareApk: () -> Unit,
    onRevokeDevice: (String) -> Unit = {},
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit = { _, _, _, _, _ -> },
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val clockOffsetMs = LocalMeshClockOffsetMs.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val scope = rememberCoroutineScope()
    var showBackupTooltip by remember { mutableStateOf(false) }
    var showMutedDialog by remember { mutableStateOf(false) }
    var relayInput by remember(homeRelayAddr) { mutableStateOf(homeRelayAddr) }
    var showAdvancedConnection by remember(homeRelayAddr) { mutableStateOf(homeRelayAddr.isNotBlank()) }
    var showSignInConfirmDialog by remember { mutableStateOf(false) }
    var showSignInKeyDialog by remember { mutableStateOf(false) }
    var showExportPassDialog by remember { mutableStateOf(false) }
    var isExportingBackup by remember { mutableStateOf(false) }
    var exportError by remember { mutableStateOf<String?>(null) }
    var pendingExportBytes by remember { mutableStateOf<ByteArray?>(null) }
    var pendingImportBytes by remember { mutableStateOf<ByteArray?>(null) }
    var isImportingBackup by remember { mutableStateOf(false) }
    var importError by remember { mutableStateOf<String?>(null) }

    val createBackupDocLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val bytes = pendingExportBytes
        pendingExportBytes = null
        if (uri == null || bytes == null) {
            bytes?.fill(0)
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            val wrote = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(bytes)
                        out.flush()
                    } ?: error("Cannot open destination")
                }.isSuccess
            }
            bytes.fill(0)
            onShowToast(if (wrote) "Backup file saved" else "Couldn't save backup file.")
        }
    }

    val openBackupDocLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val loaded = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                }.getOrNull()
            }
            if (loaded == null || loaded.isEmpty()) {
                onShowToast("Couldn't read that backup file.")
            } else {
                importError = null
                pendingImportBytes = loaded
            }
        }
    }
    val resolvedMutedAccounts = remember(mutedRootIds, mutedHandles, profiles, posts) {
        resolveMutedAccountEntries(mutedRootIds, mutedHandles, profiles, posts)
    }
    val resolvedBlockedEntries = remember(blockedAccounts, blockedRootIds, profiles) {
        resolveBlockedAccountEntries(blockedAccounts, blockedRootIds, profiles)
    }
    val nowMs = System.currentTimeMillis() + clockOffsetMs

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState, containerColor = colors.elevated, contentColor = colors.inkPrimary) {
        SyncModalSheetSystemBars()
        Column(
            modifier = Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Settings", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
            Box(modifier = Modifier.fillMaxWidth()) {
                Surface(shape = RoundedCornerShape(16.dp), color = colors.addressBg, modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(start = 14.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("Automatic backup active.", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold, color = colors.addressInk)
                        IconButton(onClick = { showBackupTooltip = !showBackupTooltip }, modifier = Modifier.size(34.dp)) {
                            Icon(Icons.Outlined.Info, "Backup info", tint = colors.addressInk, modifier = Modifier.size(19.dp))
                        }
                    }
                }
                if (showBackupTooltip) {
                    Popup(alignment = Alignment.BottomEnd, offset = IntOffset(0, 12), onDismissRequest = { showBackupTooltip = false }, properties = PopupProperties(focusable = true)) {
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = colors.elevated,
                            shadowElevation = 8.dp,
                            modifier = Modifier.widthIn(max = 290.dp).border(1.dp, colors.hairline, RoundedCornerShape(14.dp)).clickable { showBackupTooltip = false },
                        ) {
                            Text(
                                "Automatically backed up across your friends whenever you share a post or update your profile.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = colors.inkPrimary,
                                modifier = Modifier.padding(14.dp, 10.dp),
                            )
                        }
                    }
                }
            }

            SettingsActionRow(
                icon = Icons.Rounded.PersonAdd,
                title = "Invite a Friend",
                subtitle = "Share your invite link with a friend",
                onClick = onShareInvite,
            )

            SettingsActionRow(
                icon = Icons.Rounded.Key,
                title = "Recovery Key",
                subtitle = "View your key to sign in on another device",
                onClick = onViewRecoveryCode,
            )

            SettingsActionRow(
                icon = Icons.Rounded.Key,
                title = "Sign In with Recovery Key",
                subtitle = "Switch to an existing account using its Recovery Key",
                onClick = {
                    onClearRestoreError()
                    showSignInConfirmDialog = true
                },
            )

            SettingsActionRow(
                icon = Icons.Rounded.Download,
                title = "Export Backup File",
                subtitle = "Save an encrypted backup file to this device",
                onClick = {
                    exportError = null
                    showExportPassDialog = true
                },
            )

            SettingsActionRow(
                icon = Icons.Rounded.FolderOpen,
                title = "Import Backup File",
                subtitle = "Load an account from an encrypted backup file",
                onClick = {
                    openBackupDocLauncher.launch(arrayOf("application/octet-stream", "*/*"))
                },
            )

            LinkedDevicesSection(linkedDevices = linkedDevices, onRevokeDevice = onRevokeDevice)

            Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(16.dp))) {
                Column(modifier = Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        val icon = when (appearanceMode) {
                            AppearanceMode.SYSTEM -> Icons.Rounded.BrightnessAuto
                            AppearanceMode.LIGHT -> Icons.Rounded.LightMode
                            AppearanceMode.DARK -> Icons.Rounded.DarkMode
                        }
                        Icon(icon, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
                        Text("Appearance", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
                    }
                    Surface(shape = RoundedCornerShape(999.dp), color = colors.elevated, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(999.dp))) {
                        Row(modifier = Modifier.fillMaxWidth().padding(3.dp), horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                            AppearanceMode.entries.forEach { mode ->
                                val sel = mode == appearanceMode
                                Surface(shape = RoundedCornerShape(999.dp), color = if (sel) colors.brandPrimary else Color.Transparent, modifier = Modifier.weight(1f).clip(RoundedCornerShape(999.dp)).clickable { onSelectAppearanceMode(mode) }) {
                                    Box(modifier = Modifier.padding(vertical = 8.dp), contentAlignment = Alignment.Center) {
                                        Text(mode.label, fontSize = 13.5.sp, fontWeight = if (sel) FontWeight.SemiBold else FontWeight.Medium, color = if (sel) Color.White else colors.inkSecondary)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            EmojiReactionsSettingsCard(
                emojiPreferences = emojiPreferences,
                onUpdateEmojiPreferences = onUpdateEmojiPreferences,
            )

            SettingsActionRow(
                icon = Icons.Rounded.Notifications,
                title = "Notification settings",
                subtitle = null,
                onClick = { openAppNotificationSettings(context) },
            )

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Local", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary, modifier = Modifier.padding(horizontal = 4.dp))
                Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(16.dp))) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onUpdateLocalBoardPrefs(!localBoardOptedIn, null) }
                                .padding(14.dp, 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Show Local board", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
                            }
                            Switch(
                                checked = localBoardOptedIn,
                                onCheckedChange = { onUpdateLocalBoardPrefs(it, null) },
                                colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = colors.brandPrimary),
                            )
                        }
                        if (localBoardOptedIn) {
                            HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { onUpdateLocalBoardPrefs(null, !localDefaultPseudonymous) }
                                    .padding(14.dp, 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("Post pseudonymously by default", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
                                }
                                Switch(
                                    checked = localDefaultPseudonymous,
                                    onCheckedChange = { onUpdateLocalBoardPrefs(null, it) },
                                    colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = colors.brandPrimary),
                                )
                            }
                        }
                    }
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Privacy", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary, modifier = Modifier.padding(horizontal = 4.dp))
                Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(16.dp))) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onUpdatePrivacySettings(!privacySettings.readReceiptsEnabled) }
                                .padding(14.dp, 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Read receipts", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
                            }
                            Switch(
                                checked = privacySettings.readReceiptsEnabled,
                                onCheckedChange = { onUpdatePrivacySettings(it) },
                                colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = colors.brandPrimary),
                            )
                        }
                    }
                }
            }

            SettingsActionRow(
                icon = Icons.AutoMirrored.Rounded.VolumeOff,
                title = "Muted Accounts",
                subtitle = if (resolvedMutedAccounts.isEmpty()) "No muted accounts" else "${resolvedMutedAccounts.size} muted",
            ) { showMutedDialog = true }

            BlockedAccountsSection(
                entries = resolvedBlockedEntries,
                nowMs = nowMs,
                onUnblockAccount = onUnblockAccount,
            )

            CommunityReviewSettingsSection(
                reviewOptedIn = reviewOptedIn,
                pendingReviewCount = pendingReviewCount,
                myReachRestrictionTier = myReachRestrictionTier,
                myRestrictionExpiresAtMs = myRestrictionExpiresAtMs,
                nowMs = nowMs,
                onSetReviewOptIn = onSetReviewOptIn,
                onOpenCommunityReview = {
                    onDismiss()
                    onOpenCommunityReview()
                },
            )

            SettingsActionRow(Icons.Rounded.Share, "Send app installer", null, onShareApk)

            Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(16.dp))) {
                Column(modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp)) {
                    val advChevronRotation by animateFloatAsState(
                        targetValue = if (showAdvancedConnection) 180f else 0f,
                        label = "settingsAdvancedChevron",
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .clickable { showAdvancedConnection = !showAdvancedConnection }
                            .padding(14.dp, 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Rounded.Public, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Advanced connection", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
                            if (!showAdvancedConnection && homeRelayAddr.isNotBlank()) {
                                Text(homeRelayAddr, style = MaterialTheme.typography.bodySmall, color = colors.inkSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        }
                        Icon(
                            imageVector = Icons.Rounded.ExpandMore,
                            contentDescription = if (showAdvancedConnection) "Collapse advanced connection" else "Expand advanced connection",
                            tint = colors.inkSecondary,
                            modifier = Modifier.size(20.dp).rotate(advChevronRotation),
                        )
                    }
                    AnimatedVisibility(visible = showAdvancedConnection) {
                        Column(
                            modifier = Modifier.padding(start = 14.dp, end = 14.dp, bottom = 14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Text("Home Relay", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
                            OutlinedTextField(
                                value = relayInput,
                                onValueChange = { relayInput = it },
                                modifier = Modifier.fillMaxWidth(),
                                placeholder = { Text("relay.example.com#code", color = colors.inkTertiary) },
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                            )
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                val trimmed = relayInput.trim()
                                Button(
                                    onClick = { onSaveHomeRelay(trimmed) },
                                    enabled = trimmed.isNotEmpty() && trimmed != homeRelayAddr,
                                    shape = RoundedCornerShape(999.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text("Save", fontWeight = FontWeight.SemiBold)
                                }
                                if (homeRelayAddr.isNotBlank()) {
                                    OutlinedButton(
                                        onClick = { relayInput = ""; onSaveHomeRelay("") },
                                        shape = RoundedCornerShape(999.dp),
                                    ) {
                                        Text("Clear", fontWeight = FontWeight.SemiBold)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            SettingsAppUpdatesCard(apkUpdate, onTriggerAppUpdate)
            SettingsActionRow(
                icon = Icons.Rounded.Gavel,
                title = "License & Source",
                subtitle = "GNU AGPL-3.0-or-later · No warranty · Copyright © 2026 Michael McCulloch & Contributors",
                onClick = {
                    runCatching {
                        context.startActivity(
                            Intent(
                                Intent.ACTION_VIEW,
                                Uri.parse("https://gitlab.semanticallyinvalid.net/mycelium/mycelium"),
                            ),
                        )
                    }
                },
            )
            Spacer(Modifier.height(4.dp))
        }
    }

    if (showSignInConfirmDialog) {
        AlertDialog(
            onDismissRequest = { showSignInConfirmDialog = false },
            containerColor = colors.elevated,
            title = { Text("Sign In with Recovery Key?", color = colors.inkPrimary) },
            text = {
                Text(
                    "Save your current Recovery Key or export an encrypted backup file before switching accounts on this device.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.inkSecondary,
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showSignInConfirmDialog = false
                        onClearRestoreError()
                        showSignInKeyDialog = true
                    },
                ) {
                    Text("Continue", color = colors.brandPrimary, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showSignInConfirmDialog = false }) {
                    Text("Cancel", color = colors.inkSecondary)
                }
            },
        )
    }

    if (showSignInKeyDialog) {
        SignInWithRecoveryKeyDialog(
            initialRelay = homeRelayAddr,
            isBusy = isRestoringAccount,
            errorMessage = restoreErrorMessage,
            onClearError = onClearRestoreError,
            onDismiss = {
                if (!isRestoringAccount) {
                    showSignInKeyDialog = false
                    onClearRestoreError()
                }
            },
            onSubmit = { code, deviceName, relay ->
                onSignInWithRecoveryKey(code, deviceName, relay) { ok ->
                    if (ok) {
                        showSignInKeyDialog = false
                        onDismiss()
                    }
                }
            },
        )
    }

    if (showExportPassDialog) {
        BackupPassphraseDialog(
            title = "Export Backup File",
            description = "Choose a password (at least 8 characters) to protect your encrypted backup file. You'll need it when importing later.",
            confirmLabel = "Export",
            requireConfirmation = true,
            isBusy = isExportingBackup,
            errorMessage = exportError,
            onDismiss = {
                if (!isExportingBackup) {
                    showExportPassDialog = false
                    exportError = null
                }
            },
            onConfirm = { pass ->
                isExportingBackup = true
                exportError = null
                onExportAccountBackup(pass) { bytes, filename, err ->
                    isExportingBackup = false
                    if (bytes != null) {
                        showExportPassDialog = false
                        pendingExportBytes = bytes
                        createBackupDocLauncher.launch(filename.ifBlank { "mycelium-backup.mycbak" })
                    } else {
                        exportError = err ?: "Couldn't export backup file."
                    }
                }
            },
        )
    }

    pendingImportBytes?.let { bytes ->
        BackupPassphraseDialog(
            title = "Import Backup File",
            description = "Enter the password you used when exporting this encrypted backup file.",
            confirmLabel = "Import",
            requireConfirmation = false,
            isBusy = isImportingBackup,
            errorMessage = importError,
            onDismiss = {
                if (!isImportingBackup) {
                    bytes.fill(0)
                    pendingImportBytes = null
                    importError = null
                }
            },
            onConfirm = { pass ->
                isImportingBackup = true
                importError = null
                onImportAccountBackup(pass, bytes) { ok, err ->
                    isImportingBackup = false
                    if (ok) {
                        bytes.fill(0)
                        pendingImportBytes = null
                        onDismiss()
                    } else {
                        importError = err ?: "Couldn't import backup file."
                    }
                }
            },
        )
    }

    if (showMutedDialog) {
        AlertDialog(
            onDismissRequest = { showMutedDialog = false },
            containerColor = colors.elevated,
            title = { Text("Muted Accounts", color = colors.inkPrimary) },
            text = {
                if (resolvedMutedAccounts.isEmpty()) {
                    Text("You haven't muted any accounts.", color = colors.inkSecondary, style = MaterialTheme.typography.bodyMedium)
                } else {
                    Column(
                        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        resolvedMutedAccounts.forEach { entry ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(
                                    modifier = Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(6.dp))
                                        .clickable {
                                            showMutedDialog = false
                                            onDismiss()
                                            onOpenUserProfile(
                                                entry.peerId.takeIf { it.isNotBlank() },
                                                entry.handle.takeIf { it.isNotBlank() },
                                                entry.primaryLabel,
                                                null,
                                                entry.rootId.takeIf { it.isNotBlank() },
                                            )
                                        }
                                        .padding(vertical = 4.dp),
                                ) {
                                    Text(
                                        text = entry.primaryLabel,
                                        color = colors.brandPrimary,
                                        style = MaterialTheme.typography.bodyLarge,
                                        fontWeight = FontWeight.Medium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    val sub = entry.formattedHandle
                                    if (sub.isNotBlank() && !sub.equals(entry.primaryLabel, ignoreCase = true)) {
                                        Text(
                                            text = sub,
                                            color = colors.inkSecondary,
                                            style = MaterialTheme.typography.bodySmall,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                                TextButton(onClick = { onUnmuteAccount(entry) }) {
                                    Text("Unmute", color = colors.brandPrimary, fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { showMutedDialog = false }) { Text("Done", color = colors.brandPrimary) } },
        )
    }
}

@Composable
private fun BlockedAccountsSection(
    entries: List<BlockedAccountEntry>,
    nowMs: Long,
    onUnblockAccount: (rootId: String, displayLabel: String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    val activeBlocked = remember(entries) { entries.filter { it.isBlocked } }
    val cooldownUnblocked = remember(entries, nowMs) {
        entries.filter { !it.isBlocked && it.reblockAvailableAtMs > nowMs }
    }

    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = "Blocked Accounts",
            style = MaterialTheme.typography.labelLarge,
            color = colors.inkSecondary,
            modifier = Modifier.padding(horizontal = 4.dp),
        )
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.subtle,
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, colors.hairline, RoundedCornerShape(16.dp)),
        ) {
            if (activeBlocked.isEmpty() && cooldownUnblocked.isEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp, 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Icon(Icons.Outlined.Block, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
                    Text(
                        text = "No blocked accounts",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.inkSecondary,
                    )
                }
            } else {
                Column(modifier = Modifier.fillMaxWidth()) {
                    activeBlocked.forEachIndexed { idx, entry ->
                        if (idx > 0) HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                        val primary = entry.displayName.ifBlank { entry.handle.ifBlank { "Mycelium user" } }
                        val handleText = entry.handle.trim().let { h ->
                            when {
                                h.isEmpty() -> ""
                                h.startsWith("@") -> h
                                else -> "@$h"
                            }
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(Icons.Outlined.Block, null, tint = colors.likeRose, modifier = Modifier.size(20.dp))
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = primary,
                                    style = MaterialTheme.typography.titleMedium,
                                    color = colors.inkPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                if (handleText.isNotEmpty() && !handleText.equals(primary, ignoreCase = true)) {
                                    Text(
                                        text = handleText,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.inkSecondary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                            TextButton(
                                onClick = { onUnblockAccount(entry.rootId, primary) },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            ) {
                                Text("Unblock", color = colors.brandPrimary, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                    cooldownUnblocked.forEachIndexed { idx, entry ->
                        if (activeBlocked.isNotEmpty() || idx > 0) {
                            HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                        }
                        val primary = entry.displayName.ifBlank { entry.handle.ifBlank { "Mycelium user" } }
                        val remaining = formatCooldownRemaining(entry.reblockAvailableAtMs - nowMs)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(Icons.Outlined.Block, null, tint = colors.inkTertiary, modifier = Modifier.size(18.dp))
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = primary,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = colors.inkPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = if (remaining.isNotEmpty()) "Unblocked · Can block again in $remaining" else "Unblocked · Re-block cooldown active",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.inkSecondary,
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
private fun CommunityReviewSettingsSection(
    reviewOptedIn: Boolean,
    pendingReviewCount: Int,
    myReachRestrictionTier: Int,
    myRestrictionExpiresAtMs: Long,
    nowMs: Long,
    onSetReviewOptIn: (Boolean) -> Unit,
    onOpenCommunityReview: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = "Community Review",
            style = MaterialTheme.typography.labelLarge,
            color = colors.inkSecondary,
            modifier = Modifier.padding(horizontal = 4.dp),
        )
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.subtle,
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, colors.hairline, RoundedCornerShape(16.dp)),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                if (myReachRestrictionTier > 0) {
                    val tierSummary = when (myReachRestrictionTier) {
                        1 -> "Public spaces limited"
                        2 -> "Public spaces, invites & group invitations limited"
                        else -> "Network access restricted"
                    }
                    val remaining = if (myRestrictionExpiresAtMs > nowMs) {
                        " · ${formatCooldownRemaining(myRestrictionExpiresAtMs - nowMs)} left"
                    } else ""
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Outlined.Shield, null, tint = colors.likeRose, modifier = Modifier.size(19.dp))
                        Text(
                            text = "$tierSummary$remaining",
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.Medium,
                            color = colors.inkPrimary,
                        )
                    }
                    HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onSetReviewOptIn(!reviewOptedIn) }
                        .padding(14.dp, 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = "Help review community reports",
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.inkPrimary,
                        )
                    }
                    Switch(
                        checked = reviewOptedIn,
                        onCheckedChange = onSetReviewOptIn,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = colors.brandPrimary,
                        ),
                    )
                }

                HorizontalDivider(thickness = 1.dp, color = colors.hairline)

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = onOpenCommunityReview)
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Icon(Icons.Outlined.Shield, null, tint = colors.brandPrimary, modifier = Modifier.size(20.dp))
                    Text(
                        text = "Open Review Inbox",
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.inkPrimary,
                        modifier = Modifier.weight(1f),
                    )
                    if (pendingReviewCount > 0) {
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = colors.brandPrimary,
                        ) {
                            Text(
                                text = pendingReviewCount.toString(),
                                color = Color.White,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            )
                        }
                    }
                    Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = colors.inkTertiary)
                }
            }
        }
    }
}

@Composable
fun LinkedDevicesSection(
    linkedDevices: List<LinkedDeviceItem>,
    onRevokeDevice: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    var pendingRevokeDevice by remember { mutableStateOf<LinkedDeviceItem?>(null) }

    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Linked Devices", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary, modifier = Modifier.padding(horizontal = 4.dp))
        Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(16.dp))) {
            if (linkedDevices.isEmpty()) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(14.dp, 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Icon(Icons.Rounded.Devices, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
                    Text("No other devices linked to this account yet.", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
                }
            } else {
                Column(modifier = Modifier.fillMaxWidth()) {
                    linkedDevices.forEachIndexed { idx, device ->
                        if (idx > 0) HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                        LinkedDeviceRow(
                            device = device,
                            onRequestRevoke = { pendingRevokeDevice = device },
                        )
                    }
                }
            }
        }
    }

    pendingRevokeDevice?.let { device ->
        AlertDialog(
            onDismissRequest = { pendingRevokeDevice = null },
            containerColor = colors.elevated,
            title = { Text("Remove ${device.label}?", color = colors.inkPrimary) },
            text = { Text("Remove ${device.label}? It will immediately lose access to your account.", color = colors.inkSecondary) },
            confirmButton = {
                TextButton(onClick = {
                    val targetId = device.deviceId
                    pendingRevokeDevice = null
                    onRevokeDevice(targetId)
                }) {
                    Text("Remove", color = colors.likeRose, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingRevokeDevice = null }) {
                    Text("Cancel", color = colors.inkSecondary)
                }
            },
        )
    }
}

@Composable
private fun LinkedDeviceRow(
    device: LinkedDeviceItem,
    onRequestRevoke: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    Row(
        modifier = Modifier.fillMaxWidth().padding(14.dp, 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(38.dp)) {
            Box(contentAlignment = Alignment.Center) {
                Icon(Icons.Rounded.Smartphone, null, tint = colors.brandPrimary, modifier = Modifier.size(20.dp))
            }
        }
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            val rawLabel = device.label.ifBlank { "Device" }
            val displayLabel = if (device.isCurrent && rawLabel.equals("Mycelium Device", ignoreCase = true)) {
                android.os.Build.MODEL?.takeIf { it.isNotBlank() } ?: rawLabel
            } else {
                rawLabel
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    displayLabel,
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.inkPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (device.shortId.isNotBlank()) {
                    Text(
                        device.shortId,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = colors.inkTertiary,
                        maxLines = 1,
                    )
                }
            }
            DeviceStatusPill(isCurrent = device.isCurrent, online = device.online)
        }
        if (!device.isCurrent && !device.revoked) {
            TextButton(
                onClick = onRequestRevoke,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
            ) {
                Text("Remove", color = colors.likeRose, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun DeviceStatusPill(isCurrent: Boolean, online: Boolean) {
    val colors = LocalMyceliumColors.current
    val bgColor = when {
        isCurrent -> colors.brandTint
        online -> colors.repostEmerald.copy(alpha = 0.14f)
        else -> colors.elevated
    }
    val textColor = when {
        isCurrent -> colors.brandPrimary
        online -> colors.repostEmerald
        else -> colors.inkSecondary
    }
    val label = when {
        isCurrent -> "This device"
        online -> "Online"
        else -> "Offline"
    }
    Surface(
        shape = RoundedCornerShape(999.dp),
        color = bgColor,
        modifier = if (!isCurrent && !online) Modifier.border(1.dp, colors.hairline, RoundedCornerShape(999.dp)) else Modifier,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            if (!isCurrent) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(if (online) colors.repostEmerald else colors.inkTertiary),
                )
            }
            Text(label, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = textColor)
        }
    }
}

@Composable
private fun SettingsAppUpdatesCard(apkUpdate: ApkUpdateUiState, onTriggerAppUpdate: () -> Unit) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val appVersionName = remember(context) {
        runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }.getOrNull()
            ?.takeIf { it.isNotBlank() } ?: "1.0.4"
    }
    val candCode = apkUpdate.candidateVersionCode
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("App Updates", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary, modifier = Modifier.padding(horizontal = 4.dp))
        when {
            apkUpdate.readyToInstall && candCode != null -> Surface(shape = RoundedCornerShape(16.dp), color = colors.brandTint, modifier = Modifier.fillMaxWidth().border(1.dp, colors.brandPrimary.copy(alpha = 0.28f), RoundedCornerShape(16.dp))) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(Icons.Rounded.SystemUpdate, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
                        Text("Update ready", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = colors.inkPrimary)
                    }
                    Text("Verified independently across ${apkUpdate.requiredBranches} branches of your network.", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
                    Button(onClick = onTriggerAppUpdate, enabled = !apkUpdate.isPreparingInstall, shape = RoundedCornerShape(999.dp), colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White), modifier = Modifier.fillMaxWidth()) {
                        if (apkUpdate.isPreparingInstall) { CircularProgressIndicator(color = Color.White, strokeWidth = 2.dp, modifier = Modifier.size(16.dp)); Spacer(Modifier.size(8.dp)); Text("Preparing update...") }
                        else Text("Update & Keep Data")
                    }
                }
            }
            candCode != null -> Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(16.dp))) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Update available on network", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
                    Text("Waiting for independent friend verification (${apkUpdate.verifiedBranches} of ${apkUpdate.requiredBranches} confirmed).", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
                }
            }
            else -> Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(16.dp))) {
                Row(modifier = Modifier.fillMaxWidth().padding(14.dp, 12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Icon(Icons.Rounded.SystemUpdate, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Version $appVersionName", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
                        Text("Up to date · Automatically sharing verified installer with friends", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsActionRow(icon: ImageVector, title: String, subtitle: String?, onClick: () -> Unit) {
    val colors = LocalMyceliumColors.current
    Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).border(1.dp, colors.hairline, RoundedCornerShape(16.dp)).clickable(onClick = onClick)) {
        Row(modifier = Modifier.fillMaxWidth().padding(14.dp, 12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Icon(icon, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
                if (!subtitle.isNullOrBlank()) Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
            }
            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = colors.inkTertiary)
        }
    }
}

private fun openAppNotificationSettings(context: Context) {
    val notifIntent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
        } else {
            putExtra("app_package", context.packageName)
            putExtra("app_uid", context.applicationInfo.uid)
        }
    }
    try {
        context.startActivity(notifIntent)
    } catch (_: ActivityNotFoundException) {
        runCatching {
            val fallback = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.fromParts("package", context.packageName, null)
            }
            context.startActivity(fallback)
        }
    }
}

@Composable
private fun EmojiReactionsSettingsCard(
    emojiPreferences: EmojiPreferences,
    onUpdateEmojiPreferences: (sex: String, skinToneIndex: Int) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    var sexMenuExpanded by remember { mutableStateOf(false) }
    val sexLabel = when (emojiPreferences.sex.lowercase()) {
        "male" -> "Male"
        "female" -> "Female"
        else -> "Prefer Not To Say"
    }
    val toneOptions = emojiPreferences.skinToneOptions.takeIf { it.size == 6 } ?: EMOJI_SKIN_TONE_OPTIONS
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.subtle,
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, colors.hairline, RoundedCornerShape(16.dp)),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(Icons.Rounded.EmojiEmotions, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
                Text("Emoji Reactions", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "Sex",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.inkPrimary,
                    modifier = Modifier.weight(1f),
                )
                Box {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = colors.elevated,
                        border = BorderStroke(1.dp, colors.hairline),
                        modifier = Modifier
                            .clip(RoundedCornerShape(12.dp))
                            .clickable { sexMenuExpanded = true },
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = sexLabel,
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.Medium,
                                color = colors.inkPrimary,
                            )
                            Icon(
                                imageVector = Icons.Rounded.ExpandMore,
                                contentDescription = "Select sex",
                                tint = colors.inkSecondary,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }
                    DropdownMenu(
                        expanded = sexMenuExpanded,
                        onDismissRequest = { sexMenuExpanded = false },
                    ) {
                        listOf("male" to "Male", "female" to "Female", "neither" to "Prefer Not To Say").forEach { (code, label) ->
                            val isSelected = emojiPreferences.sex.lowercase() == code
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        text = label,
                                        fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                                        color = if (isSelected) colors.brandPrimary else colors.inkPrimary,
                                    )
                                },
                                onClick = {
                                    sexMenuExpanded = false
                                    onUpdateEmojiPreferences(code, emojiPreferences.skinToneIndex)
                                },
                            )
                        }
                    }
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Emoji skin tone",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.inkPrimary,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    toneOptions.forEachIndexed { idx, hand ->
                        val selected = emojiPreferences.skinToneIndex == idx
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .semantics { contentDescription = "Emoji skin tone ${idx + 1}" }
                                .clickable { onUpdateEmojiPreferences(emojiPreferences.sex, idx) }
                                .padding(2.dp),
                        ) {
                            Surface(
                                shape = CircleShape,
                                color = if (selected) colors.brandTint else colors.elevated,
                                border = BorderStroke(
                                    width = if (selected) 2.dp else 1.dp,
                                    color = if (selected) colors.brandPrimary else colors.hairline,
                                ),
                                modifier = Modifier.size(40.dp),
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Text(text = hand, fontSize = 21.sp)
                                }
                            }
                            Box(
                                modifier = Modifier
                                    .size(width = 22.dp, height = 3.dp)
                                    .clip(RoundedCornerShape(999.dp))
                                    .background(if (selected) colors.brandPrimary else Color.Transparent),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
internal fun BackupPassphraseDialog(
    title: String,
    description: String,
    confirmLabel: String,
    requireConfirmation: Boolean,
    isBusy: Boolean,
    errorMessage: String?,
    onDismiss: () -> Unit,
    onConfirm: (passphrase: String) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }

    val tooShort = password.isNotEmpty() && password.length < 8
    val mismatch = requireConfirmation && confirmPassword.isNotEmpty() && password != confirmPassword
    val canSubmit = !isBusy &&
        password.length >= 8 &&
        (!requireConfirmation || password == confirmPassword)

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.elevated,
        title = { Text(title, color = colors.inkPrimary) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(description, style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Password (min 8 characters)") },
                    singleLine = true,
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showPassword = !showPassword }) {
                            Icon(
                                imageVector = if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (showPassword) "Hide password" else "Show password",
                                tint = colors.inkSecondary,
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                    shape = RoundedCornerShape(14.dp),
                )
                if (requireConfirmation) {
                    OutlinedTextField(
                        value = confirmPassword,
                        onValueChange = { confirmPassword = it },
                        label = { Text("Confirm password") },
                        singleLine = true,
                        visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                        shape = RoundedCornerShape(14.dp),
                    )
                }
                if (tooShort) {
                    Text("Use at least 8 characters.", style = MaterialTheme.typography.bodySmall, color = colors.likeRose)
                } else if (mismatch) {
                    Text("Passwords don't match.", style = MaterialTheme.typography.bodySmall, color = colors.likeRose)
                } else if (!errorMessage.isNullOrBlank()) {
                    Text(errorMessage, style = MaterialTheme.typography.bodySmall, color = colors.likeRose)
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onConfirm(password) },
                enabled = canSubmit,
            ) {
                if (isBusy) {
                    CircularProgressIndicator(color = colors.brandPrimary, strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                } else {
                    Text(
                        text = confirmLabel,
                        color = if (canSubmit) colors.brandPrimary else colors.inkTertiary,
                        fontWeight = FontWeight.Bold,
                    )
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !isBusy) {
                Text("Cancel", color = colors.inkSecondary)
            }
        },
    )
}

@Composable
private fun SignInWithRecoveryKeyDialog(
    initialRelay: String,
    isBusy: Boolean,
    errorMessage: String?,
    onClearError: () -> Unit,
    onDismiss: () -> Unit,
    onSubmit: (recoveryCode: String, deviceLabel: String, customRelay: String) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val defaultDeviceLabel = remember {
        val mfr = Build.MANUFACTURER?.trim().orEmpty()
        val mdl = Build.MODEL?.trim().orEmpty()
        when {
            mdl.isEmpty() -> "Android Phone"
            mfr.isNotEmpty() && !mdl.startsWith(mfr, ignoreCase = true) ->
                "${mfr.replaceFirstChar { it.uppercase() }} $mdl"
            else -> mdl
        }.take(48)
    }
    var recoveryCode by remember { mutableStateOf("") }
    var deviceLabel by remember { mutableStateOf(defaultDeviceLabel) }
    var customRelay by remember(initialRelay) { mutableStateOf(initialRelay) }
    var showAdvanced by remember(initialRelay) { mutableStateOf(initialRelay.isNotBlank()) }
    val canSubmit = !isBusy && recoveryCode.trim().length >= 16

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.elevated,
        title = { Text("Sign In with Recovery Key", color = colors.inkPrimary) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedTextField(
                    value = recoveryCode,
                    onValueChange = {
                        recoveryCode = it
                        if (!errorMessage.isNullOrBlank()) onClearError()
                    },
                    label = { Text("Recovery Key") },
                    placeholder = { Text("MYC-XXXXX-XXXXX-...", color = colors.inkTertiary) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                    shape = RoundedCornerShape(14.dp),
                )
                OutlinedTextField(
                    value = deviceLabel,
                    onValueChange = { if (it.length <= 48) deviceLabel = it },
                    label = { Text("Device Name (Optional)") },
                    placeholder = { Text(defaultDeviceLabel, color = colors.inkTertiary) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                    shape = RoundedCornerShape(14.dp),
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .clickable { showAdvanced = !showAdvanced }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ExpandMore,
                        contentDescription = null,
                        tint = colors.inkSecondary,
                        modifier = Modifier.size(18.dp).rotate(if (showAdvanced) 180f else 0f),
                    )
                    Text("Advanced connection", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
                }
                AnimatedVisibility(visible = showAdvanced) {
                    OutlinedTextField(
                        value = customRelay,
                        onValueChange = {
                            customRelay = it
                            if (!errorMessage.isNullOrBlank()) onClearError()
                        },
                        placeholder = { Text("relay.example.com#code", color = colors.inkTertiary) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                        shape = RoundedCornerShape(14.dp),
                    )
                }
                if (!errorMessage.isNullOrBlank()) {
                    Text(errorMessage, style = MaterialTheme.typography.bodySmall, color = colors.likeRose)
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val label = deviceLabel.trim().ifBlank { defaultDeviceLabel }
                    onSubmit(recoveryCode.trim(), label, customRelay.trim())
                },
                enabled = canSubmit,
            ) {
                if (isBusy) {
                    CircularProgressIndicator(color = colors.brandPrimary, strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                } else {
                    Text(
                        text = "Sign In",
                        color = if (canSubmit) colors.brandPrimary else colors.inkTertiary,
                        fontWeight = FontWeight.Bold,
                    )
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !isBusy) {
                Text("Cancel", color = colors.inkSecondary)
            }
        },
    )
}

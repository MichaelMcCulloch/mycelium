package com.mycelium.app.ui.screens

import android.annotation.SuppressLint
import android.app.Activity
import android.content.ClipData
import android.content.Context
import android.content.ContextWrapper
import android.net.Uri
import android.os.Build
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.ime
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
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.PhotoCamera
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mycelium.app.ui.components.MyceliumBrandMark
import com.mycelium.app.ui.components.keepAboveKeyboard
import com.mycelium.app.ui.theme.LocalMyceliumColors
import com.mycelium.app.ui.util.rememberUriPreviewBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@SuppressLint("UnusedBoxWithConstraintsScope")
@Composable
fun OnboardingScreen(
    onComplete: (displayName: String, handle: String, bio: String, avatarUri: Uri?, reviewOptIn: Boolean) -> Unit,
    onSignInWithRecoveryKey: (recoveryCode: String, deviceLabel: String, customRelay: String) -> Unit,
    onImportAccountBackup: (passphrase: String, backupBytes: ByteArray, customRelay: String, onComplete: (ok: Boolean, error: String?) -> Unit) -> Unit = { _, _, _, cb -> cb(false, "Unavailable") },
    isCreatingProfile: Boolean = false,
    pendingRecoveryCode: String? = null,
    onConfirmRecoverySaved: () -> Unit = {},
    isRestoring: Boolean = false,
    restoreErrorMessage: String? = null,
    onClearRestoreError: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val clipboard = LocalClipboard.current
    val focusManager = LocalFocusManager.current
    val keyboard = LocalSoftwareKeyboardController.current
    val view = LocalView.current
    val scope = rememberCoroutineScope()
    val isImeVisible = WindowInsets.ime.getBottom(LocalDensity.current) > 0

    DisposableEffect(view, pendingRecoveryCode) {
        val window = view.context.findActivity()?.window
        if (pendingRecoveryCode != null) window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }

    val defaultDeviceLabel = remember { Build.MODEL?.takeIf { it.isNotBlank() } ?: "Android Phone" }
    var isSignInMode by rememberSaveable { mutableStateOf(false) }
    var displayName by rememberSaveable { mutableStateOf("") }
    var usernameRaw by rememberSaveable { mutableStateOf("") }
    var usernameEdited by rememberSaveable { mutableStateOf(false) }
    var bio by rememberSaveable { mutableStateOf("") }
    var avatarUri by remember { mutableStateOf<Uri?>(null) }
    var reviewOptIn by rememberSaveable { mutableStateOf(true) }
    var recoveryCode by rememberSaveable { mutableStateOf("") }
    var deviceLabel by rememberSaveable { mutableStateOf(defaultDeviceLabel) }
    var customRelay by rememberSaveable { mutableStateOf("") }
    var showCustomRelay by rememberSaveable { mutableStateOf(false) }
    var pendingBackupBytes by remember { mutableStateOf<ByteArray?>(null) }
    var backupImportError by rememberSaveable { mutableStateOf<String?>(null) }

    val avatarPreview = rememberUriPreviewBitmap(avatarUri)
    val avatarPicker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { if (it != null) avatarUri = it }
    val backupFilePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val loaded = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                }.getOrNull()
            }
            if (loaded == null || loaded.isEmpty()) {
                backupImportError = "Couldn't read that backup file."
            } else {
                onClearRestoreError()
                backupImportError = null
                pendingBackupBytes = loaded
            }
        }
    }

    val cleanName = displayName.trim()
    val cleanUsername = sanitizeHandleChars(usernameRaw)
    val canContinue = cleanName.isNotEmpty() && cleanUsername.isNotEmpty() && !isCreatingProfile
    val canSignIn = recoveryCode.trim().isNotEmpty() && !isRestoring

    val submitSignIn = {
        if (canSignIn) {
            keyboard?.hide()
            val cleanCode = recoveryCode.trim()
            val cleanDevice = deviceLabel.trim().ifBlank { defaultDeviceLabel }
            onSignInWithRecoveryKey(cleanCode, cleanDevice, customRelay.trim())
        }
    }

    BoxWithConstraints(
        modifier = modifier.fillMaxSize().background(colors.canvas).statusBarsPadding().navigationBarsPadding().imePadding(),
        contentAlignment = Alignment.Center,
    ) {
        val compactIme = isImeVisible && maxHeight < 560.dp
        val compactRec = maxHeight < 680.dp

        Column(
            modifier = Modifier.widthIn(max = 460.dp).fillMaxWidth().verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = if (compactIme || compactRec) 12.dp else 28.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(if (compactIme || (pendingRecoveryCode != null && compactRec)) 12.dp else 20.dp),
        ) {
            if (pendingRecoveryCode != null) {
                OnboardingRecoveryCodeStep(pendingRecoveryCode, onConfirmRecoverySaved, compactRec)
            } else {
                OnboardingModeSegmentedTab(
                    isSignInMode = isSignInMode,
                    enabled = !isCreatingProfile && !isRestoring,
                    onSelectMode = { signIn ->
                        if (isSignInMode != signIn) {
                            onClearRestoreError()
                            isSignInMode = signIn
                        }
                    },
                )

                if (!isSignInMode) {
                    AnimatedVisibility(visible = !compactIme) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Box(modifier = Modifier.size(84.dp).clickable { avatarPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) }) {
                                Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.fillMaxSize()) {
                                    if (avatarPreview != null) Image(avatarPreview, "Selected profile photo", contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize().clip(CircleShape))
                                    else Box(contentAlignment = Alignment.Center) { MyceliumBrandMark(size = 42.dp, tint = colors.brandPrimary) }
                                }
                                Surface(shape = CircleShape, color = colors.brandPrimary, modifier = Modifier.align(Alignment.BottomEnd).size(26.dp).border(2.dp, colors.canvas, CircleShape)) {
                                    Box(contentAlignment = Alignment.Center) { Icon(Icons.Rounded.PhotoCamera, "Add profile photo", tint = Color.White, modifier = Modifier.size(14.dp)) }
                                }
                            }
                            Text(if (avatarPreview != null) "Change profile photo" else "Add profile photo", style = MaterialTheme.typography.labelLarge, color = colors.brandPrimary, modifier = Modifier.clickable { avatarPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) })
                            Text("Welcome to Mycelium", fontSize = 26.sp, fontWeight = FontWeight.Bold, color = colors.inkPrimary, textAlign = TextAlign.Center)
                            Text("Create your profile. Your account lives on your device — no phone number, email, or central server required.", style = MaterialTheme.typography.bodyLarge, color = colors.inkSecondary, textAlign = TextAlign.Center)
                        }
                    }
                    if (compactIme) {
                        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(36.dp)) {
                                if (avatarPreview != null) Image(avatarPreview, "Photo", contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize().clip(CircleShape))
                                else Box(contentAlignment = Alignment.Center) { MyceliumBrandMark(size = 20.dp, tint = colors.brandPrimary) }
                            }
                            Text("Welcome to Mycelium", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = colors.inkPrimary)
                        }
                    }

                    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(if (compactIme) 10.dp else 14.dp)) {
                        OutlinedTextField(
                            value = displayName,
                            onValueChange = { u -> if (u.length <= 60) { displayName = u; if (!usernameEdited) usernameRaw = u.trim().lowercase().replace(Regex("[^a-z0-9._-]"), "").take(24) } },
                            modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                            label = { Text("Your Name") }, singleLine = true, shape = RoundedCornerShape(16.dp),
                            keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Words, imeAction = ImeAction.Next),
                            keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                        )
                        OutlinedTextField(
                            value = usernameRaw,
                            onValueChange = { usernameEdited = true; usernameRaw = sanitizeHandleChars(it) },
                            modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                            label = { Text("Username") }, prefix = { Text("@", color = colors.inkSecondary) }, singleLine = true, shape = RoundedCornerShape(16.dp),
                            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                            keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                        )
                        Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(if (compactIme) 10.dp else 16.dp)) {
                            OutlinedTextField(
                                value = bio,
                                onValueChange = { if (it.length <= 160) bio = it },
                                modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                                label = { Text("Short Bio (Optional)") }, maxLines = 2, shape = RoundedCornerShape(16.dp),
                                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                                keyboardActions = KeyboardActions(onDone = {
                                    if (canContinue) { keyboard?.hide(); onComplete(cleanName, "@$cleanUsername", bio.trim(), avatarUri, reviewOptIn) }
                                    else { focusManager.clearFocus(); keyboard?.hide() }
                                }),
                            )
                            Surface(
                                shape = RoundedCornerShape(16.dp),
                                color = colors.subtle,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .border(1.dp, colors.hairline, RoundedCornerShape(16.dp)),
                            ) {
                                Column(
                                    modifier = Modifier.padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Text(
                                        text = "Community Review",
                                        style = MaterialTheme.typography.titleMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = colors.inkPrimary,
                                    )
                                    Text(
                                        text = "How it works: Reported disputes are reviewed independently by a randomly selected panel of peers with all names and handles removed, and outcomes require consensus.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.inkSecondary,
                                    )
                                    Text(
                                        text = "What may be presented: Anonymized message or post transcripts and surrounding context from user reports, which can include offensive, harassing, or mature text (illegal abuse media is never sent to reviewers).",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.inkSecondary,
                                    )
                                    Text(
                                        text = "What is expected: Impartial, confidential, good-faith judgment based strictly on the facts presented. You can turn this off anytime in Settings.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.inkSecondary,
                                    )
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { reviewOptIn = !reviewOptIn }
                                            .padding(top = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                                    ) {
                                        Text(
                                            text = "Help review community reports",
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            color = colors.inkPrimary,
                                            modifier = Modifier.weight(1f),
                                        )
                                        Switch(
                                            checked = reviewOptIn,
                                            onCheckedChange = { reviewOptIn = it },
                                            colors = SwitchDefaults.colors(
                                                checkedThumbColor = Color.White,
                                                checkedTrackColor = colors.brandPrimary,
                                            ),
                                        )
                                    }
                                }
                            }
                            Button(
                                onClick = { if (canContinue) { keyboard?.hide(); onComplete(cleanName, "@$cleanUsername", bio.trim(), avatarUri, reviewOptIn) } },
                                enabled = canContinue, modifier = Modifier.fillMaxWidth().height(52.dp), shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White, disabledContainerColor = colors.brandTint, disabledContentColor = colors.inkTertiary),
                            ) {
                                if (isCreatingProfile) CircularProgressIndicator(color = Color.White, strokeWidth = 2.dp, modifier = Modifier.size(20.dp))
                                else Text("Continue", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                } else {
                    AnimatedVisibility(visible = !compactIme) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(72.dp)) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(Icons.Rounded.Key, null, tint = colors.brandPrimary, modifier = Modifier.size(34.dp))
                                }
                            }
                            Text("Sign In to Mycelium", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = colors.inkPrimary, textAlign = TextAlign.Center)
                            Text(
                                "Enter your Recovery Key to sign in on this phone and sync your messages and friends.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = colors.inkSecondary,
                                textAlign = TextAlign.Center,
                            )
                        }
                    }
                    if (compactIme) {
                        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(36.dp)) {
                                Box(contentAlignment = Alignment.Center) { Icon(Icons.Rounded.Key, null, tint = colors.brandPrimary, modifier = Modifier.size(18.dp)) }
                            }
                            Text("Sign In to Mycelium", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = colors.inkPrimary)
                        }
                    }

                    OutlinedTextField(
                        value = recoveryCode,
                        onValueChange = { recoveryCode = it; if (restoreErrorMessage != null) onClearRestoreError() },
                        modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                        label = { Text("Recovery Key") },
                        placeholder = { Text("MYC-XXXXX-XXXXX-...", color = colors.inkTertiary) },
                        singleLine = true,
                        shape = RoundedCornerShape(16.dp),
                        trailingIcon = {
                            TextButton(
                                onClick = {
                                    scope.launch {
                                        val entry = clipboard.getClipEntry()
                                        val pasted = entry?.clipData
                                            ?.takeIf { it.itemCount > 0 }
                                            ?.getItemAt(0)
                                            ?.coerceToText(context)
                                            ?.toString()
                                            ?.trim()
                                            .orEmpty()
                                        if (pasted.isNotEmpty()) {
                                            recoveryCode = pasted
                                            if (restoreErrorMessage != null) onClearRestoreError()
                                        }
                                    }
                                },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            ) {
                                Icon(Icons.Rounded.ContentPaste, null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Paste", fontWeight = FontWeight.SemiBold)
                            }
                        },
                        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters, imeAction = ImeAction.Next),
                        keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                    )

                    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(if (compactIme) 10.dp else 16.dp)) {
                        OutlinedTextField(
                            value = deviceLabel,
                            onValueChange = { if (it.length <= 48) deviceLabel = it },
                            modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                            label = { Text("Device Name (Optional)") },
                            placeholder = { Text(defaultDeviceLabel, color = colors.inkTertiary) },
                            singleLine = true,
                            shape = RoundedCornerShape(16.dp),
                            keyboardOptions = KeyboardOptions(
                                capitalization = KeyboardCapitalization.Words,
                                imeAction = if (showCustomRelay) ImeAction.Next else ImeAction.Done,
                            ),
                            keyboardActions = KeyboardActions(
                                onNext = { focusManager.moveFocus(FocusDirection.Down) },
                                onDone = {
                                    if (canSignIn) submitSignIn()
                                    else { focusManager.clearFocus(); keyboard?.hide() }
                                },
                            ),
                        )

                        Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            val chevronRotation by animateFloatAsState(
                                targetValue = if (showCustomRelay) 180f else 0f,
                                label = "customRelayChevron",
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable { showCustomRelay = !showCustomRelay }
                                    .padding(horizontal = 4.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ExpandMore,
                                    contentDescription = null,
                                    tint = colors.inkSecondary,
                                    modifier = Modifier.size(20.dp).rotate(chevronRotation),
                                )
                                Text(
                                    text = "Advanced connection",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = colors.inkSecondary,
                                )
                            }
                            AnimatedVisibility(visible = showCustomRelay) {
                                Column(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    OutlinedTextField(
                                        value = customRelay,
                                        onValueChange = {
                                            customRelay = it
                                            if (restoreErrorMessage != null) onClearRestoreError()
                                        },
                                        modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                                        placeholder = { Text("relay.example.com#code", color = colors.inkTertiary) },
                                        singleLine = true,
                                        shape = RoundedCornerShape(16.dp),
                                        keyboardOptions = KeyboardOptions(
                                            capitalization = KeyboardCapitalization.None,
                                            autoCorrectEnabled = false,
                                            imeAction = ImeAction.Done,
                                        ),
                                        keyboardActions = KeyboardActions(onDone = {
                                            if (canSignIn) submitSignIn()
                                            else { focusManager.clearFocus(); keyboard?.hide() }
                                        }),
                                    )
                                    Text(
                                        text = "Leave blank to use the standard relay.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.inkSecondary,
                                        modifier = Modifier.padding(horizontal = 4.dp),
                                    )
                                }
                            }
                        }

                        if (!restoreErrorMessage.isNullOrBlank()) {
                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = colors.likeRose.copy(alpha = 0.12f),
                                modifier = Modifier.fillMaxWidth().border(1.dp, colors.likeRose.copy(alpha = 0.4f), RoundedCornerShape(14.dp)),
                            ) {
                                Text(restoreErrorMessage, color = colors.likeRose, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(14.dp))
                            }
                        }

                        Button(
                            onClick = submitSignIn,
                            enabled = canSignIn,
                            modifier = Modifier.fillMaxWidth().height(52.dp),
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = colors.brandPrimary,
                                contentColor = Color.White,
                                disabledContainerColor = colors.brandTint,
                                disabledContentColor = colors.inkTertiary,
                            ),
                        ) {
                            if (isRestoring) CircularProgressIndicator(color = Color.White, strokeWidth = 2.dp, modifier = Modifier.size(20.dp))
                            else Text("Sign In", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                        }

                        OutlinedButton(
                            onClick = {
                                keyboard?.hide()
                                backupImportError = null
                                backupFilePicker.launch(arrayOf("application/octet-stream", "*/*"))
                            },
                            enabled = !isRestoring,
                            modifier = Modifier.fillMaxWidth().height(48.dp),
                            shape = RoundedCornerShape(999.dp),
                        ) {
                            Icon(Icons.Rounded.FolderOpen, null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Import Backup File", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }
    }

    pendingBackupBytes?.let { bytes ->
        BackupPassphraseDialog(
            title = "Import Backup File",
            description = "Enter the password you used when exporting this encrypted backup file.",
            confirmLabel = "Import",
            requireConfirmation = false,
            isBusy = isRestoring,
            errorMessage = backupImportError ?: restoreErrorMessage,
            onDismiss = {
                if (!isRestoring) {
                    bytes.fill(0)
                    pendingBackupBytes = null
                    backupImportError = null
                }
            },
            onConfirm = { pass ->
                backupImportError = null
                onImportAccountBackup(pass, bytes, customRelay.trim()) { ok, err ->
                    if (ok) {
                        bytes.fill(0)
                        pendingBackupBytes = null
                    } else {
                        backupImportError = err ?: "Couldn't import backup file."
                    }
                }
            },
        )
    }
}

@Composable
private fun OnboardingModeSegmentedTab(
    isSignInMode: Boolean,
    enabled: Boolean,
    onSelectMode: (signIn: Boolean) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    Surface(
        shape = RoundedCornerShape(999.dp),
        color = colors.subtle,
        modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(999.dp)),
    ) {
        Row(modifier = Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            listOf(false to "New Account", true to "Sign In").forEach { (signInTab, label) ->
                val selected = isSignInMode == signInTab
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = if (selected) colors.brandPrimary else Color.Transparent,
                    modifier = Modifier.weight(1f).clip(RoundedCornerShape(999.dp)).clickable(enabled = enabled) { onSelectMode(signInTab) },
                ) {
                    Box(modifier = Modifier.padding(vertical = 10.dp), contentAlignment = Alignment.Center) {
                        Text(
                            label,
                            fontSize = 14.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            color = if (selected) Color.White else colors.inkSecondary,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun OnboardingRecoveryCodeStep(recoveryCode: String, onContinue: () -> Unit, compact: Boolean) {
    val colors = LocalMyceliumColors.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    var copied by remember(recoveryCode) { mutableStateOf(false) }
    var savedConfirmed by remember(recoveryCode) { mutableStateOf(false) }

    Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(if (compact) 52.dp else 76.dp)) {
        Box(contentAlignment = Alignment.Center) { Icon(Icons.Rounded.Shield, null, tint = colors.brandPrimary, modifier = Modifier.size(if (compact) 26.dp else 38.dp)) }
    }
    Text("Save Your Recovery Key", fontSize = if (compact) 21.sp else 24.sp, fontWeight = FontWeight.Bold, color = colors.inkPrimary, textAlign = TextAlign.Center)
    Text("Use your Recovery Key to sign in on another phone or computer, or to recover your account if you lose this device.", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, textAlign = TextAlign.Center)
    Surface(shape = RoundedCornerShape(18.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(18.dp))) {
        SelectionContainer {
            Text(recoveryCode, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 15.sp, lineHeight = 22.sp, color = colors.inkPrimary, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(16.dp, if (compact) 12.dp else 18.dp))
        }
    }
    OutlinedButton(
        onClick = { scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("Recovery Key", recoveryCode))); copied = true } },
        modifier = Modifier.fillMaxWidth().height(48.dp), shape = RoundedCornerShape(999.dp),
    ) {
        Icon(if (copied) Icons.Rounded.Check else Icons.Rounded.ContentCopy, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
        Text(if (copied) "Copied to clipboard" else "Copy Recovery Key", fontWeight = FontWeight.SemiBold)
    }
    Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).border(1.dp, colors.hairline, RoundedCornerShape(16.dp)).clickable { savedConfirmed = !savedConfirmed }) {
        Row(modifier = Modifier.fillMaxWidth().padding(12.dp, if (compact) 6.dp else 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Checkbox(checked = savedConfirmed, onCheckedChange = { savedConfirmed = it }, colors = CheckboxDefaults.colors(checkedColor = colors.brandPrimary, uncheckedColor = colors.inkSecondary, checkmarkColor = Color.White))
            Text("I've saved my recovery key in a safe place", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, color = colors.inkPrimary, modifier = Modifier.weight(1f))
        }
    }
    Button(
        onClick = onContinue, enabled = savedConfirmed, modifier = Modifier.fillMaxWidth().height(52.dp), shape = RoundedCornerShape(999.dp),
        colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White, disabledContainerColor = colors.brandTint, disabledContentColor = colors.inkTertiary),
    ) { Text("Continue to Mycelium", fontSize = 16.sp, fontWeight = FontWeight.SemiBold) }
}

private fun sanitizeHandleChars(raw: String): String =
    raw.trim().removePrefix("@").lowercase().replace(Regex("[^a-z0-9._-]"), "").take(24)

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

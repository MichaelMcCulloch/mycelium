package com.mycelium.app.ui.components

import android.annotation.SuppressLint
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Group
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.PermMedia
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Videocam
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.WindowCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.mycelium.app.R
import com.mycelium.app.model.DefaultAvatarSeedColor
import com.mycelium.app.model.FeedPost
import com.mycelium.app.model.FriendProfile
import com.mycelium.app.model.GroupSummary
import com.mycelium.app.model.VisibilityRingSpec
import com.mycelium.app.ui.theme.LocalMyceliumColors
import com.mycelium.app.ui.util.ImagePickerUtil
import com.mycelium.app.ui.util.rememberDecodedBitmap
import com.mycelium.app.ui.util.rememberUriPreviewBitmap
import kotlinx.coroutines.delay
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

val LocalMeshClockOffsetMs = compositionLocalOf { 0L }

/**
 * Keeps the decorated field or composer row cleanly scrolled into view above the rising
 * soft keyboard with [extraBottomClearance] margin, re-requesting on focus, IME height
 * changes, and multiline text expansion.
 */
@OptIn(ExperimentalFoundationApi::class)
fun Modifier.keepAboveKeyboard(extraBottomClearance: Dp = 16.dp): Modifier = composed {
    val bringIntoViewRequester = remember { BringIntoViewRequester() }
    val density = LocalDensity.current
    val imeBottomPx = WindowInsets.ime.getBottom(density)
    var hasFocus by remember { mutableStateOf(false) }
    var layoutSize by remember { mutableStateOf(IntSize.Zero) }

    LaunchedEffect(hasFocus, imeBottomPx, layoutSize.height) {
        if (hasFocus && imeBottomPx > 0 && layoutSize.height > 0) {
            val clearancePx = with(density) { extraBottomClearance.toPx() }
            val targetRect = Rect(
                left = 0f,
                top = 0f,
                right = layoutSize.width.toFloat().coerceAtLeast(1f),
                bottom = layoutSize.height.toFloat() + clearancePx,
            )
            bringIntoViewRequester.bringIntoView(targetRect)
            withFrameNanos { }
            bringIntoViewRequester.bringIntoView(targetRect)
        }
    }

    this
        .bringIntoViewRequester(bringIntoViewRequester)
        .onSizeChanged { layoutSize = it }
        .onFocusChanged { hasFocus = it.hasFocus }
}

@Composable
fun rememberCurrentUnixSeconds(refreshIntervalMs: Long = 60_000L): Long {
    val offsetMs = LocalMeshClockOffsetMs.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val now by produceState(
        initialValue = (System.currentTimeMillis() + offsetMs) / 1000L,
        key1 = offsetMs,
        key2 = lifecycleOwner,
        key3 = refreshIntervalMs,
    ) {
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                value = (System.currentTimeMillis() + offsetMs) / 1000L
                delay(refreshIntervalMs)
            }
        }
    }
    return now
}

@Composable
fun dynamicRelativeTimestamp(preformatted: String, timestampUnixS: Long): String {
    if (preformatted.isNotBlank() && preformatted != "now") return preformatted
    if (timestampUnixS <= 0L) return preformatted
    val delta = (rememberCurrentUnixSeconds() - timestampUnixS).coerceAtLeast(0L)
    return when {
        delta < 45L -> "just now"
        delta < 3600L -> "${delta / 60L}m"
        delta < 86_400L -> "${delta / 3600L}h"
        else -> "${delta / 86_400L}d"
    }
}

@SuppressLint("NewApi")
fun formatLocalChatTime(
    displayTimestampMs: Long,
    fallbackLabel: String,
    is24Hour: Boolean,
    zoneId: ZoneId = ZoneId.systemDefault(),
    nowMs: Long = System.currentTimeMillis(),
): String {
    if (displayTimestampMs <= 0L) return fallbackLabel
    val messageZdt = Instant.ofEpochMilli(displayTimestampMs).atZone(zoneId)
    val nowZdt = Instant.ofEpochMilli(nowMs).atZone(zoneId)
    val sameLocalDay = messageZdt.toLocalDate() == nowZdt.toLocalDate()
    val pattern = if (sameLocalDay) {
        if (is24Hour) "HH:mm" else "h:mm a"
    } else {
        if (is24Hour) "MMM d, HH:mm" else "MMM d, h:mm a"
    }
    return DateTimeFormatter.ofPattern(pattern, Locale.getDefault()).format(messageZdt)
}

@SuppressLint("NewApi")
fun formatLocalEventTime(
    startsUnixS: Long,
    fallbackLabel: String,
    is24Hour: Boolean,
    zoneId: ZoneId = ZoneId.systemDefault(),
): String {
    if (startsUnixS <= 0L) return fallbackLabel
    val eventZdt = Instant.ofEpochSecond(startsUnixS).atZone(zoneId)
    val pattern = if (is24Hour) "EEE, MMM d · HH:mm" else "EEE, MMM d · h:mm a"
    return DateTimeFormatter.ofPattern(pattern, Locale.getDefault()).format(eventZdt)
}

@Composable
fun SyncModalSheetSystemBars(forceDarkContent: Boolean? = null) {
    val isDarkTheme = LocalMyceliumColors.current.isDark
    val lightIcons = forceDarkContent ?: !isDarkTheme
    val view = LocalView.current
    SideEffect {
        val window = (view.parent as? DialogWindowProvider)?.window ?: return@SideEffect
        val controller = WindowCompat.getInsetsController(window, view)
        controller.isAppearanceLightStatusBars = lightIcons
        controller.isAppearanceLightNavigationBars = lightIcons
    }
}

@Composable
fun MyceliumBrandMark(
    modifier: Modifier = Modifier,
    size: Dp = 26.dp,
    @Suppress("UNUSED_PARAMETER") tint: Color = LocalMyceliumColors.current.brandPrimary,
) {
    Image(
        painter = painterResource(id = R.drawable.mycelium_brand_emblem),
        contentDescription = null,
        contentScale = ContentScale.Fit,
        modifier = modifier.size(size),
    )
}

@Composable
fun FriendAvatar(
    name: String,
    colorHex: Long,
    size: Dp = 42.dp,
    showOnlineDot: Boolean = false,
    avatarData: String? = null,
    ringWidth: Dp = 0.dp,
    ringColor: Color = Color.Transparent,
    dotBorderColor: Color = LocalMyceliumColors.current.canvas,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    val decodedBitmap = rememberDecodedBitmap(avatarData)
    val initials = remember(name) {
        name.trim().split(" ").filter { it.isNotEmpty() }.take(2).joinToString("") { it.first().uppercase() }.ifEmpty { "M" }
    }
    Box(modifier = modifier.size(size)) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .then(if (ringWidth > 0.dp) Modifier.background(ringColor, CircleShape).padding(ringWidth) else Modifier)
                .clip(CircleShape),
        ) {
            if (decodedBitmap != null) {
                Image(bitmap = decodedBitmap, contentDescription = name, contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize())
            } else {
                Box(modifier = Modifier.fillMaxSize().background(Color(colorHex)), contentAlignment = Alignment.Center) {
                    Text(
                        text = initials,
                        color = Color.White,
                        fontWeight = FontWeight.Bold,
                        fontSize = ((size - ringWidth * 2).value.coerceAtLeast(12f) * 0.36f).sp,
                    )
                }
            }
        }
        if (showOnlineDot) {
            val dotSize = (size * 0.24f).coerceIn(11.dp, 18.dp)
            val dotStroke = if (size >= 60.dp) 2.5.dp else 2.dp
            Box(
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .size(dotSize)
                    .background(dotBorderColor, CircleShape)
                    .padding(dotStroke)
                    .background(colors.onlineGreen, CircleShape),
            )
        }
    }
}

@Composable
fun HandleWithTag(
    handle: String,
    shortTag: String,
    modifier: Modifier = Modifier,
    style: TextStyle = MaterialTheme.typography.bodyMedium,
    color: Color = LocalMyceliumColors.current.inkSecondary,
    tagColor: Color = LocalMyceliumColors.current.inkTertiary.copy(alpha = 0.65f),
    suffix: String = "",
    maxLines: Int = 1,
) {
    val cleanHandle = handle.trim().let { h ->
        when {
            h.isBlank() -> ""
            h.startsWith("@") -> h
            else -> "@$h"
        }
    }
    val cleanTag = shortTag.trim().removePrefix("#")
    val annotated = remember(cleanHandle, cleanTag, suffix, color, tagColor) {
        buildAnnotatedString {
            if (cleanHandle.isNotEmpty()) {
                withStyle(SpanStyle(color = color)) {
                    append(cleanHandle)
                }
                if (cleanTag.isNotEmpty()) {
                    withStyle(SpanStyle(color = tagColor)) {
                        append("#$cleanTag")
                    }
                }
            }
            if (suffix.isNotEmpty()) {
                withStyle(SpanStyle(color = color)) {
                    append(suffix)
                }
            }
        }
    }
    Text(
        text = annotated,
        modifier = modifier,
        style = style,
        maxLines = maxLines,
        overflow = TextOverflow.Ellipsis,
    )
}

@androidx.compose.runtime.Immutable
data class MentionCandidate(
    val peerId: String,
    val rootId: String = "",
    val handle: String,
    val shortTag: String = "",
    val displayName: String,
    val avatarDataUrl: String? = null,
    val avatarColorHex: Long = DefaultAvatarSeedColor,
)

fun buildMentionCandidates(
    profiles: List<FriendProfile>,
    localPeerId: String,
    localHandle: String,
    localDisplayName: String,
    localAvatarDataUrl: String?,
    localAvatarColorHex: Long = 0xFF1185FE,
    localRootId: String = "",
    localShortTag: String = "",
): List<MentionCandidate> {
    val seen = LinkedHashSet<String>()
    val out = ArrayList<MentionCandidate>(profiles.size + 1)
    for (p in profiles) {
        val h = p.handle.trim()
        if (h.isBlank()) continue
        val key = p.rootId.ifBlank { p.id }.ifBlank { h.removePrefix("@").lowercase() }
        if (!seen.add(key)) continue
        out.add(
            MentionCandidate(
                peerId = p.id,
                rootId = p.rootId,
                handle = if (h.startsWith("@")) h else "@$h",
                shortTag = p.shortTag,
                displayName = p.displayName.ifBlank { h.removePrefix("@") },
                avatarDataUrl = p.avatarDataUrl,
                avatarColorHex = p.avatarColorHex,
            ),
        )
    }
    val lh = localHandle.trim()
    if (lh.isNotBlank()) {
        val key = localRootId.ifBlank { localPeerId }.ifBlank { lh.removePrefix("@").lowercase() }
        if (seen.add(key)) {
            out.add(
                MentionCandidate(
                    peerId = localPeerId,
                    rootId = localRootId,
                    handle = if (lh.startsWith("@")) lh else "@$lh",
                    shortTag = localShortTag,
                    displayName = localDisplayName.ifBlank { lh.removePrefix("@") },
                    avatarDataUrl = localAvatarDataUrl,
                    avatarColorHex = localAvatarColorHex,
                ),
            )
        }
    }
    return out
}

fun detectActiveMentionQuery(text: String): Pair<Int, String>? {
    if (text.isEmpty()) return null
    val atIdx = text.lastIndexOf('@')
    if (atIdx < 0) return null
    if (atIdx > 0 && !text[atIdx - 1].isWhitespace() && text[atIdx - 1] != '(' && text[atIdx - 1] != '[') return null
    val query = text.substring(atIdx + 1)
    if (query.length > 40 || query.any { it.isWhitespace() }) return null
    return atIdx to query
}

fun applyMentionCandidate(text: String, atIndex: Int, handle: String): String {
    val cleanHandle = handle.trim().removePrefix("@")
    val prefix = if (atIndex in 0..text.length) text.substring(0, atIndex) else text
    return "$prefix@$cleanHandle "
}

@Composable
fun MentionAutocompleteBar(
    draft: String,
    candidates: List<MentionCandidate>,
    onSelectMention: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val active = remember(draft) { detectActiveMentionQuery(draft) } ?: return
    val (atIdx, query) = active
    val matches = remember(candidates, query) {
        val q = query.lowercase()
        candidates.filter { c ->
            q.isEmpty() ||
                c.handle.removePrefix("@").lowercase().contains(q) ||
                c.displayName.lowercase().contains(q)
        }.take(6)
    }
    if (matches.isEmpty()) return
    val colors = LocalMyceliumColors.current
    LazyRow(
        modifier = modifier
            .fillMaxWidth()
            .background(colors.subtle)
            .padding(horizontal = 10.dp, vertical = 6.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        items(matches, key = { it.rootId.ifBlank { it.peerId }.ifBlank { it.handle } }) { candidate ->
            Surface(
                shape = RoundedCornerShape(999.dp),
                color = colors.elevated,
                modifier = Modifier
                    .clip(RoundedCornerShape(999.dp))
                    .border(1.dp, colors.hairline, RoundedCornerShape(999.dp))
                    .clickable { onSelectMention(applyMentionCandidate(draft, atIdx, candidate.handle)) },
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    FriendAvatar(
                        name = candidate.displayName,
                        colorHex = candidate.avatarColorHex,
                        size = 22.dp,
                        avatarData = candidate.avatarDataUrl,
                    )
                    Text(
                        text = candidate.displayName,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.inkPrimary,
                        maxLines = 1,
                    )
                    HandleWithTag(
                        handle = candidate.handle,
                        shortTag = candidate.shortTag,
                        style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.sp),
                        color = colors.inkSecondary,
                        maxLines = 1,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun NewPostBottomSheet(
    quotingPost: FeedPost? = null,
    mentionCandidates: List<MentionCandidate> = emptyList(),
    groups: List<GroupSummary> = emptyList(),
    localBoardOptedIn: Boolean = true,
    localDefaultPseudonymous: Boolean = true,
    initialTargetGroupId: String? = null,
    initialIsLocal: Boolean = false,
    onDismiss: () -> Unit,
    onPublish: (
        body: String,
        ringCode: String,
        mediaUri: Uri?,
        quotedPost: FeedPost?,
        targetGroupId: String?,
        isLocal: Boolean,
        pseudonymous: Boolean,
    ) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var body by remember { mutableStateOf("") }
    var selectedRing by remember { mutableStateOf(VisibilityRingSpec.DEFAULT) }
    var selectedGroupId by remember(initialTargetGroupId) { mutableStateOf(initialTargetGroupId) }
    var targetLocal by remember(initialIsLocal, localBoardOptedIn) { mutableStateOf(initialIsLocal && localBoardOptedIn) }
    var postPseudonymously by remember(localDefaultPseudonymous) { mutableStateOf(localDefaultPseudonymous) }
    var selectedMediaUri by remember { mutableStateOf<Uri?>(null) }
    var mediaError by remember { mutableStateOf<String?>(null) }
    var isVideoSelected by remember { mutableStateOf(false) }
    val imagePreview = rememberUriPreviewBitmap(selectedMediaUri, isVideo = isVideoSelected)

    val mediaPickerLauncher = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val displayName = ImagePickerUtil.queryDisplayName(context, uri)
        val mime = ImagePickerUtil.resolveEffectiveMime(context, uri, displayName)
        if (ImagePickerUtil.isAudioMimeOrExtension(mime, displayName ?: uri.lastPathSegment)) {
            mediaError = ImagePickerUtil.AUDIO_UNSUPPORTED_ERROR
            selectedMediaUri = null
            isVideoSelected = false
        } else {
            mediaError = null
            selectedMediaUri = uri
            isVideoSelected = ImagePickerUtil.isVideoMimeOrExtension(mime, displayName ?: uri.lastPathSegment)
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.elevated,
        contentColor = colors.inkPrimary,
    ) {
        SyncModalSheetSystemBars()
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(if (quotingPost != null) "Quote Post" else "New Post", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
                Button(
                    onClick = {
                        onPublish(
                            body,
                            selectedRing.code,
                            selectedMediaUri,
                            if (targetLocal) null else quotingPost,
                            if (targetLocal) null else selectedGroupId,
                            targetLocal,
                            postPseudonymously,
                        )
                        onDismiss()
                    },
                    enabled = body.isNotBlank() || selectedMediaUri != null || (!targetLocal && quotingPost != null),
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                ) { Text("Share", fontWeight = FontWeight.SemiBold) }
            }

            OutlinedTextField(
                value = body,
                onValueChange = { if (it.length <= 2000) body = it },
                modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp).keepAboveKeyboard(16.dp),
                placeholder = { Text(if (quotingPost != null) "Add your comment..." else "Share a moment with your circle…", color = colors.inkTertiary) },
                minLines = 4,
                maxLines = 8,
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = colors.brandPrimary,
                    unfocusedBorderColor = colors.hairline,
                    focusedContainerColor = colors.subtle,
                    unfocusedContainerColor = colors.subtle,
                    focusedTextColor = colors.inkPrimary,
                    unfocusedTextColor = colors.inkPrimary,
                ),
                shape = RoundedCornerShape(16.dp),
            )
            MentionAutocompleteBar(
                draft = body,
                candidates = mentionCandidates,
                onSelectMention = { updated -> if (updated.length <= 2000) body = updated },
                modifier = Modifier.clip(RoundedCornerShape(12.dp)),
            )

            if (quotingPost != null) {
                QuotedPostCard(quoted = quotingPost.toQuotedPreview(), onClick = {})
            }
            if (mediaError != null) {
                Surface(shape = RoundedCornerShape(12.dp), color = colors.likeRose.copy(alpha = 0.12f), modifier = Modifier.fillMaxWidth()) {
                    Text(mediaError.orEmpty(), color = colors.likeRose, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(12.dp, 8.dp))
                }
            }
            if (selectedMediaUri != null) {
                Surface(shape = RoundedCornerShape(14.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(14.dp))) {
                    Row(modifier = Modifier.fillMaxWidth().padding(12.dp, 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        if (imagePreview != null) {
                            Image(bitmap = imagePreview, contentDescription = "Selected photo", contentScale = ContentScale.Crop, modifier = Modifier.size(48.dp).clip(RoundedCornerShape(10.dp)))
                        } else {
                            Surface(shape = RoundedCornerShape(10.dp), color = colors.brandTint, modifier = Modifier.size(48.dp)) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(if (isVideoSelected) Icons.Rounded.Videocam else Icons.Rounded.PermMedia, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
                                }
                            }
                        }
                        Text(if (isVideoSelected) "Video clip attached" else "Photo attached", style = MaterialTheme.typography.labelLarge, color = colors.inkPrimary, modifier = Modifier.weight(1f))
                        IconButton(onClick = { selectedMediaUri = null; isVideoSelected = false; mediaError = null }) {
                            Icon(Icons.Rounded.Close, "Remove media", tint = colors.inkSecondary)
                        }
                    }
                }
            }

            OutlinedButton(
                onClick = { mediaPickerLauncher.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo)) },
                shape = RoundedCornerShape(999.dp),
            ) {
                Icon(Icons.Rounded.PermMedia, null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text(if (selectedMediaUri == null) "Add Photo or Video" else "Change Photo or Video", fontWeight = FontWeight.SemiBold)
            }

            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(VisibilityRingSpec.FRIENDS, VisibilityRingSpec.PUBLIC).forEach { spec ->
                    val isSelected = !targetLocal && selectedGroupId == null && selectedRing == spec
                    FilterChip(
                        selected = isSelected,
                        onClick = {
                            targetLocal = false
                            selectedGroupId = null
                            selectedRing = spec
                        },
                        leadingIcon = if (spec.isPublic) {
                            { Icon(Icons.Rounded.Public, null, modifier = Modifier.size(16.dp)) }
                        } else null,
                        label = { Text(spec.label, maxLines = 1) },
                        shape = RoundedCornerShape(999.dp),
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = colors.brandTint,
                            selectedLabelColor = colors.brandPrimary,
                            selectedLeadingIconColor = colors.brandPrimary,
                            containerColor = colors.subtle,
                            labelColor = colors.inkSecondary,
                        ),
                    )
                }
                if (quotingPost == null) {
                    groups.forEach { grp ->
                        val isSelected = !targetLocal && selectedGroupId == grp.id
                        FilterChip(
                            selected = isSelected,
                            onClick = {
                                targetLocal = false
                                selectedGroupId = grp.id
                                selectedRing = VisibilityRingSpec.FRIENDS
                            },
                            leadingIcon = { Icon(Icons.Outlined.Group, null, modifier = Modifier.size(16.dp)) },
                            label = { Text(grp.title, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            shape = RoundedCornerShape(999.dp),
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = colors.brandTint,
                                selectedLabelColor = colors.brandPrimary,
                                selectedLeadingIconColor = colors.brandPrimary,
                                containerColor = colors.subtle,
                                labelColor = colors.inkSecondary,
                            ),
                        )
                    }
                    if (localBoardOptedIn) {
                        FilterChip(
                            selected = targetLocal,
                            onClick = {
                                targetLocal = true
                                selectedGroupId = null
                                selectedRing = VisibilityRingSpec.FRIENDS
                            },
                            leadingIcon = { Icon(Icons.Rounded.LocationOn, null, modifier = Modifier.size(16.dp)) },
                            label = { Text("Local", maxLines = 1) },
                            shape = RoundedCornerShape(999.dp),
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = colors.brandTint,
                                selectedLabelColor = colors.brandPrimary,
                                selectedLeadingIconColor = colors.brandPrimary,
                                containerColor = colors.subtle,
                                labelColor = colors.inkSecondary,
                            ),
                        )
                    }
                }
            }
            if (targetLocal && localBoardOptedIn) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.subtle,
                    modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { postPseudonymously = !postPseudonymously }
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Post pseudonymously", style = MaterialTheme.typography.titleSmall, color = colors.inkPrimary)
                        }
                        Switch(
                            checked = postPseudonymously,
                            onCheckedChange = { postPseudonymously = it },
                            colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = colors.brandPrimary),
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun EditPostDialog(
    initialBody: String,
    title: String = "Edit Post",
    placeholder: String = "Edit your post...",
    maxLength: Int = 2000,
    mentionCandidates: List<MentionCandidate> = emptyList(),
    onDismiss: () -> Unit,
    onSave: (String) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    var draft by remember(initialBody) { mutableStateOf(initialBody) }
    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(decorFitsSystemWindows = false),
        modifier = Modifier.statusBarsPadding().navigationBarsPadding().imePadding(),
        containerColor = colors.elevated,
        title = { Text(title, color = colors.inkPrimary) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = draft,
                    onValueChange = { if (it.length <= maxLength) draft = it },
                    modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                    placeholder = { Text(placeholder, color = colors.inkTertiary) },
                    minLines = 3,
                    maxLines = 8,
                    shape = RoundedCornerShape(14.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.brandPrimary,
                        unfocusedBorderColor = colors.hairline,
                        focusedContainerColor = colors.subtle,
                        unfocusedContainerColor = colors.subtle,
                        focusedTextColor = colors.inkPrimary,
                        unfocusedTextColor = colors.inkPrimary,
                    ),
                )
                MentionAutocompleteBar(
                    draft = draft,
                    candidates = mentionCandidates,
                    onSelectMention = { updated -> if (updated.length <= maxLength) draft = updated },
                    modifier = Modifier.clip(RoundedCornerShape(10.dp)),
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onSave(draft.trim()) },
                enabled = draft.isNotBlank(),
            ) {
                Text("Save", color = if (draft.isNotBlank()) colors.brandPrimary else colors.inkTertiary, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = colors.inkSecondary)
            }
        },
    )
}

@Composable
fun ConfirmDeleteDialog(
    title: String,
    message: String,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.elevated,
        title = { Text(title, color = colors.inkPrimary) },
        text = { Text(message, color = colors.inkSecondary) },
        confirmButton = {
            TextButton(onClick = onConfirm) {
                Text("Delete", color = colors.likeRose, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = colors.inkSecondary)
            }
        },
    )
}

@Composable
fun PostVisibilityBadge(
    ring: String,
    publicIconSize: Dp = 14.dp,
) {
    val colors = LocalMyceliumColors.current
    if (VisibilityRingSpec.isPublicRing(ring)) {
        Icon(Icons.Rounded.Public, "Public post", tint = colors.inkSecondary, modifier = Modifier.size(publicIconSize))
    }
}

package com.mycelium.app.ui.components

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.*
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.VolumeOff
import androidx.compose.material.icons.automirrored.rounded.VolumeUp
import androidx.compose.material.icons.outlined.*
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withLink
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.mycelium.app.model.*
import com.mycelium.app.ui.theme.LocalMyceliumColors
import com.mycelium.app.ui.util.AttachmentMediaView
import com.mycelium.app.ui.util.ImagePickerUtil
import com.mycelium.app.ui.util.PostMediaView
import com.mycelium.app.ui.util.rememberUriPreviewBitmap
import kotlinx.coroutines.delay

@Composable
fun MentionRichText(
    body: String,
    spans: List<BodySpan>,
    modifier: Modifier = Modifier,
    style: TextStyle = LocalTextStyle.current,
    color: Color = LocalMyceliumColors.current.inkPrimary,
    mentionColor: Color = LocalMyceliumColors.current.brandPrimary,
    fontSize: TextUnit = TextUnit.Unspecified,
    lineHeight: TextUnit = TextUnit.Unspecified,
    maxLines: Int = Int.MAX_VALUE,
    overflow: TextOverflow = TextOverflow.Clip,
    onMentionClick: (peerId: String?, handle: String?, displayName: String?, rootId: String?) -> Unit = { _, _, _, _ -> },
) {
    if (spans.isEmpty()) {
        Text(
            text = body,
            modifier = modifier,
            style = style,
            color = color,
            fontSize = fontSize,
            lineHeight = lineHeight,
            maxLines = maxLines,
            overflow = overflow,
        )
        return
    }
    val annotated = remember(spans, mentionColor, onMentionClick) {
        buildAnnotatedString {
            for (span in spans) {
                if (span.kind == "mention") {
                    withLink(
                        LinkAnnotation.Clickable(
                            tag = "mention",
                            styles = TextLinkStyles(
                                style = SpanStyle(
                                    color = mentionColor,
                                    fontWeight = FontWeight.SemiBold,
                                ),
                            ),
                            linkInteractionListener = {
                                onMentionClick(
                                    span.targetPeerId,
                                    span.handle ?: span.text,
                                    span.displayName,
                                    span.targetRootId,
                                )
                            },
                        ),
                    ) {
                        append(span.text)
                    }
                } else {
                    append(span.text)
                }
            }
        }
    }
    Text(
        text = annotated,
        modifier = modifier,
        style = style,
        color = color,
        fontSize = fontSize,
        lineHeight = lineHeight,
        maxLines = maxLines,
        overflow = overflow,
    )
}

@Composable
fun PostPhotoLightboxDialog(mediaDataUrl: String, onDismiss: () -> Unit) {
    var scale by remember(mediaDataUrl) { mutableFloatStateOf(1f) }
    var offset by remember(mediaDataUrl) { mutableStateOf(Offset.Zero) }
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
        SyncModalSheetSystemBars(forceDarkContent = false)
        Box(
            modifier = Modifier.fillMaxSize().background(Color.Black)
                .pointerInput(mediaDataUrl) { detectTapGestures(onDoubleTap = { scale = if (scale > 1.2f) 1f else 2.5f; offset = Offset.Zero }) }
                .pointerInput(mediaDataUrl) {
                    detectTransformGestures { _, pan, zoom, _ ->
                        val next = (scale * zoom).coerceIn(1f, 5f); scale = next
                        offset = if (next <= 1.02f) Offset.Zero else offset + pan
                    }
                },
        ) {
            Box(modifier = Modifier.fillMaxSize().graphicsLayer(scaleX = scale, scaleY = scale, translationX = offset.x, translationY = offset.y), contentAlignment = Alignment.Center) {
                PostMediaView(
                    mediaDataUrl = mediaDataUrl,
                    modifier = Modifier.fillMaxSize(),
                    maxHeight = Dp.Unspecified,
                    contentScale = ContentScale.Fit,
                )
            }
            Surface(shape = CircleShape, color = Color.Black.copy(alpha = 0.56f), modifier = Modifier.align(Alignment.TopEnd).statusBarsPadding().padding(16.dp).size(42.dp).clip(CircleShape).clickable(onClick = onDismiss)) {
                Box(contentAlignment = Alignment.Center) { Icon(Icons.Rounded.Close, "Close photo", tint = Color.White, modifier = Modifier.size(22.dp)) }
            }
        }
    }
}

@Composable
fun QuotedPostCard(
    quoted: QuotedPostPreview,
    modifier: Modifier = Modifier,
    onOpenAuthorProfile: ((peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit)? = null,
    onOpenMention: ((peerId: String?, handle: String?, displayName: String?, rootId: String?) -> Unit)? = null,
    onClick: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    Surface(shape = RoundedCornerShape(14.dp), color = colors.subtle, modifier = modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).border(1.dp, colors.hairline, RoundedCornerShape(14.dp)).clickable(onClick = onClick)) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = if (onOpenAuthorProfile != null) {
                    Modifier.clip(RoundedCornerShape(8.dp)).clickable {
                        onOpenAuthorProfile(
                            quoted.peerId.takeIf { it.isNotBlank() },
                            quoted.handle.takeIf { it.isNotBlank() },
                            quoted.displayName.takeIf { it.isNotBlank() },
                            quoted.avatarDataUrl,
                            quoted.rootId.takeIf { it.isNotBlank() },
                        )
                    }
                } else Modifier,
            ) {
                FriendAvatar(quoted.displayName, quoted.avatarColorHex, size = 22.dp, avatarData = quoted.avatarDataUrl)
                Text(quoted.displayName, fontWeight = FontWeight.Bold, fontSize = 13.5.sp, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                val qTime = dynamicRelativeTimestamp(quoted.timestamp, quoted.timestampUnixS)
                HandleWithTag(
                    handle = quoted.handle,
                    shortTag = quoted.shortTag,
                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.5.sp),
                    color = colors.inkSecondary,
                    suffix = if (quoted.handle.isNotBlank() && qTime.isNotBlank()) " · $qTime" else qTime,
                )
            }
            if (quoted.body.isNotBlank()) {
                MentionRichText(
                    body = quoted.body,
                    spans = quoted.bodySpans,
                    fontSize = 14.sp,
                    lineHeight = 19.sp,
                    color = colors.inkPrimary,
                    maxLines = 4,
                    overflow = TextOverflow.Ellipsis,
                    onMentionClick = { pid, h, dn, rid -> onOpenMention?.invoke(pid, h, dn, rid) },
                )
            }
            if (!quoted.mediaDataUrl.isNullOrBlank() || !quoted.mediaFilename.isNullOrBlank() || quoted.mediaLabel == "withheld") {
                AttachmentMediaView(
                    mediaDataUrl = quoted.mediaDataUrl,
                    mediaMime = quoted.mediaMime,
                    mediaFilename = quoted.mediaFilename,
                    mediaKind = quoted.mediaKind,
                    mediaSizeBytes = quoted.mediaSizeBytes,
                    mediaLabel = quoted.mediaLabel,
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)),
                    maxHeight = 180.dp,
                )
            }
        }
    }
}

@Composable
fun SharedPostChatCard(
    sharedPost: QuotedPostPreview,
    isFromMe: Boolean,
    modifier: Modifier = Modifier,
    onOpenAuthorProfile: ((peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit)? = null,
    onOpenMention: ((peerId: String?, handle: String?, displayName: String?, rootId: String?) -> Unit)? = null,
    onClick: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val bg = if (isFromMe) Color.White.copy(alpha = 0.16f) else colors.canvas
    val primary = if (isFromMe) Color.White else colors.inkPrimary
    val secondary = if (isFromMe) Color.White.copy(alpha = 0.8f) else colors.inkSecondary
    val border = if (isFromMe) Color.White.copy(alpha = 0.24f) else colors.hairline
    val mentionClr = if (isFromMe) Color.White else colors.brandPrimary
    Surface(shape = RoundedCornerShape(14.dp), color = bg, modifier = modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).border(1.dp, border, RoundedCornerShape(14.dp)).clickable(onClick = onClick)) {
        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(7.dp),
                modifier = if (onOpenAuthorProfile != null) {
                    Modifier.clip(RoundedCornerShape(8.dp)).clickable {
                        onOpenAuthorProfile(
                            sharedPost.peerId.takeIf { it.isNotBlank() },
                            sharedPost.handle.takeIf { it.isNotBlank() },
                            sharedPost.displayName.takeIf { it.isNotBlank() },
                            sharedPost.avatarDataUrl,
                            sharedPost.rootId.takeIf { it.isNotBlank() },
                        )
                    }
                } else Modifier,
            ) {
                FriendAvatar(sharedPost.displayName, sharedPost.avatarColorHex, size = 20.dp, avatarData = sharedPost.avatarDataUrl)
                Text(sharedPost.displayName, fontWeight = FontWeight.Bold, fontSize = 13.sp, color = primary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                HandleWithTag(
                    handle = sharedPost.handle,
                    shortTag = sharedPost.shortTag,
                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.sp),
                    color = secondary,
                    tagColor = secondary.copy(alpha = 0.65f),
                )
            }
            if (sharedPost.body.isNotBlank()) {
                MentionRichText(
                    body = sharedPost.body,
                    spans = sharedPost.bodySpans,
                    fontSize = 13.5.sp,
                    lineHeight = 18.sp,
                    color = primary,
                    mentionColor = mentionClr,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                    onMentionClick = { pid, h, dn, rid -> onOpenMention?.invoke(pid, h, dn, rid) },
                )
            }
            if (!sharedPost.mediaDataUrl.isNullOrBlank() || !sharedPost.mediaFilename.isNullOrBlank() || sharedPost.mediaLabel == "withheld") {
                AttachmentMediaView(
                    mediaDataUrl = sharedPost.mediaDataUrl,
                    mediaMime = sharedPost.mediaMime,
                    mediaFilename = sharedPost.mediaFilename,
                    mediaKind = sharedPost.mediaKind,
                    mediaSizeBytes = sharedPost.mediaSizeBytes,
                    mediaLabel = sharedPost.mediaLabel,
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)),
                    isOnDarkBubble = isFromMe,
                    maxHeight = 160.dp,
                )
            }
            Text("Tap to view post", fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, color = secondary)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RepostOptionsSheet(post: FeedPost, onDismiss: () -> Unit, onRepost: (FeedPost) -> Unit, onUnrepost: (FeedPost) -> Unit, onQuote: (FeedPost) -> Unit) {
    val colors = LocalMyceliumColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val reposted = post.isRepostedByMe
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState, containerColor = colors.elevated, contentColor = colors.inkPrimary) {
        SyncModalSheetSystemBars()
        Column(modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp).padding(bottom = 28.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            SheetOptionRow(Icons.Rounded.Repeat, if (reposted) colors.likeRose else colors.repostEmerald, if (reposted) "Undo Repost" else "Repost", if (reposted) "Remove your repost from your friends' feeds" else "Share immediately with your friends") {
                if (reposted) onUnrepost(post) else onRepost(post); onDismiss()
            }
            SheetOptionRow(Icons.Rounded.FormatQuote, colors.brandPrimary, "Quote", "Add your own comment or photo") { onDismiss(); onQuote(post) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SharePostBottomSheet(
    post: FeedPost,
    conversations: List<ConversationSummary>,
    mutedHandles: List<String> = emptyList(),
    mutedRootIds: List<String> = emptyList(),
    onDismiss: () -> Unit,
    onSendToConversation: (ConversationSummary, String) -> Unit,
    onCopyLink: (FeedPost) -> Unit,
    onShareExternally: (FeedPost) -> Unit,
    onToggleMuteHandle: (handle: String, rootId: String, peerId: String) -> Unit = { _, _, _ -> },
) {
    val colors = LocalMyceliumColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var selectedConvIds by remember(post.id) { mutableStateOf<Set<String>>(emptySet()) }
    var noteDraft by remember(post.id) { mutableStateOf("") }
    val selectedConvs = remember(conversations, selectedConvIds) { conversations.filter { it.id in selectedConvIds } }

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState, containerColor = colors.elevated, contentColor = colors.inkPrimary) {
        SyncModalSheetSystemBars()
        Column(modifier = Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(bottom = 28.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Text("Share Post", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
            if (conversations.isNotEmpty()) {
                Text("Send in Mycelium", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
                LazyRow(horizontalArrangement = Arrangement.spacedBy(12.dp), contentPadding = PaddingValues(vertical = 2.dp)) {
                    items(conversations, key = { it.id }) { conv ->
                        val selected = conv.id in selectedConvIds
                        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(5.dp), modifier = Modifier.width(68.dp).clickable { selectedConvIds = if (selected) selectedConvIds - conv.id else selectedConvIds + conv.id }) {
                            Box(contentAlignment = Alignment.Center) {
                                if (conv.kind == "dm" && !conv.partnerPeerId.isNullOrBlank()) FriendAvatar(conv.title, conv.avatarColorHex, size = 50.dp, avatarData = conv.avatarDataUrl)
                                else Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(50.dp)) {
                                    Box(contentAlignment = Alignment.Center) { Icon(if (conv.eventId != null) Icons.Outlined.Event else Icons.Outlined.Group, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp)) }
                                }
                                if (selected) {
                                    Box(modifier = Modifier.size(54.dp).border(2.5.dp, colors.brandPrimary, CircleShape))
                                    Surface(shape = CircleShape, color = colors.brandPrimary, modifier = Modifier.align(Alignment.BottomEnd).size(20.dp).border(2.dp, colors.elevated, CircleShape)) {
                                        Box(contentAlignment = Alignment.Center) { Icon(Icons.Rounded.Check, "Selected", tint = Color.White, modifier = Modifier.size(12.dp)) }
                                    }
                                }
                            }
                            Text(conv.title, style = MaterialTheme.typography.labelSmall, color = if (selected) colors.brandPrimary else colors.inkPrimary, fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
                if (selectedConvs.isNotEmpty()) {
                    Row(modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(noteDraft, { if (it.length <= 500) noteDraft = it }, Modifier.weight(1f), placeholder = { Text("Add a message...", color = colors.inkTertiary) }, singleLine = true, shape = RoundedCornerShape(999.dp))
                        Button(onClick = { selectedConvs.forEach { onSendToConversation(it, noteDraft) }; onDismiss() }, shape = RoundedCornerShape(999.dp), colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White)) { Text("Send", fontWeight = FontWeight.SemiBold) }
                    }
                }
            }
            HorizontalDivider(thickness = 1.dp, color = colors.hairline)
            SheetOptionRow(Icons.Rounded.ContentCopy, colors.brandPrimary, "Copy Mycelium Link", "Copy a link anyone on Mycelium can open") { onCopyLink(post); onDismiss() }
            SheetOptionRow(Icons.Rounded.Share, colors.brandPrimary, "Share Outside App...", "Send photo or link to another app") { onShareExternally(post); onDismiss() }
            val h = post.effectiveAuthorHandle
            if (!post.isFromMe && h.isNotBlank() && h != "@friend") {
                val muted = (post.rootId.isNotBlank() && post.rootId in mutedRootIds) ||
                    post.effectiveAuthorPeerId in mutedRootIds ||
                    mutedHandles.any { it.equals(h, ignoreCase = true) }
                val tagSuffix = post.effectiveShortTag.takeIf { it.isNotBlank() }?.let { "#$it" }.orEmpty()
                val hDisplay = "$h$tagSuffix"
                SheetOptionRow(if (muted) Icons.AutoMirrored.Rounded.VolumeUp else Icons.AutoMirrored.Rounded.VolumeOff, if (muted) colors.brandPrimary else colors.likeRose, if (muted) "Unmute $hDisplay" else "Mute $hDisplay", if (muted) "Show posts from $hDisplay in your feed" else "Hide posts from $hDisplay in your feed") { onToggleMuteHandle(h, post.rootId, post.effectiveAuthorPeerId); onDismiss() }
            }
        }
    }
}

@Composable
private fun SheetOptionRow(icon: ImageVector, iconTint: Color, title: String, subtitle: String, onClick: () -> Unit) {
    val colors = LocalMyceliumColors.current
    Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).border(1.dp, colors.hairline, RoundedCornerShape(16.dp)).clickable(onClick = onClick)) {
        Row(modifier = Modifier.fillMaxWidth().padding(14.dp, 12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Surface(shape = CircleShape, color = iconTint.copy(alpha = 0.14f), modifier = Modifier.size(40.dp)) { Box(contentAlignment = Alignment.Center) { Icon(icon, null, tint = iconTint, modifier = Modifier.size(20.dp)) } }
            Column(modifier = Modifier.weight(1f)) { Text(title, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary); Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary) }
        }
    }
}

@Composable
fun JuicyReactionButton(icon: ImageVector, count: Int, tint: Color, contentDescription: String, onClick: () -> Unit, modifier: Modifier = Modifier, iconSize: Dp = 18.dp, showCount: Boolean = true) {
    val haptic = LocalHapticFeedback.current
    var bounce by remember { mutableIntStateOf(0) }
    var pulsing by remember { mutableStateOf(false) }
    LaunchedEffect(bounce) { if (bounce > 0) { pulsing = true; delay(75L); pulsing = false } }
    val scale by animateFloatAsState(if (pulsing) 1.28f else 1f, spring(Spring.DampingRatioMediumBouncy, Spring.StiffnessMedium), label = "react")
    Row(
        modifier = modifier.clip(RoundedCornerShape(999.dp)).clickable { haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove); bounce++; onClick() }.padding(6.dp, 4.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Icon(icon, contentDescription, tint = tint, modifier = Modifier.size(iconSize).graphicsLayer { scaleX = scale; scaleY = scale })
        if (showCount) Text(if (count > 0) count.toString() else "", fontSize = 13.sp, color = tint, fontWeight = FontWeight.Medium, style = LocalTextStyle.current.copy(fontFeatureSettings = "tnum"), maxLines = 1, softWrap = false, modifier = Modifier.widthIn(min = 24.dp))
    }
}

@Composable
fun PostThreadLoadingSheet(
    backLabel: String = "Back",
    onDismiss: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
        SyncModalSheetSystemBars()
        Surface(color = colors.canvas, contentColor = colors.inkPrimary, modifier = Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding()) {
            Column(modifier = Modifier.fillMaxSize()) {
                Row(modifier = Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    IconButton(onClick = onDismiss) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, backLabel, tint = colors.inkPrimary) }
                    Text("Post", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
                }
                HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                Box(modifier = Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        CircularProgressIndicator(color = colors.brandPrimary)
                        Text("Loading post…", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
                    }
                }
            }
        }
    }
}

@Composable
fun PostThreadSheet(
    thread: ThreadTreeSnapshot,
    mutedHandles: List<String> = emptyList(),
    mutedRootIds: List<String> = emptyList(),
    mentionCandidates: List<MentionCandidate> = emptyList(),
    backLabel: String = "Back",
    onDismiss: () -> Unit,
    onFocusNode: (FeedPost) -> Unit,
    onOpenAuthorProfile: (FeedPost) -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit = { _, _, _, _, _ -> },
    onOpenQuotedPost: (String) -> Unit,
    onOpenMedia: (String) -> Unit,
    onToggleLike: (String) -> Unit,
    onOpenRepostSheet: (FeedPost) -> Unit,
    onOpenShareSheet: (FeedPost) -> Unit,
    onPublishComment: (postId: String, body: String, mediaUri: Uri?, rootPostId: String?) -> Unit,
    onEditPost: (postId: String, newBody: String) -> Unit = { _, _ -> },
    onDeletePost: (postId: String) -> Unit = {},
    onBlockLocalNeighbor: (FeedPost) -> Unit = {},
    onAddContextNote: (FeedPost) -> Unit = {},
    onRateContextNote: (noteId: String, postId: String, rating: String) -> Unit = { _, _, _ -> },
    onToggleMutePostAuthor: (FeedPost) -> Unit = {},
    onBlockPostAuthor: (FeedPost) -> Unit = {},
    onReportPost: (FeedPost) -> Unit = {},
) {
    val focal = thread.focal ?: return
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    var replyDraft by remember(focal.id) { mutableStateOf("") }
    var replyMediaUri by remember(focal.id) { mutableStateOf<Uri?>(null) }
    var replyMediaIsVideo by remember(focal.id) { mutableStateOf(false) }
    var mediaError by remember(focal.id) { mutableStateOf<String?>(null) }
    var replyTargetId by remember(focal.id) { mutableStateOf<String?>(null) }
    var editingPost by remember(focal.id) { mutableStateOf<FeedPost?>(null) }
    var deletingPost by remember(focal.id) { mutableStateOf<FeedPost?>(null) }
    val focusReq = remember { FocusRequester() }
    val replyPreview = rememberUriPreviewBitmap(replyMediaUri, isVideo = replyMediaIsVideo)

    val activeTarget = remember(replyTargetId, thread) {
        val tid = replyTargetId
        if (tid.isNullOrBlank() || tid == focal.id) focal
        else thread.replies.find { it.post.id == tid }?.post ?: thread.ancestors.find { it.id == tid } ?: focal
    }
    val mediaPicker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val displayName = ImagePickerUtil.queryDisplayName(context, uri)
        val mime = ImagePickerUtil.resolveEffectiveMime(context, uri, displayName)
        if (ImagePickerUtil.isAudioMimeOrExtension(mime, displayName ?: uri.lastPathSegment)) {
            mediaError = ImagePickerUtil.AUDIO_UNSUPPORTED_ERROR
            replyMediaUri = null
            replyMediaIsVideo = false
        } else {
            mediaError = null
            replyMediaUri = uri
            replyMediaIsVideo = ImagePickerUtil.isVideoMimeOrExtension(mime, displayName ?: uri.lastPathSegment)
        }
    }
    fun selectTarget(node: FeedPost) { replyTargetId = if (node.id == focal.id) null else node.id; runCatching { focusReq.requestFocus() } }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
        SyncModalSheetSystemBars()
        Surface(color = colors.canvas, contentColor = colors.inkPrimary, modifier = Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().imePadding()) {
            Column(modifier = Modifier.fillMaxSize()) {
                Row(modifier = Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    IconButton(onClick = onDismiss) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, backLabel, tint = colors.inkPrimary) }
                    Text(if (thread.ancestors.isNotEmpty()) "Thread" else "Post", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
                }
                HorizontalDivider(thickness = 1.dp, color = colors.hairline)

                LazyColumn(modifier = Modifier.weight(1f).fillMaxWidth(), contentPadding = PaddingValues(bottom = 24.dp)) {
                    items(thread.ancestors, key = { "anc-${it.id}" }) { anc ->
                        val ancMuted = isPostAuthorMuted(anc, mutedHandles, mutedRootIds)
                        Row(modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min).clickable { onFocusNode(anc) }.padding(horizontal = 16.dp).padding(top = 12.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxHeight()) {
                                Box(modifier = Modifier.clickable { onOpenAuthorProfile(anc) }) { FriendAvatar(anc.effectiveAuthorName, anc.avatarColorHex, 40.dp, !anc.isFromMe && anc.isAuthorOnline && !anc.isMuted, anc.effectiveAuthorAvatarUrl) }
                                Box(modifier = Modifier.width(2.dp).weight(1f).padding(top = 4.dp).background(colors.brandPrimary.copy(alpha = 0.28f)))
                            }
                            ThreadNodeBody(
                                post = anc,
                                isAuthorMuted = ancMuted,
                                isReply = anc.parentPostId != null || !anc.isTopLevel,
                                headerSize = 14.5.sp,
                                bodySize = 15.sp,
                                onFocusNode = { onFocusNode(anc) },
                                onOpenAuthor = { onOpenAuthorProfile(anc) },
                                onOpenUserProfile = onOpenUserProfile,
                                onOpenQuotedPost = onOpenQuotedPost,
                                onOpenMedia = onOpenMedia,
                                onReply = { selectTarget(anc) },
                                onToggleLike = { onToggleLike(anc.id) },
                                onOpenRepost = { onOpenRepostSheet(anc) },
                                onOpenShare = { onOpenShareSheet(anc) },
                                onEdit = { editingPost = anc },
                                onDelete = { deletingPost = anc },
                                onBlockLocalNeighbor = { onBlockLocalNeighbor(anc) },
                                onAddContextNote = { onAddContextNote(anc) },
                                onRateContextNote = onRateContextNote,
                                onToggleMuteAuthor = { onToggleMutePostAuthor(anc) },
                                onBlockAuthor = { onBlockPostAuthor(anc) },
                                onReportPost = { onReportPost(anc) },
                                modifier = Modifier.weight(1f).padding(bottom = 12.dp),
                            )
                        }
                    }
                    item(key = "focal") {
                        val focalMuted = isPostAuthorMuted(focal, mutedHandles, mutedRootIds)
                        FocalPostSection(
                            post = focal,
                            isAuthorMuted = focalMuted,
                            replyCount = maxOf(focal.replyCount, thread.replies.size),
                            onOpenAuthor = { if (!(focal.isLocal && focal.isPseudonymous)) onOpenAuthorProfile(focal) },
                            onOpenUserProfile = onOpenUserProfile,
                            onOpenQuotedPost = onOpenQuotedPost,
                            onOpenMedia = onOpenMedia,
                            onReply = { selectTarget(focal) },
                            onToggleLike = { onToggleLike(focal.id) },
                            onOpenRepost = { onOpenRepostSheet(focal) },
                            onOpenShare = { onOpenShareSheet(focal) },
                            onEdit = { editingPost = focal },
                            onDelete = { deletingPost = focal },
                            onBlockLocalNeighbor = { onBlockLocalNeighbor(focal) },
                            onAddContextNote = { onAddContextNote(focal) },
                            onRateContextNote = onRateContextNote,
                            onToggleMuteAuthor = { onToggleMutePostAuthor(focal) },
                            onBlockAuthor = { onBlockPostAuthor(focal) },
                            onReportPost = { onReportPost(focal) },
                        )
                        HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                    }
                    if (thread.replies.isEmpty()) {
                        item(key = "no-replies") {
                            Box(modifier = Modifier.fillMaxWidth().padding(24.dp, 32.dp), contentAlignment = Alignment.Center) {
                                Text("No replies yet. Start the conversation below.", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
                            }
                        }
                    } else {
                        items(thread.replies, key = { it.post.id }) { tn ->
                            val n = tn.post
                            val nodeMuted = isPostAuthorMuted(n, mutedHandles, mutedRootIds)
                            Row(modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min).padding(horizontal = 16.dp)) {
                                if (tn.depth > 0) Row(modifier = Modifier.fillMaxHeight()) {
                                    repeat(tn.depth.coerceAtMost(4)) {
                                        Box(modifier = Modifier.width(16.dp).fillMaxHeight(), contentAlignment = Alignment.CenterStart) {
                                            Box(modifier = Modifier.padding(start = 6.dp).width(1.5.dp).fillMaxHeight().background(colors.brandPrimary.copy(alpha = 0.28f)))
                                        }
                                    }
                                }
                                Row(modifier = Modifier.weight(1f).padding(vertical = 12.dp), horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.Top) {
                                    Box(modifier = Modifier.clickable { onOpenAuthorProfile(n) }) { FriendAvatar(n.effectiveAuthorName, n.avatarColorHex, 34.dp, !n.isFromMe && n.isAuthorOnline && !n.isMuted, n.effectiveAuthorAvatarUrl) }
                                    ThreadNodeBody(
                                        post = n,
                                        isAuthorMuted = nodeMuted,
                                        isReply = true,
                                        headerSize = 14.sp,
                                        bodySize = 14.5.sp,
                                        onFocusNode = { onFocusNode(n) },
                                        onOpenAuthor = { onOpenAuthorProfile(n) },
                                        onOpenUserProfile = onOpenUserProfile,
                                        onOpenQuotedPost = onOpenQuotedPost,
                                        onOpenMedia = onOpenMedia,
                                        onReply = { selectTarget(n) },
                                        onToggleLike = { onToggleLike(n.id) },
                                        onOpenRepost = { onOpenRepostSheet(n) },
                                        onOpenShare = { onOpenShareSheet(n) },
                                        onEdit = { editingPost = n },
                                        onDelete = { deletingPost = n },
                                        onBlockLocalNeighbor = { onBlockLocalNeighbor(n) },
                                        onAddContextNote = { onAddContextNote(n) },
                                        onRateContextNote = onRateContextNote,
                                        onToggleMuteAuthor = { onToggleMutePostAuthor(n) },
                                        onBlockAuthor = { onBlockPostAuthor(n) },
                                        onReportPost = { onReportPost(n) },
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                            }
                            HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                        }
                    }
                }

                if (mediaError != null) Text(mediaError.orEmpty(), color = colors.likeRose, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(16.dp, 4.dp))
                if (replyMediaUri != null) {
                    Surface(color = colors.subtle, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth().padding(14.dp, 6.dp).border(1.dp, colors.hairline, RoundedCornerShape(12.dp))) {
                        Row(modifier = Modifier.fillMaxWidth().padding(10.dp, 8.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            if (replyPreview != null) Image(replyPreview, "Reply photo", contentScale = ContentScale.Crop, modifier = Modifier.size(44.dp).clip(RoundedCornerShape(8.dp)))
                            else Icon(Icons.Rounded.PermMedia, null, tint = colors.brandPrimary, modifier = Modifier.size(24.dp))
                            Text(if (replyMediaIsVideo) "Video clip attached" else "Photo attached", style = MaterialTheme.typography.labelLarge, color = colors.inkPrimary, modifier = Modifier.weight(1f))
                            IconButton(onClick = { replyMediaUri = null; replyMediaIsVideo = false; mediaError = null }, modifier = Modifier.size(28.dp)) { Icon(Icons.Rounded.Close, "Remove photo", tint = colors.inkSecondary, modifier = Modifier.size(18.dp)) }
                        }
                    }
                }
                HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                if (activeTarget.id != focal.id) {
                    Row(modifier = Modifier.fillMaxWidth().background(colors.subtle).padding(14.dp, 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Replying to", style = MaterialTheme.typography.labelMedium, color = colors.inkSecondary)
                            val targetLabel = activeTarget.effectiveAuthorName.ifBlank { activeTarget.effectiveAuthorHandle }
                            Text(
                                text = targetLabel,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.brandPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.clip(RoundedCornerShape(6.dp)).clickable { onOpenAuthorProfile(activeTarget) },
                            )
                        }
                        IconButton(onClick = { replyTargetId = null }, modifier = Modifier.size(24.dp)) { Icon(Icons.Rounded.Close, "Reset reply target", tint = colors.inkSecondary, modifier = Modifier.size(16.dp)) }
                    }
                    HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                }
                MentionAutocompleteBar(
                    draft = replyDraft,
                    candidates = mentionCandidates,
                    onSelectMention = { updated -> if (updated.length <= 2000) replyDraft = updated },
                )
                Row(modifier = Modifier.fillMaxWidth().background(colors.canvas).padding(12.dp, 10.dp), verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    IconButton(onClick = { mediaPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo)) }, modifier = Modifier.size(38.dp)) { Icon(Icons.Rounded.PhotoCamera, "Attach photo", tint = colors.brandPrimary) }
                    Box(modifier = Modifier.weight(1f).clip(RoundedCornerShape(22.dp)).background(colors.subtle).padding(14.dp, 10.dp)) {
                        if (replyDraft.isEmpty()) Text("Reply to ${activeTarget.effectiveAuthorName.ifBlank { activeTarget.effectiveAuthorHandle }}...", color = colors.inkTertiary, fontSize = 14.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        BasicTextField(replyDraft, { if (it.length <= 2000) replyDraft = it }, textStyle = TextStyle(color = colors.inkPrimary, fontSize = 14.5.sp), cursorBrush = SolidColor(colors.brandPrimary), modifier = Modifier.fillMaxWidth().focusRequester(focusReq), maxLines = 4)
                    }
                    Button(
                        onClick = {
                            val tid = activeTarget.canonicalPostId()
                            val rid = activeTarget.rootPostId?.takeIf { it.isNotBlank() } ?: thread.rootPostId.ifBlank { tid }
                            onPublishComment(tid, replyDraft, replyMediaUri, rid)
                            replyDraft = ""; replyMediaUri = null; replyMediaIsVideo = false; mediaError = null; replyTargetId = null
                        },
                        enabled = replyDraft.isNotBlank() || replyMediaUri != null, shape = RoundedCornerShape(999.dp), contentPadding = PaddingValues(16.dp, 8.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                    ) { Text("Reply", fontWeight = FontWeight.SemiBold) }
                }
            }
        }
        editingPost?.let { target ->
            EditPostDialog(
                initialBody = target.body,
                title = "Edit Post",
                placeholder = "Edit your post...",
                mentionCandidates = mentionCandidates,
                onDismiss = { editingPost = null },
                onSave = { updated ->
                    onEditPost(target.id, updated)
                    editingPost = null
                },
            )
        }
        deletingPost?.let { target ->
            val isReply = target.parentPostId != null || !target.isTopLevel
            ConfirmDeleteDialog(
                title = if (isReply) "Delete reply?" else "Delete post?",
                message = if (isReply) "This will remove the reply for everyone." else "This will remove the post for everyone.",
                onDismiss = { deletingPost = null },
                onConfirm = {
                    onDeletePost(target.id)
                    deletingPost = null
                },
            )
        }
    }
}

@Composable
private fun FocalPostSection(
    post: FeedPost,
    isAuthorMuted: Boolean = post.isMuted,
    replyCount: Int,
    onOpenAuthor: () -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit,
    onOpenQuotedPost: (String) -> Unit,
    onOpenMedia: (String) -> Unit,
    onReply: () -> Unit,
    onToggleLike: () -> Unit,
    onOpenRepost: () -> Unit,
    onOpenShare: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    onBlockLocalNeighbor: () -> Unit = {},
    onAddContextNote: () -> Unit = {},
    onRateContextNote: (noteId: String, postId: String, rating: String) -> Unit = { _, _, _ -> },
    onToggleMuteAuthor: () -> Unit = {},
    onBlockAuthor: () -> Unit = {},
    onReportPost: () -> Unit = {},
) {
    val colors = LocalMyceliumColors.current
    val isReply = post.parentPostId != null || !post.isTopLevel
    val canOpenAuthor = !(post.isLocal && post.isPseudonymous)
    Column(modifier = Modifier.fillMaxWidth().padding(16.dp, 14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (!post.isDeleted && post.isPureRepost && !post.repostedByDisplayName.isNullOrBlank()) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.clip(RoundedCornerShape(6.dp)).clickable {
                    onOpenUserProfile(post.repostedByPeerId, post.repostedByHandle, post.repostedByDisplayName, null, post.repostedByPeerId)
                },
            ) {
                Icon(Icons.Rounded.Repeat, null, tint = colors.repostEmerald, modifier = Modifier.size(15.dp))
                Text("${post.repostedByDisplayName} reposted", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = colors.repostEmerald)
            }
        }
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Box(modifier = if (canOpenAuthor) Modifier.clickable(onClick = onOpenAuthor) else Modifier) {
                    FriendAvatar(post.effectiveAuthorName, post.avatarColorHex, 46.dp, !post.isFromMe && post.isAuthorOnline && !post.isMuted && !post.isPseudonymous, post.effectiveAuthorAvatarUrl)
                }
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = post.effectiveAuthorName,
                            fontWeight = FontWeight.Bold,
                            fontSize = 16.sp,
                            color = colors.inkPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = if (canOpenAuthor) Modifier.clip(RoundedCornerShape(4.dp)).clickable(onClick = onOpenAuthor) else Modifier,
                        )
                        if (!post.targetWallDisplayName.isNullOrBlank()) {
                            Text("▸", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = colors.inkSecondary)
                            Text(
                                text = post.targetWallDisplayName,
                                fontWeight = FontWeight.Bold,
                                fontSize = 16.sp,
                                color = colors.inkPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier
                                    .weight(1f, fill = false)
                                    .clip(RoundedCornerShape(4.dp))
                                    .clickable {
                                        onOpenUserProfile(post.targetWallPeerId, post.targetWallHandle, post.targetWallDisplayName, null, post.targetWallPeerId)
                                    },
                            )
                        }
                        PostVisibilityBadge(post.ring, 15.dp)
                    }
                    if (!post.groupTitle.isNullOrBlank() || post.isLocal) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (!post.groupTitle.isNullOrBlank()) {
                                Surface(shape = RoundedCornerShape(999.dp), color = colors.brandTint) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Icon(Icons.Outlined.Group, null, tint = colors.brandPrimary, modifier = Modifier.size(12.dp))
                                        Text(post.groupTitle, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = colors.brandPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    }
                                }
                            }
                            if (post.isLocal) {
                                Surface(shape = RoundedCornerShape(999.dp), color = colors.subtle, modifier = Modifier.border(1.dp, colors.hairline, RoundedCornerShape(999.dp))) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(3.dp),
                                    ) {
                                        Icon(Icons.Rounded.LocationOn, null, tint = colors.brandPrimary, modifier = Modifier.size(12.dp))
                                        Text("Local", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = colors.inkSecondary)
                                    }
                                }
                            }
                        }
                    }
                    val timeText = dynamicRelativeTimestamp(post.timestamp, post.timestampUnixS)
                    val editedSuffix = if (post.isEdited && !post.isDeleted) " · Edited" else ""
                    val timeSuffix = if (post.effectiveAuthorHandle.isNotBlank()) " · $timeText$editedSuffix" else "$timeText$editedSuffix"
                    if (post.effectiveAuthorHandle.isNotBlank()) {
                        HandleWithTag(
                            handle = post.effectiveAuthorHandle,
                            shortTag = post.effectiveShortTag,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.inkSecondary,
                            suffix = timeSuffix,
                            modifier = if (canOpenAuthor) Modifier.clip(RoundedCornerShape(4.dp)).clickable(onClick = onOpenAuthor) else Modifier,
                        )
                    } else {
                        Text(timeSuffix, style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
                    }
                }
            }
            PostOverflowMenuButton(
                post = post,
                isAuthorMuted = isAuthorMuted,
                buttonSize = 32.dp,
                iconSize = 19.dp,
                onEdit = onEdit,
                onDelete = onDelete,
                onAddContextNote = onAddContextNote,
                onToggleMuteAuthor = onToggleMuteAuthor,
                onBlockAuthor = onBlockAuthor,
                onBlockLocalNeighbor = onBlockLocalNeighbor,
                onReportPost = onReportPost,
            )
        }
        if (post.isDeleted) {
            Text(
                text = if (isReply) "Reply deleted" else "Post deleted",
                fontSize = 16.sp,
                fontStyle = FontStyle.Italic,
                color = colors.inkTertiary,
            )
            if (replyCount > 0) {
                HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                Text(if (replyCount == 1) "1 Reply" else "$replyCount Replies", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
            }
        } else {
            if (post.effectiveBody.isNotBlank()) {
                MentionRichText(
                    body = post.effectiveBody,
                    spans = post.effectiveBodySpans,
                    fontSize = 17.sp,
                    lineHeight = 24.sp,
                    color = colors.inkPrimary,
                    onMentionClick = { pid, h, dn, rid -> onOpenUserProfile(pid, h, dn, null, rid) },
                )
            }
            val focalMediaUrl = post.effectiveMediaDataUrl?.takeIf { it.isNotBlank() }
            if (focalMediaUrl != null || !post.effectiveMediaFilename.isNullOrBlank() || post.effectiveMediaLabel == "withheld") {
                AttachmentMediaView(
                    mediaDataUrl = focalMediaUrl,
                    mediaMime = post.effectiveMediaMime,
                    mediaFilename = post.effectiveMediaFilename,
                    mediaKind = post.effectiveMediaKind,
                    mediaSizeBytes = post.effectiveMediaSizeBytes,
                    mediaLabel = post.effectiveMediaLabel,
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
                    onOpenImage = onOpenMedia,
                    maxHeight = 360.dp,
                )
            }
            if (!post.isPureRepost && post.quotedPost != null) {
                QuotedPostCard(
                    quoted = post.quotedPost,
                    onOpenAuthorProfile = { pid, h, dn, av, rid -> onOpenUserProfile(pid, h, dn, av, rid) },
                    onOpenMention = { pid, h, dn, rid -> onOpenUserProfile(pid, h, dn, null, rid) },
                ) { onOpenQuotedPost(post.quotedPost.id) }
            }
            ContextNoteSection(
                post = post,
                onRateContextNote = onRateContextNote,
            )
            val statParts = buildList {
                if (replyCount > 0) add(if (replyCount == 1) "1 Reply" else "$replyCount Replies")
                if (post.repostCount > 0) add(if (post.repostCount == 1) "1 Repost" else "${post.repostCount} Reposts")
                if (post.likeCount > 0) add(if (post.likeCount == 1) "1 Like" else "${post.likeCount} Likes")
            }
            if (statParts.isNotEmpty()) {
                HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                Text(statParts.joinToString(" · "), style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
            }
            HorizontalDivider(thickness = 1.dp, color = colors.hairline)
            PostActionBar(replyCount, post.repostCount, post.likeCount, post.isRepostedByMe, post.isLikedByMe, showCounts = false, iconSize = 22.dp, onReply = onReply, onRepost = onOpenRepost, onLike = onToggleLike, onShare = onOpenShare)
        }
    }
}

@Composable
fun PostActionBar(replyCount: Int, repostCount: Int, likeCount: Int, isRepostedByMe: Boolean, isLikedByMe: Boolean, showCounts: Boolean = true, iconSize: Dp = 18.dp, onReply: () -> Unit, onRepost: () -> Unit, onLike: () -> Unit, onShare: () -> Unit) {
    val colors = LocalMyceliumColors.current
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Row(modifier = Modifier.weight(1f).clip(RoundedCornerShape(8.dp)).clickable(onClick = onReply).padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            Icon(Icons.Outlined.ChatBubbleOutline, "Reply", tint = colors.inkSecondary, modifier = Modifier.size(iconSize))
            if (showCounts) Text(if (replyCount > 0) replyCount.toString() else "", fontSize = 13.sp, color = colors.inkSecondary, fontWeight = FontWeight.Medium, style = LocalTextStyle.current.copy(fontFeatureSettings = "tnum"), maxLines = 1, softWrap = false, modifier = Modifier.widthIn(min = 24.dp))
        }
        Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.CenterStart) { JuicyReactionButton(Icons.Rounded.Repeat, repostCount, if (isRepostedByMe) colors.repostEmerald else colors.inkSecondary, "Repost", onRepost, iconSize = iconSize, showCount = showCounts, modifier = Modifier.padding(vertical = 4.dp)) }
        Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.CenterStart) { JuicyReactionButton(if (isLikedByMe) Icons.Rounded.Favorite else Icons.Outlined.FavoriteBorder, likeCount, if (isLikedByMe) colors.likeRose else colors.inkSecondary, if (isLikedByMe) "Unlike" else "Like", onLike, iconSize = iconSize, showCount = showCounts, modifier = Modifier.padding(vertical = 4.dp)) }
        Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.CenterEnd) { Icon(Icons.Outlined.Share, "Share", tint = colors.inkSecondary, modifier = Modifier.clip(RoundedCornerShape(8.dp)).clickable(onClick = onShare).padding(4.dp).size(iconSize)) }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ThreadNodeBody(
    post: FeedPost,
    isAuthorMuted: Boolean = post.isMuted,
    isReply: Boolean,
    headerSize: TextUnit,
    bodySize: TextUnit,
    onFocusNode: () -> Unit,
    onOpenAuthor: () -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit,
    onOpenQuotedPost: (String) -> Unit,
    onOpenMedia: (String) -> Unit,
    onReply: () -> Unit,
    onToggleLike: () -> Unit,
    onOpenRepost: () -> Unit,
    onOpenShare: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    onBlockLocalNeighbor: () -> Unit = {},
    onAddContextNote: () -> Unit = {},
    onRateContextNote: (noteId: String, postId: String, rating: String) -> Unit = { _, _, _ -> },
    onToggleMuteAuthor: () -> Unit = {},
    onBlockAuthor: () -> Unit = {},
    onReportPost: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(5.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.SpaceBetween) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = post.effectiveAuthorName,
                        fontWeight = FontWeight.Bold,
                        fontSize = headerSize,
                        color = colors.inkPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.clip(RoundedCornerShape(4.dp)).clickable(onClick = onOpenAuthor),
                    )
                    if (!post.targetWallDisplayName.isNullOrBlank()) {
                        Text("▸", fontWeight = FontWeight.Bold, fontSize = headerSize, color = colors.inkSecondary)
                        Text(
                            text = post.targetWallDisplayName,
                            fontWeight = FontWeight.Bold,
                            fontSize = headerSize,
                            color = colors.inkPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier
                                .weight(1f, fill = false)
                                .clip(RoundedCornerShape(4.dp))
                                .clickable {
                                    onOpenUserProfile(post.targetWallPeerId, post.targetWallHandle, post.targetWallDisplayName, null, post.targetWallPeerId)
                                },
                        )
                    }
                    PostVisibilityBadge(post.ring, 12.dp)
                }
                val timeText = dynamicRelativeTimestamp(post.timestamp, post.timestampUnixS)
                val editedSuffix = if (post.isEdited && !post.isDeleted) " · Edited" else ""
                val timeSuffix = if (post.effectiveAuthorHandle.isNotBlank()) " · $timeText$editedSuffix" else "$timeText$editedSuffix"
                HandleWithTag(
                    handle = post.effectiveAuthorHandle,
                    shortTag = post.effectiveShortTag,
                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.5.sp),
                    color = colors.inkSecondary,
                    suffix = timeSuffix,
                    modifier = Modifier.clip(RoundedCornerShape(4.dp)).clickable(onClick = onOpenAuthor),
                )
            }
            PostOverflowMenuButton(
                post = post,
                isAuthorMuted = isAuthorMuted,
                buttonSize = 26.dp,
                iconSize = 17.dp,
                onEdit = onEdit,
                onDelete = onDelete,
                onAddContextNote = onAddContextNote,
                onToggleMuteAuthor = onToggleMuteAuthor,
                onBlockAuthor = onBlockAuthor,
                onBlockLocalNeighbor = onBlockLocalNeighbor,
                onReportPost = onReportPost,
            )
        }
        if (post.isDeleted) {
            Text(
                text = if (isReply) "Reply deleted" else "Post deleted",
                fontSize = bodySize,
                fontStyle = FontStyle.Italic,
                color = colors.inkTertiary,
                modifier = Modifier.clickable(onClick = onFocusNode),
            )
        } else {
            if (post.effectiveBody.isNotBlank()) {
                MentionRichText(
                    body = post.effectiveBody,
                    spans = post.effectiveBodySpans,
                    fontSize = bodySize,
                    lineHeight = 20.sp,
                    color = colors.inkPrimary,
                    modifier = Modifier.clickable(onClick = onFocusNode),
                    onMentionClick = { pid, h, dn, rid -> onOpenUserProfile(pid, h, dn, null, rid) },
                )
            }
            val nodeMediaUrl = post.effectiveMediaDataUrl?.takeIf { it.isNotBlank() }
            if (nodeMediaUrl != null || !post.effectiveMediaFilename.isNullOrBlank() || post.effectiveMediaLabel == "withheld") {
                AttachmentMediaView(
                    mediaDataUrl = nodeMediaUrl,
                    mediaMime = post.effectiveMediaMime,
                    mediaFilename = post.effectiveMediaFilename,
                    mediaKind = post.effectiveMediaKind,
                    mediaSizeBytes = post.effectiveMediaSizeBytes,
                    mediaLabel = post.effectiveMediaLabel,
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).border(1.dp, colors.hairline, RoundedCornerShape(12.dp)),
                    onOpenImage = onOpenMedia,
                    maxHeight = 360.dp,
                )
            }
            if (!post.isPureRepost && post.quotedPost != null) {
                QuotedPostCard(
                    quoted = post.quotedPost,
                    onOpenAuthorProfile = { pid, h, dn, av, rid -> onOpenUserProfile(pid, h, dn, av, rid) },
                    onOpenMention = { pid, h, dn, rid -> onOpenUserProfile(pid, h, dn, null, rid) },
                ) { onOpenQuotedPost(post.quotedPost.id) }
            }
            ContextNoteSection(
                post = post,
                onRateContextNote = onRateContextNote,
            )
            PostActionBar(post.replyCount, post.repostCount, post.likeCount, post.isRepostedByMe, post.isLikedByMe, showCounts = true, iconSize = 17.dp, onReply = onReply, onRepost = onOpenRepost, onLike = onToggleLike, onShare = onOpenShare)
        }
    }
}

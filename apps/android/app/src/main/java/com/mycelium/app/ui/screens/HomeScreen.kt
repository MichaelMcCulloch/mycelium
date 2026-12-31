package com.mycelium.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Group
import androidx.compose.material.icons.rounded.Create
import androidx.compose.material.icons.rounded.Forum
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.MoreHoriz
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Repeat
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mycelium.app.model.FeedFilter
import com.mycelium.app.model.FeedPost
import com.mycelium.app.ui.components.ConfirmDeleteDialog
import com.mycelium.app.ui.components.ContextNoteSection
import com.mycelium.app.ui.components.EditPostDialog
import com.mycelium.app.ui.components.FriendAvatar
import com.mycelium.app.ui.components.HandleWithTag
import com.mycelium.app.ui.components.MentionCandidate
import com.mycelium.app.ui.components.MentionRichText
import com.mycelium.app.ui.components.PostActionBar
import com.mycelium.app.ui.components.PostOverflowMenuButton
import com.mycelium.app.ui.components.PostVisibilityBadge
import com.mycelium.app.ui.components.QuotedPostCard
import com.mycelium.app.ui.components.dynamicRelativeTimestamp
import com.mycelium.app.ui.components.isPostAuthorMuted
import com.mycelium.app.ui.theme.LocalMyceliumColors
import com.mycelium.app.ui.util.AttachmentMediaView
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HomeScreen(
    feedFilter: FeedFilter,
    posts: List<FeedPost>,
    expandedMutedIds: Set<String>,
    mutedHandles: List<String> = emptyList(),
    mutedRootIds: List<String> = emptyList(),
    localBoardOptedIn: Boolean = true,
    mentionCandidates: List<MentionCandidate> = emptyList(),
    onSelectFilter: (FeedFilter) -> Unit,
    onOpenQr: () -> Unit,
    onOpenNewPost: () -> Unit,
    onToggleLike: (String) -> Unit,
    onOpenRepost: (FeedPost) -> Unit,
    onOpenThread: (FeedPost) -> Unit,
    onOpenThreadId: (String) -> Unit,
    onSharePost: (FeedPost) -> Unit,
    onOpenAuthorProfile: (FeedPost) -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit = { _, _, _, _, _ -> },
    onOpenMedia: (String) -> Unit,
    onToggleRevealMuted: (String) -> Unit,
    onEditPost: (postId: String, newBody: String) -> Unit = { _, _ -> },
    onDeletePost: (postId: String) -> Unit = {},
    onBlockLocalNeighbor: (FeedPost) -> Unit = {},
    onAddContextNote: (FeedPost) -> Unit = {},
    onRateContextNote: (noteId: String, postId: String, rating: String) -> Unit = { _, _, _ -> },
    onToggleMutePostAuthor: (FeedPost) -> Unit = {},
    onBlockPostAuthor: (FeedPost) -> Unit = {},
    onReportPost: (FeedPost) -> Unit = {},
    modalDismissEpoch: Long = 0L,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    var editingPost by remember { mutableStateOf<FeedPost?>(null) }
    var deletingPost by remember { mutableStateOf<FeedPost?>(null) }
    LaunchedEffect(modalDismissEpoch) {
        if (modalDismissEpoch > 0L) {
            editingPost = null
            deletingPost = null
        }
    }
    val visibleFilters = remember(localBoardOptedIn) {
        if (localBoardOptedIn) FeedFilter.entries else listOf(FeedFilter.FOLLOWING, FeedFilter.FRIENDS)
    }
    val effectiveFilter = if (!localBoardOptedIn && feedFilter == FeedFilter.LOCAL) FeedFilter.FOLLOWING else feedFilter
    val topLevelPosts = remember(posts, localBoardOptedIn) {
        posts.filter { it.isTopLevel && (localBoardOptedIn || !it.isLocal) }
    }
    val filteredPosts = remember(topLevelPosts, effectiveFilter) {
        topLevelPosts.filter { effectiveFilter.matches(it) }
    }
    val listState = rememberLazyListState()
    val coroutineScope = rememberCoroutineScope()
    val topPost = filteredPosts.firstOrNull()
    val topPostId = topPost?.id
    val topPostIsFromMe = topPost?.isFromMe == true
    var prevFilter by remember { mutableStateOf(effectiveFilter) }
    var prevTopPostId by remember { mutableStateOf(topPostId) }
    LaunchedEffect(effectiveFilter, topPostId) {
        val filterChanged = effectiveFilter != prevFilter
        // Compose LazyColumn anchors scroll position by key (`lastKnownFirstItemKey`), bumping
        // `firstVisibleItemIndex` from 0 -> 1 when a new post is prepended at index 0. Scroll to 0
        // whenever the user switches tabs or their own new post prepends at the top of the feed.
        val myNewPostPrepended = topPostId != null &&
            topPostId != prevTopPostId &&
            topPostIsFromMe &&
            listState.firstVisibleItemIndex <= 1
        prevFilter = effectiveFilter
        prevTopPostId = topPostId
        if (filterChanged || myNewPostPrepended) {
            listState.scrollToItem(0)
        }
    }

    Column(modifier = modifier.fillMaxSize().background(colors.canvas)) {
        LazyRow(
            modifier = Modifier.fillMaxWidth().background(colors.canvas),
            contentPadding = PaddingValues(horizontal = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(visibleFilters) { tab ->
                val selected = tab == effectiveFilter
                Column(
                    modifier = Modifier
                        .width(IntrinsicSize.Max)
                        .clickable {
                            onSelectFilter(tab)
                            coroutineScope.launch { listState.scrollToItem(0) }
                        }
                        .padding(horizontal = 10.dp)
                        .padding(top = 10.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = tab.label,
                        fontSize = 13.5.sp,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                        color = if (selected) colors.inkPrimary else colors.inkSecondary,
                        maxLines = 1,
                        softWrap = false,
                    )
                    Spacer(Modifier.height(8.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(3.dp)
                            .clip(RoundedCornerShape(999.dp))
                            .background(if (selected) colors.brandPrimary else Color.Transparent),
                    )
                }
            }
        }
        HorizontalDivider(thickness = 1.dp, color = colors.hairline)

        LazyColumn(state = listState, modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 96.dp)) {
            if (topLevelPosts.isEmpty()) {
                item(key = "empty-timeline") {
                    Surface(
                        shape = RoundedCornerShape(22.dp),
                        color = colors.subtle,
                        modifier = Modifier.fillMaxWidth().padding(16.dp, 24.dp).border(1.dp, colors.hairline, RoundedCornerShape(22.dp)),
                    ) {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(24.dp, 28.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(56.dp)) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(Icons.Rounded.Forum, null, tint = colors.brandPrimary, modifier = Modifier.size(28.dp))
                                }
                            }
                            Text("Your timeline is ready", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary, textAlign = TextAlign.Center)
                            Text("Share your first post or add a friend with a QR code.", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, textAlign = TextAlign.Center)
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.padding(top = 4.dp)) {
                                OutlinedButton(onClick = onOpenQr, shape = RoundedCornerShape(999.dp)) {
                                    Icon(Icons.Rounded.QrCode2, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(6.dp))
                                    Text("Add a Friend", fontWeight = FontWeight.SemiBold)
                                }
                                Button(onClick = onOpenNewPost, shape = RoundedCornerShape(999.dp), colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White)) {
                                    Icon(Icons.Rounded.Create, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(6.dp))
                                    Text("New Post", fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }
                }
            } else if (filteredPosts.isEmpty()) {
                item(key = "empty-filter") {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(24.dp, 48.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("No matching posts", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
                        Text("Try switching tabs above.", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, textAlign = TextAlign.Center)
                    }
                }
            } else {
                items(filteredPosts, key = { it.id }) { post ->
                    if (post.isMuted && post.id !in expandedMutedIds) {
                        Row(
                            modifier = Modifier.fillMaxWidth().background(colors.subtle).clickable { onToggleRevealMuted(post.id) }.padding(16.dp, 12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("Post from muted account · Show", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
                        }
                    } else {
                        val authorMuted = isPostAuthorMuted(post, mutedHandles, mutedRootIds)
                        FeedPostRow(
                            post = post,
                            isAuthorMuted = authorMuted,
                            showHideOption = post.isMuted,
                            onHideMuted = { onToggleRevealMuted(post.id) },
                            onLike = { onToggleLike(post.id) },
                            onRepost = { onOpenRepost(post) },
                            onOpenThread = { onOpenThread(post) },
                            onOpenThreadId = onOpenThreadId,
                            onShare = { onSharePost(post) },
                            onOpenAuthorProfile = { onOpenAuthorProfile(post) },
                            onOpenUserProfile = onOpenUserProfile,
                            onOpenMedia = onOpenMedia,
                            onEdit = { editingPost = post },
                            onDelete = { deletingPost = post },
                            onBlockLocalNeighbor = { onBlockLocalNeighbor(post) },
                            onAddContextNote = { onAddContextNote(post) },
                            onRateContextNote = onRateContextNote,
                            onToggleMuteAuthor = { onToggleMutePostAuthor(post) },
                            onBlockAuthor = { onBlockPostAuthor(post) },
                            onReportPost = { onReportPost(post) },
                        )
                    }
                    HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                }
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
        ConfirmDeleteDialog(
            title = "Delete post?",
            message = "This will remove the post for everyone.",
            onDismiss = { deletingPost = null },
            onConfirm = {
                onDeletePost(target.id)
                deletingPost = null
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FeedPostRow(
    post: FeedPost,
    isAuthorMuted: Boolean = post.isMuted,
    showHideOption: Boolean,
    onHideMuted: () -> Unit,
    onLike: () -> Unit,
    onRepost: () -> Unit,
    onOpenThread: () -> Unit,
    onOpenThreadId: (String) -> Unit,
    onShare: () -> Unit,
    onOpenAuthorProfile: () -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit,
    onOpenMedia: (String) -> Unit,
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
    val canOpenAuthor = !(post.isLocal && post.isPseudonymous)
    Column(
        modifier = Modifier.fillMaxWidth().background(colors.canvas).clickable(onClick = onOpenThread).padding(16.dp, 14.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (!post.isDeleted && post.isPureRepost && !post.repostedByDisplayName.isNullOrBlank()) {
            Row(
                modifier = Modifier
                    .padding(start = 52.dp)
                    .clip(RoundedCornerShape(6.dp))
                    .clickable {
                        onOpenUserProfile(post.repostedByPeerId, post.repostedByHandle, post.repostedByDisplayName, null, post.repostedByPeerId)
                    },
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Icon(Icons.Rounded.Repeat, null, tint = colors.repostEmerald, modifier = Modifier.size(14.dp))
                Text("${post.repostedByDisplayName} reposted", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = colors.repostEmerald)
            }
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.Top) {
            Box(modifier = if (canOpenAuthor) Modifier.clickable(onClick = onOpenAuthorProfile) else Modifier) {
                FriendAvatar(post.effectiveAuthorName, post.avatarColorHex, size = 42.dp, showOnlineDot = !post.isFromMe && post.isAuthorOnline && !post.isMuted && !post.isPseudonymous, avatarData = post.effectiveAuthorAvatarUrl)
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.SpaceBetween) {
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = post.effectiveAuthorName,
                                fontWeight = FontWeight.Bold,
                                fontSize = 15.sp,
                                color = colors.inkPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = if (canOpenAuthor) {
                                    Modifier.clip(RoundedCornerShape(4.dp)).clickable(onClick = onOpenAuthorProfile)
                                } else Modifier,
                            )
                            if (!post.targetWallDisplayName.isNullOrBlank()) {
                                Text("▸", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = colors.inkSecondary)
                                Text(
                                    text = post.targetWallDisplayName,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 15.sp,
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
                            PostVisibilityBadge(post.ring)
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
                                style = MaterialTheme.typography.bodyMedium.copy(fontSize = 13.sp),
                                color = colors.inkSecondary,
                                suffix = timeSuffix,
                                modifier = if (canOpenAuthor) Modifier.clip(RoundedCornerShape(4.dp)).clickable(onClick = onOpenAuthorProfile) else Modifier,
                            )
                        } else {
                            Text(
                                text = timeSuffix,
                                style = MaterialTheme.typography.bodyMedium.copy(fontSize = 13.sp),
                                color = colors.inkSecondary,
                            )
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        PostOverflowMenuButton(
                            post = post,
                            isAuthorMuted = isAuthorMuted,
                            buttonSize = 28.dp,
                            iconSize = 18.dp,
                            onEdit = onEdit,
                            onDelete = onDelete,
                            onAddContextNote = onAddContextNote,
                            onToggleMuteAuthor = onToggleMuteAuthor,
                            onBlockAuthor = onBlockAuthor,
                            onBlockLocalNeighbor = onBlockLocalNeighbor,
                            onReportPost = onReportPost,
                        )
                        if (showHideOption) {
                            Text("Hide", style = MaterialTheme.typography.labelSmall, color = colors.brandPrimary, modifier = Modifier.clickable(onClick = onHideMuted).padding(start = 8.dp))
                        }
                    }
                }
                if (post.isDeleted) {
                    Text(
                        text = "Post deleted",
                        fontSize = 15.sp,
                        fontStyle = FontStyle.Italic,
                        color = colors.inkTertiary,
                    )
                } else {
                    if (post.effectiveBody.isNotBlank()) {
                        MentionRichText(
                            body = post.effectiveBody,
                            spans = post.effectiveBodySpans,
                            fontSize = 15.sp,
                            lineHeight = 22.sp,
                            color = colors.inkPrimary,
                            onMentionClick = { pid, h, dn, rid -> onOpenUserProfile(pid, h, dn, null, rid) },
                        )
                    }
                    val mediaUrl = post.effectiveMediaDataUrl?.takeIf { it.isNotBlank() }
                    if (mediaUrl != null || !post.effectiveMediaFilename.isNullOrBlank() || post.effectiveMediaLabel == "withheld") {
                        AttachmentMediaView(
                            mediaDataUrl = mediaUrl,
                            mediaMime = post.effectiveMediaMime,
                            mediaFilename = post.effectiveMediaFilename,
                            mediaKind = post.effectiveMediaKind,
                            mediaSizeBytes = post.effectiveMediaSizeBytes,
                            mediaLabel = post.effectiveMediaLabel,
                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
                            contentDescription = post.effectiveMediaFilename ?: "Post media",
                            onOpenImage = onOpenMedia,
                            maxHeight = 360.dp,
                        )
                    }
                    if (!post.isPureRepost && post.quotedPost != null) {
                        QuotedPostCard(
                            quoted = post.quotedPost,
                            onOpenAuthorProfile = { pid, h, dn, av, rid -> onOpenUserProfile(pid, h, dn, av, rid) },
                            onOpenMention = { pid, h, dn, rid -> onOpenUserProfile(pid, h, dn, null, rid) },
                        ) { onOpenThreadId(post.quotedPost.id) }
                    }
                    ContextNoteSection(
                        post = post,
                        onRateContextNote = onRateContextNote,
                    )
                    Box(modifier = Modifier.padding(top = 4.dp)) {
                        PostActionBar(
                            replyCount = post.replyCount,
                            repostCount = post.repostCount,
                            likeCount = post.likeCount,
                            isRepostedByMe = post.isRepostedByMe,
                            isLikedByMe = post.isLikedByMe,
                            showCounts = true,
                            iconSize = 18.dp,
                            onReply = onOpenThread,
                            onRepost = onRepost,
                            onLike = onLike,
                            onShare = onShare,
                        )
                    }
                }
            }
        }
    }
}

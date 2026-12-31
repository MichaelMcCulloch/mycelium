package com.mycelium.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.net.Uri
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.ChatBubbleOutline
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Flag
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.MoreHoriz
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.PermMedia
import androidx.compose.material.icons.rounded.PersonAdd
import androidx.compose.material.icons.rounded.PersonRemove
import androidx.compose.material.icons.rounded.PhotoCamera
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Repeat
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedIconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import com.mycelium.app.model.FeedPost
import com.mycelium.app.model.FriendIntroduction
import com.mycelium.app.model.FriendProfile
import com.mycelium.app.model.LOCAL_PROFILE_ID
import com.mycelium.app.model.VisibilityRingSpec
import com.mycelium.app.model.WallNote
import com.mycelium.app.model.canonicalHandleKey
import com.mycelium.app.ui.components.ConfirmDeleteDialog
import com.mycelium.app.ui.components.ContextNoteSection
import com.mycelium.app.ui.components.EditPostDialog
import com.mycelium.app.ui.components.FriendAvatar
import com.mycelium.app.ui.components.HandleWithTag
import com.mycelium.app.ui.components.MentionAutocompleteBar
import com.mycelium.app.ui.components.MentionCandidate
import com.mycelium.app.ui.components.MentionRichText
import com.mycelium.app.ui.components.PostActionBar
import com.mycelium.app.ui.components.PostOverflowMenuButton
import com.mycelium.app.ui.components.PostVisibilityBadge
import com.mycelium.app.ui.components.QuotedPostCard
import com.mycelium.app.ui.components.SyncModalSheetSystemBars
import com.mycelium.app.ui.components.dynamicRelativeTimestamp
import com.mycelium.app.ui.components.isPostAuthorMuted
import com.mycelium.app.ui.components.keepAboveKeyboard
import com.mycelium.app.ui.theme.LocalMyceliumColors
import com.mycelium.app.ui.util.AttachmentMediaView
import com.mycelium.app.ui.util.ImagePickerUtil
import com.mycelium.app.ui.util.rememberDecodedBitmap
import com.mycelium.app.ui.util.rememberUriPreviewBitmap

internal sealed interface PendingProfileConfirm {
    val friendId: String
    val displayName: String

    data class Unfollow(
        override val friendId: String,
        override val displayName: String,
    ) : PendingProfileConfirm

    data class RemoveFriend(
        override val friendId: String,
        override val displayName: String,
    ) : PendingProfileConfirm
}

internal fun resolveActiveProfileConfirm(
    pending: PendingProfileConfirm?,
    activeFriend: FriendProfile?,
): PendingProfileConfirm? {
    if (pending == null || activeFriend == null) return null
    if (pending.friendId != activeFriend.id) return null
    if (pending is PendingProfileConfirm.RemoveFriend && !activeFriend.isFriend) return null
    return pending
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ProfileScreen(
    localDisplayName: String,
    localHandle: String,
    localShortTag: String = "",
    localBio: String,
    localAvatarBase64: String?,
    localBannerBase64: String?,
    localWallNotes: List<WallNote>,
    posts: List<FeedPost>,
    profiles: List<FriendProfile>,
    selectedProfileId: String,
    localPeerId: String = "",
    localAvatarColorHex: Long = 0xFF1185FE,
    mutedHandles: List<String> = emptyList(),
    mutedRootIds: List<String> = emptyList(),
    introductions: List<FriendIntroduction> = emptyList(),
    mentionCandidates: List<MentionCandidate> = emptyList(),
    canIntroduce: Boolean = false,
    showBackButton: Boolean = false,
    backLabel: String = "Back",
    modalDismissEpoch: Long = 0L,
    onNavigateBack: () -> Unit = {},
    onMessageFriend: (FriendProfile) -> Unit = {},
    onIntroduceFriend: (FriendProfile) -> Unit = {},
    onAcceptIntroduction: (String) -> Unit = {},
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit = { _, _, _, _, _ -> },
    onUploadAvatar: (Uri) -> Unit,
    onUploadBanner: (Uri) -> Unit,
    onOpenEditProfile: () -> Unit,
    onOpenQr: () -> Unit = {},
    onShareInvite: () -> Unit = {},
    @Suppress("UNUSED_PARAMETER") onOpenSettings: () -> Unit = {},
    onWriteWallNote: (profileId: String, note: String, mediaUri: Uri?) -> Unit,
    onOpenThread: (FeedPost) -> Unit,
    onOpenThreadId: (String) -> Unit,
    onToggleLike: (String) -> Unit,
    onOpenRepost: (FeedPost) -> Unit,
    onOpenShare: (FeedPost) -> Unit,
    onOpenMedia: (String) -> Unit,
    onUnfollow: (profileId: String) -> Unit,
    onFollow: (profileId: String) -> Unit,
    onRemoveFriend: (profileId: String) -> Unit,
    onFollowPublicAuthor: (FriendProfile) -> Unit = {},
    onUnfollowPublicAuthor: (FriendProfile) -> Unit = {},
    onToggleMuteHandle: (handle: String, rootId: String, peerId: String) -> Unit = { _, _, _ -> },
    onEditWallPost: (wallPostId: String, targetPeerId: String, newBody: String) -> Unit = { _, _, _ -> },
    onDeleteWallPost: (wallPostId: String, targetPeerId: String) -> Unit = { _, _ -> },
    onEditPost: (postId: String, newBody: String) -> Unit = { _, _ -> },
    onDeletePost: (postId: String) -> Unit = {},
    onBlockAccount: (FriendProfile) -> Unit = {},
    onReportAccount: (FriendProfile) -> Unit = {},
    onAddContextNote: (FeedPost) -> Unit = {},
    onRateContextNote: (noteId: String, postId: String, rating: String) -> Unit = { _, _, _ -> },
    onToggleMutePostAuthor: (FeedPost) -> Unit = {},
    onBlockPostAuthor: (FeedPost) -> Unit = {},
    onBlockLocalNeighbor: (FeedPost) -> Unit = {},
    onReportPost: (FeedPost) -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val viewingSelf = selectedProfileId == LOCAL_PROFILE_ID || (localPeerId.isNotBlank() && selectedProfileId == localPeerId)
    val friendProfile = if (viewingSelf) null else profiles.find { it.id == selectedProfileId || (it.rootId.isNotBlank() && it.rootId == selectedProfileId) }
    if (!viewingSelf && friendProfile == null) {
        Column(modifier = modifier.fillMaxSize().background(colors.canvas)) {
            Row(modifier = Modifier.fillMaxWidth().padding(6.dp, 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                IconButton(onClick = onNavigateBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, backLabel, tint = colors.inkPrimary) }
                Text("Profile", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
            }
            Box(modifier = Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
                Text("Profile details aren't available yet.", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, textAlign = TextAlign.Center)
            }
        }
        return
    }
    val wallTargetPeerId = if (viewingSelf) localPeerId else friendProfile!!.id
    val pendingIntroForProfile = remember(viewingSelf, friendProfile, introductions) {
        if (viewingSelf || friendProfile == null || friendProfile.isFriend) null
        else {
            val normTargetHandle = canonicalHandleKey(friendProfile.canonicalHandle, friendProfile.handle)
            introductions.firstOrNull { intro ->
                intro.status.equals("pending", ignoreCase = true) &&
                    !intro.isIntroducer &&
                    intro.canAccept &&
                    (
                        (intro.otherPeerId.isNotBlank() && intro.otherPeerId == friendProfile.id) ||
                            (intro.otherRootId.isNotBlank() && friendProfile.rootId.isNotBlank() && intro.otherRootId == friendProfile.rootId) ||
                            (normTargetHandle.isNotBlank() && canonicalHandleKey(null, intro.otherHandle) == normTargetHandle)
                        )
            }
        }
    }

    var wallDraft by remember(selectedProfileId) { mutableStateOf("") }
    var wallMediaUri by remember(selectedProfileId) { mutableStateOf<Uri?>(null) }
    var wallMediaError by remember(selectedProfileId) { mutableStateOf<String?>(null) }
    var pendingConfirm by remember(selectedProfileId) { mutableStateOf<PendingProfileConfirm?>(null) }
    var showProfileOverflow by remember(selectedProfileId) { mutableStateOf(false) }
    var editingWallNote by remember(selectedProfileId) { mutableStateOf<WallNote?>(null) }
    var deletingWallNote by remember(selectedProfileId) { mutableStateOf<WallNote?>(null) }
    var editingPost by remember(selectedProfileId) { mutableStateOf<FeedPost?>(null) }
    var deletingPost by remember(selectedProfileId) { mutableStateOf<FeedPost?>(null) }
    LaunchedEffect(modalDismissEpoch) {
        if (modalDismissEpoch > 0L) {
            pendingConfirm = null
            showProfileOverflow = false
            editingWallNote = null
            deletingWallNote = null
            editingPost = null
            deletingPost = null
        }
    }
    val wallPreviewBitmap = rememberUriPreviewBitmap(wallMediaUri)

    val avatarPicker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { if (it != null) onUploadAvatar(it) }
    val bannerPicker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { if (it != null) onUploadBanner(it) }
    val wallMediaPicker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val mime = runCatching { context.contentResolver.getType(uri) }.getOrNull()
        if (ImagePickerUtil.isAudioMimeOrExtension(mime, uri.lastPathSegment)) {
            wallMediaError = ImagePickerUtil.AUDIO_UNSUPPORTED_ERROR; wallMediaUri = null
        } else {
            wallMediaError = null; wallMediaUri = uri
        }
    }

    val activeName = if (viewingSelf) localDisplayName.ifBlank { "You" } else friendProfile!!.displayName
    val activeHandle = if (viewingSelf) localHandle.ifBlank { "@you" } else friendProfile!!.handle
    val activeBio = if (viewingSelf) localBio else friendProfile!!.bio
    val activeAvatarColor = if (viewingSelf) localAvatarColorHex else friendProfile!!.avatarColorHex
    val activeAvatarData = if (viewingSelf) localAvatarBase64 else friendProfile!!.avatarDataUrl
    val activeBannerData = if (viewingSelf) localBannerBase64 else friendProfile!!.bannerDataUrl

    val profilePosts = remember(posts, viewingSelf, friendProfile) {
        posts.filter { p ->
            if (!p.isTopLevel) return@filter false
            if (viewingSelf) p.isFromMe
            else {
                val fp = friendProfile!!
                val matches = p.effectiveAuthorPeerId == fp.id || (fp.rootId.isNotBlank() && p.rootId == fp.rootId)
                if (fp.isFriend) matches else (matches && VisibilityRingSpec.isPublicRing(p.ring))
            }
        }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize().background(colors.canvas),
        contentPadding = PaddingValues(bottom = if (WindowInsets.isImeVisible) 24.dp else 96.dp),
    ) {
        if (!viewingSelf || showBackButton) {
            item(key = "friend-back-bar") {
                Row(modifier = Modifier.fillMaxWidth().padding(6.dp, 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    IconButton(onClick = onNavigateBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, backLabel, tint = colors.inkPrimary) }
                    Text(activeName, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }

        item(key = "cover-header") {
            val bannerBitmap = rememberDecodedBitmap(activeBannerData)
            Column(modifier = Modifier.fillMaxWidth()) {
                Box(modifier = Modifier.fillMaxWidth()) {
                    Box(modifier = Modifier.fillMaxWidth().height(140.dp).background(Brush.linearGradient(listOf(Color(0xFF1185FE), Color(0xFF38BDF8))))) {
                        if (bannerBitmap != null) Image(bannerBitmap, "Cover banner", contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize())
                        if (viewingSelf) {
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = Color.Black.copy(alpha = 0.45f),
                                modifier = Modifier.align(Alignment.TopEnd).padding(12.dp).clip(RoundedCornerShape(999.dp)).clickable {
                                    bannerPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                                },
                            ) {
                                Row(modifier = Modifier.padding(12.dp, 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Icon(Icons.Rounded.PhotoCamera, "Change cover", tint = Color.White, modifier = Modifier.size(15.dp))
                                    Text("Change cover", color = Color.White, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }

                    Box(modifier = Modifier.padding(top = 98.dp, start = 16.dp).size(82.dp)) {
                        FriendAvatar(
                            name = activeName,
                            colorHex = activeAvatarColor,
                            size = 82.dp,
                            ringWidth = 3.dp,
                            ringColor = colors.canvas,
                            showOnlineDot = !viewingSelf && friendProfile!!.isFriend && friendProfile.isFollowing && friendProfile.isOnline,
                            avatarData = activeAvatarData,
                            modifier = if (viewingSelf) Modifier.clickable { avatarPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) } else Modifier,
                        )
                        if (viewingSelf) {
                            Surface(
                                shape = CircleShape,
                                color = colors.brandPrimary,
                                modifier = Modifier.align(Alignment.BottomEnd).size(26.dp).border(2.dp, colors.canvas, CircleShape).clip(CircleShape).clickable {
                                    avatarPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                                },
                            ) {
                                Box(contentAlignment = Alignment.Center) { Icon(Icons.Rounded.PhotoCamera, "Change profile photo", tint = Color.White, modifier = Modifier.size(14.dp)) }
                            }
                        }
                    }

                    // >= 14.dp margin below the 140.dp banner so action buttons never collide with the cover banner.
                    FlowRow(
                        modifier = Modifier.align(Alignment.TopEnd).padding(start = 110.dp, top = 154.dp, end = 16.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        if (viewingSelf) {
                            OutlinedIconButton(onClick = onOpenQr, shape = CircleShape) {
                                Icon(Icons.Rounded.QrCode2, contentDescription = "My QR code", tint = colors.brandPrimary, modifier = Modifier.size(18.dp))
                            }
                            Button(
                                onClick = onShareInvite,
                                shape = RoundedCornerShape(999.dp),
                                contentPadding = PaddingValues(14.dp, 8.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                            ) {
                                Icon(Icons.Rounded.Share, null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.size(6.dp))
                                Text("Share Invite", fontWeight = FontWeight.SemiBold, maxLines = 1)
                            }
                            OutlinedButton(onClick = onOpenEditProfile, shape = RoundedCornerShape(999.dp), contentPadding = PaddingValues(14.dp, 8.dp)) {
                                Icon(Icons.Outlined.Edit, null, modifier = Modifier.size(16.dp)); Spacer(Modifier.size(6.dp))
                                Text("Edit Profile", fontWeight = FontWeight.SemiBold, maxLines = 1)
                            }
                        } else if (friendProfile!!.isFriend) {
                            OutlinedIconButton(onClick = { onMessageFriend(friendProfile) }, shape = CircleShape) {
                                Icon(Icons.Outlined.ChatBubbleOutline, "Message", tint = colors.brandPrimary, modifier = Modifier.size(18.dp))
                            }
                            if (friendProfile.isFollowing) {
                                OutlinedButton(
                                    onClick = {
                                        pendingConfirm = PendingProfileConfirm.Unfollow(
                                            friendId = friendProfile.id,
                                            displayName = friendProfile.displayName,
                                        )
                                    },
                                    shape = RoundedCornerShape(999.dp),
                                    contentPadding = PaddingValues(14.dp, 8.dp),
                                ) {
                                    Text("Following", fontWeight = FontWeight.SemiBold, maxLines = 1)
                                }
                            } else {
                                Button(onClick = { onFollow(friendProfile.id) }, shape = RoundedCornerShape(999.dp), contentPadding = PaddingValues(16.dp, 8.dp), colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White)) {
                                    Text("Follow", fontWeight = FontWeight.SemiBold, maxLines = 1)
                                }
                            }
                        } else {
                            if (pendingIntroForProfile != null) {
                                Button(
                                    onClick = { onAcceptIntroduction(pendingIntroForProfile.id) },
                                    shape = RoundedCornerShape(999.dp),
                                    contentPadding = PaddingValues(16.dp, 8.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                                ) {
                                    Icon(Icons.Rounded.PersonAdd, null, modifier = Modifier.size(16.dp)); Spacer(Modifier.size(6.dp))
                                    Text("Add Friend", fontWeight = FontWeight.SemiBold, maxLines = 1)
                                }
                            }
                            if (friendProfile.isFollowing) {
                                OutlinedButton(onClick = { onUnfollowPublicAuthor(friendProfile) }, shape = RoundedCornerShape(999.dp), contentPadding = PaddingValues(14.dp, 8.dp)) {
                                    Text("Following", fontWeight = FontWeight.SemiBold, maxLines = 1)
                                }
                            } else if (pendingIntroForProfile != null) {
                                OutlinedButton(onClick = { onFollowPublicAuthor(friendProfile) }, shape = RoundedCornerShape(999.dp), contentPadding = PaddingValues(14.dp, 8.dp)) {
                                    Text("Follow", fontWeight = FontWeight.SemiBold, maxLines = 1)
                                }
                            } else {
                                Button(onClick = { onFollowPublicAuthor(friendProfile) }, shape = RoundedCornerShape(999.dp), contentPadding = PaddingValues(16.dp, 8.dp), colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White)) {
                                    Text("Follow", fontWeight = FontWeight.SemiBold, maxLines = 1)
                                }
                            }
                        }

                        if (!viewingSelf && friendProfile != null) {
                            val canMute = friendProfile.rootId.isNotBlank() ||
                                friendProfile.id.isNotBlank() ||
                                (friendProfile.handle.isNotBlank() && friendProfile.handle != "@friend")
                            val isMuted = (friendProfile.rootId.isNotBlank() && friendProfile.rootId in mutedRootIds) ||
                                friendProfile.id in mutedRootIds ||
                                (friendProfile.handle.isNotBlank() && mutedHandles.any { it.equals(friendProfile.handle, ignoreCase = true) })
                            Box {
                                OutlinedIconButton(onClick = { showProfileOverflow = true }, shape = CircleShape) {
                                    Icon(Icons.Rounded.MoreVert, "Account options", tint = colors.inkPrimary, modifier = Modifier.size(18.dp))
                                }
                                DropdownMenu(expanded = showProfileOverflow, onDismissRequest = { showProfileOverflow = false }) {
                                    if (friendProfile.isFriend && canIntroduce) {
                                        DropdownMenuItem(
                                            text = { Text("Introduce to friend") },
                                            leadingIcon = { Icon(Icons.Rounded.PersonAdd, null, modifier = Modifier.size(18.dp)) },
                                            onClick = { showProfileOverflow = false; onIntroduceFriend(friendProfile) },
                                        )
                                    }
                                    DropdownMenuItem(
                                        text = { Text(if (friendProfile.isFollowing) "Unfollow" else "Follow") },
                                        onClick = {
                                            showProfileOverflow = false
                                            if (friendProfile.isFriend) {
                                                if (friendProfile.isFollowing) {
                                                    pendingConfirm = PendingProfileConfirm.Unfollow(
                                                        friendId = friendProfile.id,
                                                        displayName = friendProfile.displayName,
                                                    )
                                                } else {
                                                    onFollow(friendProfile.id)
                                                }
                                            } else {
                                                if (friendProfile.isFollowing) onUnfollowPublicAuthor(friendProfile) else onFollowPublicAuthor(friendProfile)
                                            }
                                        },
                                    )
                                    if (canMute) {
                                        val tagSuffix = friendProfile.shortTag.takeIf { it.isNotBlank() }?.let { "#$it" }.orEmpty()
                                        val labelSuffix = if (friendProfile.handle.isNotBlank() && friendProfile.handle != "@friend") " ${friendProfile.handle}$tagSuffix" else ""
                                        DropdownMenuItem(
                                            text = { Text(if (isMuted) "Unmute$labelSuffix" else "Mute$labelSuffix") },
                                            onClick = { showProfileOverflow = false; onToggleMuteHandle(friendProfile.handle, friendProfile.rootId, friendProfile.id) },
                                        )
                                    }
                                    if (friendProfile.isFriend) {
                                        DropdownMenuItem(
                                            text = { Text("Remove friend", color = colors.likeRose) },
                                            leadingIcon = { Icon(Icons.Rounded.PersonRemove, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                                            onClick = {
                                                showProfileOverflow = false
                                                pendingConfirm = PendingProfileConfirm.RemoveFriend(
                                                    friendId = friendProfile.id,
                                                    displayName = friendProfile.displayName,
                                                )
                                            },
                                        )
                                    }
                                    DropdownMenuItem(
                                        text = { Text("Block", color = colors.likeRose) },
                                        leadingIcon = { Icon(Icons.Outlined.Block, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                                        onClick = { showProfileOverflow = false; onBlockAccount(friendProfile) },
                                    )
                                    DropdownMenuItem(
                                        text = { Text("Report…", color = colors.likeRose) },
                                        leadingIcon = { Icon(Icons.Outlined.Flag, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                                        onClick = { showProfileOverflow = false; onReportAccount(friendProfile) },
                                    )
                                }
                            }
                        }
                    }
                }

                Spacer(Modifier.height(12.dp))
                Column(modifier = Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(activeName, style = MaterialTheme.typography.headlineSmall, color = colors.inkPrimary)
                    HandleWithTag(
                        handle = activeHandle,
                        shortTag = if (viewingSelf) localShortTag else friendProfile!!.shortTag,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.inkSecondary,
                    )
                    if (!viewingSelf && !friendProfile!!.introducedByDisplayName.isNullOrBlank()) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                            modifier = Modifier.clip(RoundedCornerShape(6.dp)).clickable {
                                onOpenUserProfile(
                                    friendProfile.introducedByPeerId,
                                    friendProfile.introducedByHandle,
                                    friendProfile.introducedByDisplayName,
                                    null,
                                    null,
                                )
                            },
                        ) {
                            Text("Introduced by", style = MaterialTheme.typography.bodySmall, color = colors.inkTertiary)
                            Text(
                                text = friendProfile.introducedByDisplayName,
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.brandPrimary,
                            )
                        }
                    }
                    if (activeBio.isNotBlank()) {
                        Text(activeBio, style = MaterialTheme.typography.bodyLarge, color = colors.inkPrimary)
                    } else if (viewingSelf) {
                        Text(
                            text = "Add a bio",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium,
                            color = colors.brandPrimary,
                            modifier = Modifier.clip(RoundedCornerShape(6.dp)).clickable(onClick = onOpenEditProfile),
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
            }
        }

        if (viewingSelf) {
            if (localWallNotes.isNotEmpty()) {
                item(key = "own-wall-hdr") { SectionHeader("Posts on Your Wall") }
                items(localWallNotes, key = { it.id.ifBlank { "${it.authorName}:${it.timestampLabel}:${it.text}" } }) { note ->
                    val asFeedPost = remember(note) { note.toFeedPost() }
                    WallNoteCard(
                        note = note,
                        onOpenThread = { if (note.id.isNotBlank()) onOpenThread(asFeedPost) },
                        onToggleLike = { if (note.id.isNotBlank()) onToggleLike(note.id) },
                        onOpenRepost = { if (note.id.isNotBlank()) onOpenRepost(asFeedPost) },
                        onOpenShare = { if (note.id.isNotBlank()) onOpenShare(asFeedPost) },
                        onOpenMedia = onOpenMedia,
                        onOpenUserProfile = onOpenUserProfile,
                        onEdit = { editingWallNote = note },
                        onDelete = { deletingWallNote = note },
                    )
                }
            }
        } else if (friendProfile!!.isFriend) {
            if (friendProfile.mutualFriendProfiles.isNotEmpty() || friendProfile.mutualFriends.isNotEmpty()) {
                item(key = "mutuals") {
                    Column(modifier = Modifier.fillMaxWidth().padding(16.dp, 6.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Mutual Friends", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (friendProfile.mutualFriendProfiles.isNotEmpty()) {
                                friendProfile.mutualFriendProfiles.forEach { mf ->
                                    Surface(
                                        shape = RoundedCornerShape(999.dp),
                                        color = colors.subtle,
                                        modifier = Modifier.clip(RoundedCornerShape(999.dp)).clickable {
                                            onOpenUserProfile(mf.peerId.takeIf { it.isNotBlank() }, mf.handle.takeIf { it.isNotBlank() }, mf.displayName, mf.avatarDataUrl, mf.rootId.takeIf { it.isNotBlank() })
                                        },
                                    ) {
                                        Row(modifier = Modifier.padding(start = 6.dp, end = 12.dp, top = 4.dp, bottom = 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            FriendAvatar(mf.displayName, mf.avatarColorLong, size = 22.dp, avatarData = mf.avatarDataUrl)
                                            Text(mf.displayName, color = colors.inkPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                                        }
                                    }
                                }
                            } else {
                                friendProfile.mutualFriends.forEach { name ->
                                    Surface(
                                        shape = RoundedCornerShape(999.dp),
                                        color = colors.subtle,
                                        modifier = Modifier.clip(RoundedCornerShape(999.dp)).clickable {
                                            val matched = profiles.find { it.displayName.equals(name, ignoreCase = true) || it.handle.equals(name, ignoreCase = true) }
                                            onOpenUserProfile(matched?.id, matched?.handle ?: name, matched?.displayName ?: name, matched?.avatarDataUrl, matched?.rootId)
                                        },
                                    ) {
                                        Text(name, color = colors.inkPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium, modifier = Modifier.padding(12.dp, 6.dp))
                                    }
                                }
                            }
                        }
                    }
                }
            }
            item(key = "wall-composer") {
                Column(modifier = Modifier.fillMaxWidth().padding(16.dp, 12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                    Text("Profile Wall", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
                    if (wallMediaError != null) Text(wallMediaError.orEmpty(), color = colors.likeRose, style = MaterialTheme.typography.bodyMedium)
                    if (wallMediaUri != null) {
                        Surface(shape = RoundedCornerShape(12.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(12.dp))) {
                            Row(modifier = Modifier.fillMaxWidth().padding(10.dp, 8.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                if (wallPreviewBitmap != null) Image(wallPreviewBitmap, "Wall photo", contentScale = ContentScale.Crop, modifier = Modifier.size(44.dp).clip(RoundedCornerShape(8.dp)))
                                else Icon(Icons.Rounded.PermMedia, null, tint = colors.brandPrimary, modifier = Modifier.size(24.dp))
                                Text("Photo attached", style = MaterialTheme.typography.labelLarge, color = colors.inkPrimary, modifier = Modifier.weight(1f))
                                IconButton(onClick = { wallMediaUri = null; wallMediaError = null }, modifier = Modifier.size(28.dp)) { Icon(Icons.Rounded.Close, "Remove photo", tint = colors.inkSecondary, modifier = Modifier.size(18.dp)) }
                            }
                        }
                    }
                    MentionAutocompleteBar(
                        draft = wallDraft,
                        candidates = mentionCandidates,
                        onSelectMention = { updated -> if (updated.length <= 280) wallDraft = updated },
                        modifier = Modifier.clip(RoundedCornerShape(12.dp)),
                    )
                    Row(modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.Bottom) {
                        IconButton(onClick = { wallMediaPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo)) }, modifier = Modifier.size(38.dp)) {
                            Icon(Icons.Rounded.PhotoCamera, "Attach wall photo", tint = colors.brandPrimary)
                        }
                        OutlinedTextField(
                            value = wallDraft,
                            onValueChange = { if (it.length <= 280) wallDraft = it },
                            modifier = Modifier.weight(1f),
                            placeholder = { Text("Leave a note on ${friendProfile.displayName.substringBefore(" ")}'s wall...", color = colors.inkTertiary) },
                            minLines = 1,
                            maxLines = 4,
                            shape = RoundedCornerShape(22.dp),
                        )
                        Button(
                            onClick = { onWriteWallNote(friendProfile.id, wallDraft, wallMediaUri); wallDraft = ""; wallMediaUri = null; wallMediaError = null },
                            enabled = wallDraft.isNotBlank() || wallMediaUri != null,
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                        ) { Text("Post") }
                    }
                }
            }
            items(friendProfile.wallPosts, key = { it.id.ifBlank { "${it.authorName}:${it.timestampLabel}:${it.text}" } }) { note ->
                val asFeedPost = remember(note) { note.toFeedPost() }
                WallNoteCard(
                    note = note,
                    onOpenThread = { if (note.id.isNotBlank()) onOpenThread(asFeedPost) },
                    onToggleLike = { if (note.id.isNotBlank()) onToggleLike(note.id) },
                    onOpenRepost = { if (note.id.isNotBlank()) onOpenRepost(asFeedPost) },
                    onOpenShare = { if (note.id.isNotBlank()) onOpenShare(asFeedPost) },
                    onOpenMedia = onOpenMedia,
                    onOpenUserProfile = onOpenUserProfile,
                    onEdit = { editingWallNote = note },
                    onDelete = { deletingWallNote = note },
                )
            }
        }

        if (viewingSelf || profilePosts.isNotEmpty() || !friendProfile!!.isFriend) {
            item(key = "posts-hdr") {
                SectionHeader(if (viewingSelf) "Your Posts" else "${friendProfile!!.displayName}'s Posts")
            }
            if (profilePosts.isEmpty()) {
                item(key = "no-posts") {
                    Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp).border(1.dp, colors.hairline, RoundedCornerShape(16.dp))) {
                        Text(if (viewingSelf) "No posts yet." else "No public posts yet.", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, modifier = Modifier.padding(16.dp))
                    }
                }
            } else {
                items(profilePosts, key = { it.id }) { post ->
                    val authorMuted = isPostAuthorMuted(post, mutedHandles, mutedRootIds)
                    ProfilePostCard(
                        post = post,
                        isAuthorMuted = authorMuted,
                        onOpenThread = { onOpenThread(post) },
                        onOpenThreadId = onOpenThreadId,
                        onOpenUserProfile = onOpenUserProfile,
                        onToggleLike = { onToggleLike(post.id) },
                        onOpenRepost = { onOpenRepost(post) },
                        onOpenShare = { onOpenShare(post) },
                        onOpenMedia = onOpenMedia,
                        onEdit = { editingPost = post },
                        onDelete = { deletingPost = post },
                        onAddContextNote = { onAddContextNote(post) },
                        onRateContextNote = onRateContextNote,
                        onToggleMuteAuthor = { onToggleMutePostAuthor(post) },
                        onBlockAuthor = { onBlockPostAuthor(post) },
                        onBlockLocalNeighbor = { onBlockLocalNeighbor(post) },
                        onReportPost = { onReportPost(post) },
                    )
                }
            }
        }
    }

    when (val confirm = resolveActiveProfileConfirm(pendingConfirm, friendProfile)) {
        is PendingProfileConfirm.Unfollow -> {
            val targetId = confirm.friendId
            ConfirmDestructiveDialog(
                title = "Unfollow ${confirm.displayName}?",
                text = "You'll stop seeing their posts and updates in your main feed.",
                confirmLabel = "Unfollow",
                onDismiss = { pendingConfirm = null },
                onConfirm = {
                    pendingConfirm = null
                    onUnfollow(targetId)
                },
            )
        }
        is PendingProfileConfirm.RemoveFriend -> {
            val targetId = confirm.friendId
            ConfirmDestructiveDialog(
                title = "Remove ${confirm.displayName}?",
                text = "They will be removed from your friends. Past messages, replies, and shared groups will stay visible.",
                confirmLabel = "Remove",
                onDismiss = { pendingConfirm = null },
                onConfirm = {
                    pendingConfirm = null
                    onRemoveFriend(targetId)
                },
            )
        }
        null -> Unit
    }
    editingWallNote?.let { note ->
        EditPostDialog(
            initialBody = note.text,
            title = "Edit Note",
            placeholder = "Edit your note...",
            mentionCandidates = mentionCandidates,
            onDismiss = { editingWallNote = null },
            onSave = { updated ->
                onEditWallPost(note.id, wallTargetPeerId, updated)
                editingWallNote = null
            },
        )
    }
    editingPost?.let { post ->
        EditPostDialog(
            initialBody = post.body,
            title = "Edit Post",
            placeholder = "Edit your post...",
            mentionCandidates = mentionCandidates,
            onDismiss = { editingPost = null },
            onSave = { updated ->
                onEditPost(post.id, updated)
                editingPost = null
            },
        )
    }
    deletingWallNote?.let { note ->
        ConfirmDeleteDialog(
            title = "Delete note?",
            message = "This will remove the note from this wall.",
            onDismiss = { deletingWallNote = null },
            onConfirm = {
                onDeleteWallPost(note.id, wallTargetPeerId)
                deletingWallNote = null
            },
        )
    }
    deletingPost?.let { post ->
        ConfirmDeleteDialog(
            title = "Delete post?",
            message = "This will remove the post for everyone.",
            onDismiss = { deletingPost = null },
            onConfirm = {
                onDeletePost(post.id)
                deletingPost = null
            },
        )
    }
}

@Composable
private fun SectionHeader(title: String) {
    val colors = LocalMyceliumColors.current
    Column(modifier = Modifier.fillMaxWidth().padding(16.dp, 12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        HorizontalDivider(thickness = 1.dp, color = colors.hairline)
        Text(title, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary)
    }
}

@Composable
private fun ConfirmDestructiveDialog(title: String, text: String, confirmLabel: String, onDismiss: () -> Unit, onConfirm: () -> Unit) {
    val colors = LocalMyceliumColors.current
    AlertDialog(
        onDismissRequest = onDismiss, containerColor = colors.elevated,
        title = { Text(title, color = colors.inkPrimary) }, text = { Text(text, color = colors.inkSecondary) },
        confirmButton = { TextButton(onClick = onConfirm) { Text(confirmLabel, color = colors.likeRose, fontWeight = FontWeight.Bold) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel", color = colors.inkSecondary) } },
    )
}

@Composable
fun RecoveryCodeDialog(recoveryCode: String, onDismiss: () -> Unit, onCopied: () -> Unit) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    var copiedFeedback by remember(recoveryCode) { mutableStateOf(false) }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        val dialogWindow = (LocalView.current.parent as? DialogWindowProvider)?.window
        DisposableEffect(dialogWindow) {
            dialogWindow?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            onDispose { dialogWindow?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
        }
        Surface(shape = RoundedCornerShape(24.dp), color = colors.elevated, modifier = Modifier.widthIn(max = 460.dp).fillMaxWidth().padding(horizontal = 24.dp).border(1.dp, colors.hairline, RoundedCornerShape(24.dp))) {
            Column(modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(22.dp), verticalArrangement = Arrangement.spacedBy(14.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(56.dp)) {
                    Box(contentAlignment = Alignment.Center) { Icon(Icons.Rounded.Shield, null, tint = colors.brandPrimary, modifier = Modifier.size(28.dp)) }
                }
                Text("Recovery Key", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(16.dp))) {
                    SelectionContainer {
                        Text(recoveryCode, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 15.sp, lineHeight = 22.sp, color = colors.inkPrimary, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(14.dp, 16.dp))
                    }
                }
                Text("Use your Recovery Key to sign in on another phone or computer, or to recover your account if you lose this device.", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, textAlign = TextAlign.Center)
                Button(
                    onClick = { context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("Recovery Key", recoveryCode)); copiedFeedback = true; onCopied() },
                    modifier = Modifier.fillMaxWidth().height(48.dp), shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                ) {
                    Icon(if (copiedFeedback) Icons.Rounded.Check else Icons.Rounded.ContentCopy, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
                    Text(if (copiedFeedback) "Copied to clipboard" else "Copy Recovery Key", fontWeight = FontWeight.SemiBold)
                }
                TextButton(onClick = onDismiss) { Text("Done", color = colors.inkSecondary, fontWeight = FontWeight.SemiBold) }
            }
        }
    }
}

@Composable
private fun WallNoteCard(
    note: WallNote,
    onOpenThread: () -> Unit,
    onToggleLike: () -> Unit,
    onOpenRepost: () -> Unit,
    onOpenShare: () -> Unit,
    onOpenMedia: (String) -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val canOpenThread = !note.isDeleted && note.id.isNotBlank()
    val openAuthor: () -> Unit = {
        onOpenUserProfile(
            note.authorPeerId.takeIf { it.isNotBlank() },
            note.authorHandle.takeIf { it.isNotBlank() },
            note.authorName.takeIf { it.isNotBlank() },
            note.authorAvatarDataUrl,
            note.authorRootId.takeIf { it.isNotBlank() },
        )
    }
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.subtle,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp)
            .clip(RoundedCornerShape(16.dp))
            .border(1.dp, colors.hairline, RoundedCornerShape(16.dp))
            .then(if (canOpenThread) Modifier.clickable(onClick = onOpenThread) else Modifier),
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.weight(1f).clip(RoundedCornerShape(8.dp)).clickable(onClick = openAuthor),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    FriendAvatar(note.authorName, note.avatarColorHex, size = 32.dp, avatarData = note.authorAvatarDataUrl)
                    Column(modifier = Modifier.weight(1f, fill = false)) {
                        Text(note.authorName, fontWeight = FontWeight.Bold, fontSize = 14.sp, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        if (note.authorHandle.isNotBlank()) {
                            HandleWithTag(
                                handle = note.authorHandle,
                                shortTag = note.shortTag,
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.inkSecondary,
                            )
                        }
                    }
                }
                val editedSuffix = if (note.isEdited && !note.isDeleted) " · Edited" else ""
                Text("${dynamicRelativeTimestamp(note.timestampLabel, note.timestampUnixS)}$editedSuffix", fontSize = 12.sp, color = colors.inkSecondary)
                if ((note.canEdit || note.canDelete) && !note.isDeleted) {
                    var showNoteMenu by remember(note.id) { mutableStateOf(false) }
                    Box {
                        IconButton(onClick = { showNoteMenu = true }, modifier = Modifier.size(26.dp)) {
                            Icon(Icons.Rounded.MoreHoriz, "Note options", tint = colors.inkSecondary, modifier = Modifier.size(16.dp))
                        }
                        DropdownMenu(expanded = showNoteMenu, onDismissRequest = { showNoteMenu = false }) {
                            if (note.canEdit) {
                                DropdownMenuItem(
                                    text = { Text("Edit") },
                                    leadingIcon = { Icon(Icons.Outlined.Edit, null, modifier = Modifier.size(18.dp)) },
                                    onClick = { showNoteMenu = false; onEdit() },
                                )
                            }
                            if (note.canDelete) {
                                DropdownMenuItem(
                                    text = { Text("Delete", color = colors.likeRose) },
                                    leadingIcon = { Icon(Icons.Outlined.Delete, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                                    onClick = { showNoteMenu = false; onDelete() },
                                )
                            }
                        }
                    }
                }
            }
            if (note.isDeleted) {
                Text(
                    text = "Note deleted",
                    style = MaterialTheme.typography.bodyMedium,
                    fontStyle = FontStyle.Italic,
                    color = colors.inkTertiary,
                )
            } else {
                if (note.text.isNotBlank()) {
                    MentionRichText(
                        body = note.text,
                        spans = note.bodySpans,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.inkPrimary,
                        onMentionClick = { pid, h, dn, rid -> onOpenUserProfile(pid, h, dn, null, rid) },
                    )
                }
                val noteMedia = note.mediaDataUrl?.takeIf { it.isNotBlank() }
                if (noteMedia != null || !note.mediaFilename.isNullOrBlank() || note.mediaLabel == "withheld") {
                    AttachmentMediaView(
                        mediaDataUrl = noteMedia,
                        mediaMime = note.mediaMime,
                        mediaFilename = note.mediaFilename,
                        mediaKind = note.mediaKind,
                        mediaSizeBytes = note.mediaSizeBytes,
                        mediaLabel = note.mediaLabel,
                        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)),
                        contentDescription = note.mediaFilename ?: "Wall attachment",
                        onOpenImage = onOpenMedia,
                        maxHeight = 360.dp,
                    )
                }
                if (note.id.isNotBlank()) {
                    Box(modifier = Modifier.padding(top = 2.dp)) {
                        PostActionBar(
                            replyCount = note.replyCount,
                            repostCount = note.repostCount,
                            likeCount = note.likeCount,
                            isRepostedByMe = note.isRepostedByMe,
                            isLikedByMe = note.isLikedByMe,
                            showCounts = true,
                            iconSize = 16.dp,
                            onReply = onOpenThread,
                            onRepost = onOpenRepost,
                            onLike = { if (note.canReact) onToggleLike() },
                            onShare = onOpenShare,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ProfilePostCard(
    post: FeedPost,
    isAuthorMuted: Boolean = post.isMuted,
    onOpenThread: () -> Unit,
    onOpenThreadId: (String) -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit,
    onToggleLike: () -> Unit,
    onOpenRepost: () -> Unit,
    onOpenShare: () -> Unit,
    onOpenMedia: (String) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    onAddContextNote: () -> Unit = {},
    onRateContextNote: (noteId: String, postId: String, rating: String) -> Unit = { _, _, _ -> },
    onToggleMuteAuthor: () -> Unit = {},
    onBlockAuthor: () -> Unit = {},
    onBlockLocalNeighbor: () -> Unit = {},
    onReportPost: () -> Unit = {},
) {
    val colors = LocalMyceliumColors.current
    val openAuthor: () -> Unit = {
        onOpenUserProfile(
            post.effectiveAuthorPeerId.takeIf { it.isNotBlank() },
            post.effectiveAuthorHandle.takeIf { it.isNotBlank() },
            post.effectiveAuthorName.takeIf { it.isNotBlank() },
            post.effectiveAuthorAvatarUrl,
            post.rootId.takeIf { it.isNotBlank() },
        )
    }
    Surface(
        shape = RoundedCornerShape(16.dp), color = colors.subtle,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 5.dp).clip(RoundedCornerShape(16.dp)).border(1.dp, colors.hairline, RoundedCornerShape(16.dp)).clickable(onClick = onOpenThread),
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (!post.isDeleted && post.isPureRepost && !post.repostedByDisplayName.isNullOrBlank()) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                    modifier = Modifier.clip(RoundedCornerShape(6.dp)).clickable {
                        onOpenUserProfile(post.repostedByPeerId, post.repostedByHandle, post.repostedByDisplayName, null, null)
                    },
                ) {
                    Icon(Icons.Rounded.Repeat, null, tint = colors.repostEmerald, modifier = Modifier.size(14.dp))
                    Text("${post.repostedByDisplayName} reposted", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = colors.repostEmerald)
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Box(modifier = Modifier.clickable(onClick = openAuthor)) {
                        FriendAvatar(post.effectiveAuthorName, post.avatarColorHex, size = 24.dp, avatarData = post.effectiveAuthorAvatarUrl)
                    }
                    Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = post.effectiveAuthorName,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = colors.inkPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.clip(RoundedCornerShape(4.dp)).clickable(onClick = openAuthor),
                        )
                        if (!post.targetWallDisplayName.isNullOrBlank()) {
                            Text("▸", style = MaterialTheme.typography.labelMedium, color = colors.inkSecondary)
                            Text(
                                text = post.targetWallDisplayName,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = colors.inkPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier
                                    .weight(1f, fill = false)
                                    .clip(RoundedCornerShape(4.dp))
                                    .clickable {
                                        onOpenUserProfile(post.targetWallPeerId, post.targetWallHandle, post.targetWallDisplayName, null, null)
                                    },
                            )
                        } else if (post.effectiveAuthorHandle.isNotBlank()) {
                            Text("·", style = MaterialTheme.typography.labelMedium, color = colors.inkSecondary)
                            HandleWithTag(
                                handle = post.effectiveAuthorHandle,
                                shortTag = post.effectiveShortTag,
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.inkSecondary,
                                modifier = Modifier
                                    .weight(1f, fill = false)
                                    .clip(RoundedCornerShape(4.dp))
                                    .clickable(onClick = openAuthor),
                            )
                        }
                        PostVisibilityBadge(post.ring, publicIconSize = 13.dp)
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    val editedSuffix = if (post.isEdited && !post.isDeleted) " · Edited" else ""
                    Text("${dynamicRelativeTimestamp(post.timestamp, post.timestampUnixS)}$editedSuffix", style = MaterialTheme.typography.labelSmall, color = colors.inkTertiary)
                    PostOverflowMenuButton(
                        post = post,
                        isAuthorMuted = isAuthorMuted,
                        buttonSize = 26.dp,
                        iconSize = 16.dp,
                        onEdit = onEdit,
                        onDelete = onDelete,
                        onAddContextNote = onAddContextNote,
                        onToggleMuteAuthor = onToggleMuteAuthor,
                        onBlockAuthor = onBlockAuthor,
                        onBlockLocalNeighbor = onBlockLocalNeighbor,
                        onReportPost = onReportPost,
                    )
                }
            }
            if (post.isDeleted) {
                Text(
                    text = "Post deleted",
                    style = MaterialTheme.typography.bodyLarge,
                    fontStyle = FontStyle.Italic,
                    color = colors.inkTertiary,
                )
            } else {
                if (post.effectiveBody.isNotBlank()) {
                    MentionRichText(
                        body = post.effectiveBody,
                        spans = post.effectiveBodySpans,
                        style = MaterialTheme.typography.bodyLarge,
                        color = colors.inkPrimary,
                        onMentionClick = { pid, h, dn, rid -> onOpenUserProfile(pid, h, dn, null, rid) },
                    )
                }
                val postMedia = post.effectiveMediaDataUrl?.takeIf { it.isNotBlank() }
                if (postMedia != null || !post.effectiveMediaFilename.isNullOrBlank() || post.effectiveMediaLabel == "withheld") {
                    AttachmentMediaView(
                        mediaDataUrl = postMedia,
                        mediaMime = post.effectiveMediaMime,
                        mediaFilename = post.effectiveMediaFilename,
                        mediaKind = post.effectiveMediaKind,
                        mediaSizeBytes = post.effectiveMediaSizeBytes,
                        mediaLabel = post.effectiveMediaLabel,
                        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)),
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
                Box(modifier = Modifier.padding(top = 2.dp)) {
                    PostActionBar(post.replyCount, post.repostCount, post.likeCount, post.isRepostedByMe, post.isLikedByMe, showCounts = true, iconSize = 16.dp, onReply = onOpenThread, onRepost = onOpenRepost, onLike = onToggleLike, onShare = onOpenShare)
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EditProfileBottomSheet(initialDisplayName: String, initialBio: String, onDismiss: () -> Unit, onSave: (String, String) -> Unit) {
    val colors = LocalMyceliumColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var nameDraft by remember(initialDisplayName) { mutableStateOf(initialDisplayName) }
    var bioDraft by remember(initialBio) { mutableStateOf(initialBio) }

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState, containerColor = colors.elevated, contentColor = colors.inkPrimary) {
        SyncModalSheetSystemBars()
        Column(modifier = Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(bottom = 28.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Text("Edit Profile", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
            OutlinedTextField(nameDraft, { if (it.length <= 60) nameDraft = it }, Modifier.fillMaxWidth().keepAboveKeyboard(16.dp), label = { Text("Your Name") }, singleLine = true, shape = RoundedCornerShape(14.dp))
            OutlinedTextField(bioDraft, { if (it.length <= 200) bioDraft = it }, Modifier.fillMaxWidth().keepAboveKeyboard(16.dp), label = { Text("Bio") }, placeholder = { Text("A short bio about you...", color = colors.inkTertiary) }, minLines = 2, maxLines = 4, shape = RoundedCornerShape(14.dp))
            Button(
                onClick = { onSave(nameDraft.trim(), bioDraft.trim()) }, enabled = nameDraft.isNotBlank(),
                modifier = Modifier.fillMaxWidth().height(48.dp), shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
            ) { Text("Save Changes", fontWeight = FontWeight.SemiBold) }
        }
    }
}

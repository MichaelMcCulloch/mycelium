package com.mycelium.app.ui.screens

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
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.ChatBubbleOutline
import androidx.compose.material.icons.outlined.Flag
import androidx.compose.material.icons.outlined.Group
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.MoreHoriz
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.PersonAdd
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mycelium.app.model.FeedPost
import com.mycelium.app.model.FriendIntroduction
import com.mycelium.app.model.FriendProfile
import com.mycelium.app.model.GroupSummary
import com.mycelium.app.model.PendingFriendInvite
import com.mycelium.app.model.PendingGroupInduction
import com.mycelium.app.model.formatGroupRoleLabel
import com.mycelium.app.ui.components.CreateGroupDialog
import com.mycelium.app.ui.components.FriendAvatar
import com.mycelium.app.ui.components.GroupDetailBottomSheet
import com.mycelium.app.ui.components.HandleWithTag
import com.mycelium.app.ui.components.SyncModalSheetSystemBars
import com.mycelium.app.ui.components.keepAboveKeyboard
import com.mycelium.app.ui.theme.LocalMyceliumColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FriendsScreen(
    profiles: List<FriendProfile>,
    groups: List<GroupSummary> = emptyList(),
    posts: List<FeedPost> = emptyList(),
    localRootId: String = "",
    mutedHandles: List<String>,
    mutedRootIds: List<String> = emptyList(),
    introductions: List<FriendIntroduction> = emptyList(),
    pendingFriendInvites: List<PendingFriendInvite> = emptyList(),
    pendingGroupInductions: List<PendingGroupInduction> = emptyList(),
    onOpenQr: () -> Unit,
    onOpenIntroduce: () -> Unit = {},
    onAcceptFriendInvite: (String) -> Unit = {},
    onDeclineFriendInvite: (rootId: String, isOutbound: Boolean) -> Unit = { _, _ -> },
    onAcceptIntroduction: (String) -> Unit = {},
    onRejectIntroduction: (String) -> Unit = {},
    onOpenIntroductionProfile: (FriendIntroduction) -> Unit = {},
    onMessageIntroducedPeer: (FriendIntroduction) -> Unit = {},
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit = { _, _, _, _, _ -> },
    onOpenProfile: (String) -> Unit,
    onMessageFriend: (FriendProfile) -> Unit,
    onFollow: (String) -> Unit,
    onUnfollow: (String) -> Unit,
    onToggleMuteHandle: (handle: String, rootId: String, peerId: String) -> Unit,
    onRemoveFriend: (String) -> Unit,
    onFollowPublicAuthor: (FriendProfile) -> Unit = {},
    onUnfollowPublicAuthor: (FriendProfile) -> Unit,
    onBlockAccount: (FriendProfile) -> Unit = {},
    onReportAccount: (FriendProfile) -> Unit = {},
    onCreateGroup: (title: String, description: String, joinPolicyKind: String, chatEnabled: Boolean, memberRootIds: List<String>) -> Unit = { _, _, _, _, _ -> },
    onOpenGroupChat: (GroupSummary) -> Unit = {},
    onCreateGroupPost: (GroupSummary) -> Unit = {},
    onCreateGroupEvent: (GroupSummary) -> Unit = {},
    onInductGroupMember: (groupId: String, memberRootId: String) -> Unit = { _, _ -> },
    onUpdateGroupMemberRole: (groupId: String, memberRootId: String, role: String) -> Unit = { _, _, _ -> },
    onAcceptGroupInduction: (inductionId: String, groupId: String) -> Unit = { _, _ -> },
    onDeclineGroupInduction: (inductionId: String, groupId: String) -> Unit = { _, _ -> },
    onRemoveGroupMember: (groupId: String, memberRootId: String, evictSubtree: Boolean) -> Unit = { _, _, _ -> },
    onLeaveGroup: (String) -> Unit = {},
    onOpenPostThread: (FeedPost) -> Unit = {},
    expandIntroductionsEpoch: Long = 0L,
    openGroupsEpoch: Long = 0L,
    resetFriendsSubTabEpoch: Long = 0L,
    modalDismissEpoch: Long = 0L,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    var subTab by remember { mutableStateOf("friends") } // "friends" | "groups"
    var filterQuery by remember { mutableStateOf("") }
    var confirmRemoveFriend by remember { mutableStateOf<FriendProfile?>(null) }
    var introductionsExpanded by remember { mutableStateOf(true) }
    var showCreateGroupDialog by remember { mutableStateOf(false) }
    var activeGroupDetailId by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(expandIntroductionsEpoch) {
        if (expandIntroductionsEpoch > 0L) {
            subTab = "friends"
            introductionsExpanded = true
        }
    }
    LaunchedEffect(openGroupsEpoch) {
        if (openGroupsEpoch > 0L) {
            subTab = "groups"
        }
    }
    LaunchedEffect(resetFriendsSubTabEpoch) {
        if (resetFriendsSubTabEpoch > 0L) {
            subTab = "friends"
        }
    }
    LaunchedEffect(modalDismissEpoch) {
        if (modalDismissEpoch > 0L) {
            confirmRemoveFriend = null
            showCreateGroupDialog = false
            activeGroupDetailId = null
        }
    }

    val mutedSet = remember(mutedHandles) { mutedHandles.map { it.lowercase() }.toSet() }
    val mutedRootSet = remember(mutedRootIds) { mutedRootIds.toSet() }
    val allFriends = remember(profiles) {
        profiles.filter { it.isFriend && !it.isBlocked }
            .sortedWith(compareByDescending<FriendProfile> { it.isOnline && it.isFollowing }.thenByDescending { it.isFollowing }.thenBy { it.displayName.lowercase() })
    }
    val allFollowing = remember(profiles) {
        profiles.filter { !it.isFriend && it.isFollowing && !it.isBlocked }.sortedBy { it.displayName.lowercase() }
    }
    val pendingIntroductions = remember(introductions) {
        introductions.filter { it.status.equals("pending", ignoreCase = true) && !it.isIntroducer }
    }
    val needle = filterQuery.trim()
    val filteredFriends = remember(allFriends, needle) {
        if (needle.isEmpty()) allFriends
        else allFriends.filter { it.displayName.contains(needle, true) || it.handle.contains(needle, true) || it.bio.contains(needle, true) }
    }
    val filteredFollowing = remember(allFollowing, needle) {
        if (needle.isEmpty()) allFollowing
        else allFollowing.filter { it.displayName.contains(needle, true) || it.handle.contains(needle, true) || it.bio.contains(needle, true) }
    }
    val filteredIntroductions = remember(pendingIntroductions, needle) {
        if (needle.isEmpty()) pendingIntroductions
        else pendingIntroductions.filter {
            it.otherDisplayName.contains(needle, true) ||
                it.otherHandle.contains(needle, true) ||
                it.introducerDisplayName.contains(needle, true) ||
                it.introducerHandle.contains(needle, true) ||
                it.note.contains(needle, true)
        }
    }
    val filteredFriendInvites = remember(pendingFriendInvites, needle) {
        if (needle.isEmpty()) pendingFriendInvites
        else pendingFriendInvites.filter {
            it.displayName.contains(needle, true) || it.handle.contains(needle, true)
        }
    }

    Column(modifier = modifier.fillMaxSize().background(colors.canvas)) {
        // Top segmented toggle: Friends | Groups + inline contextual action button
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Surface(
                shape = RoundedCornerShape(999.dp),
                color = colors.subtle,
                modifier = Modifier
                    .weight(1f)
                    .border(1.dp, colors.hairline, RoundedCornerShape(999.dp)),
            ) {
                Row(modifier = Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf("friends" to "Friends", "groups" to "Groups").forEach { (key, label) ->
                        val selected = subTab == key
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = if (selected) colors.brandPrimary else Color.Transparent,
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(999.dp))
                                .clickable { subTab = key },
                        ) {
                            Box(modifier = Modifier.padding(vertical = 8.dp), contentAlignment = Alignment.Center) {
                                Text(
                                    text = if (key == "groups" && groups.isNotEmpty()) "$label (${groups.size})" else label,
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                    color = if (selected) Color.White else colors.inkSecondary,
                                    maxLines = 1,
                                    softWrap = false,
                                )
                            }
                        }
                    }
                }
            }
            if (subTab == "friends" && allFriends.size >= 2) {
                OutlinedButton(
                    onClick = onOpenIntroduce,
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(12.dp, 8.dp),
                ) {
                    Icon(Icons.Rounded.PersonAdd, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.size(4.dp))
                    Text("Introduce", fontWeight = FontWeight.SemiBold, maxLines = 1, softWrap = false)
                }
            } else if (subTab == "groups") {
                Button(
                    onClick = { showCreateGroupDialog = true },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                    contentPadding = PaddingValues(12.dp, 8.dp),
                ) {
                    Icon(Icons.Rounded.Add, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.size(4.dp))
                    Text("New Group", fontWeight = FontWeight.SemiBold, maxLines = 1, softWrap = false)
                }
            }
        }

        if (subTab == "groups") {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = if (WindowInsets.isImeVisible) 24.dp else 96.dp, top = 4.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (pendingGroupInductions.isNotEmpty()) {
                    item(key = "hdr-group-inductions") {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text("Group Invites", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
                            Surface(shape = RoundedCornerShape(999.dp), color = colors.brandTint) {
                                Text(
                                    text = pendingGroupInductions.size.toString(),
                                    color = colors.brandPrimary,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                )
                            }
                        }
                    }
                    items(pendingGroupInductions, key = { "ind-${it.inductionId}" }) { ind ->
                        PendingGroupInductionCard(
                            induction = ind,
                            onAccept = { onAcceptGroupInduction(ind.inductionId, ind.groupId) },
                            onDecline = { onDeclineGroupInduction(ind.inductionId, ind.groupId) },
                        )
                    }
                }
                if (groups.isEmpty() && pendingGroupInductions.isEmpty()) {
                    item(key = "empty-groups") {
                        Surface(shape = RoundedCornerShape(22.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp).border(1.dp, colors.hairline, RoundedCornerShape(22.dp))) {
                            Column(modifier = Modifier.fillMaxWidth().padding(24.dp, 28.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(56.dp)) {
                                    Box(contentAlignment = Alignment.Center) { Icon(Icons.Outlined.Group, null, tint = colors.brandPrimary, modifier = Modifier.size(28.dp)) }
                                }
                                Text("No groups yet", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary, textAlign = TextAlign.Center)
                                Text("Create a private group for friends or wait for a friend to invite you.", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, textAlign = TextAlign.Center)
                                Button(onClick = { showCreateGroupDialog = true }, shape = RoundedCornerShape(999.dp), colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White)) {
                                    Icon(Icons.Rounded.Add, null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Create Group", fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }
                } else {
                    items(groups, key = { "grp-${it.id}" }) { grp ->
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = colors.subtle,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .border(1.dp, colors.hairline, RoundedCornerShape(16.dp))
                                .clickable { activeGroupDetailId = grp.id },
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(14.dp, 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(46.dp)) {
                                    Box(contentAlignment = Alignment.Center) {
                                        Icon(Icons.Outlined.Group, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
                                    }
                                }
                                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Text(grp.title, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                                        Surface(shape = RoundedCornerShape(999.dp), color = colors.brandTint) {
                                            Text(
                                                text = formatGroupRoleLabel(grp.myRole),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = colors.brandPrimary,
                                                fontWeight = FontWeight.SemiBold,
                                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                            )
                                        }
                                    }
                                    Text(
                                        text = "${grp.memberCount} ${if (grp.memberCount == 1) "member" else "members"} · ${grp.joinPolicy.label}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.inkSecondary,
                                    )
                                    if (grp.description.isNotBlank()) {
                                        Text(grp.description, style = MaterialTheme.typography.bodyMedium, color = colors.inkTertiary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    }
                                }
                                if (grp.chatEnabled) {
                                    IconButton(onClick = { onOpenGroupChat(grp) }) {
                                        Icon(Icons.Outlined.ChatBubbleOutline, "Open Group Chat", tint = colors.brandPrimary)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {

        if (allFriends.isNotEmpty() || allFollowing.isNotEmpty() || pendingIntroductions.isNotEmpty() || pendingFriendInvites.isNotEmpty()) {
            OutlinedTextField(
                value = filterQuery,
                onValueChange = { filterQuery = it },
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp).padding(bottom = 10.dp),
                placeholder = { Text("Filter friends...", color = colors.inkTertiary) },
                leadingIcon = { Icon(Icons.Rounded.Search, null, tint = colors.inkSecondary) },
                trailingIcon = if (filterQuery.isNotEmpty()) {
                    { IconButton(onClick = { filterQuery = "" }) { Icon(Icons.Rounded.Close, "Clear filter", tint = colors.inkSecondary) } }
                } else null,
                singleLine = true,
                shape = RoundedCornerShape(999.dp),
                colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = colors.brandPrimary, unfocusedBorderColor = colors.hairline, focusedContainerColor = colors.subtle, unfocusedContainerColor = colors.subtle, focusedTextColor = colors.inkPrimary, unfocusedTextColor = colors.inkPrimary),
            )
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = if (WindowInsets.isImeVisible) 24.dp else 96.dp, top = 4.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (allFriends.isEmpty() && allFollowing.isEmpty() && pendingIntroductions.isEmpty() && pendingFriendInvites.isEmpty()) {
                item(key = "empty-friends") {
                    Surface(shape = RoundedCornerShape(22.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp).border(1.dp, colors.hairline, RoundedCornerShape(22.dp))) {
                        Column(modifier = Modifier.fillMaxWidth().padding(24.dp, 28.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(56.dp)) {
                                Box(contentAlignment = Alignment.Center) { Icon(Icons.Outlined.Group, null, tint = colors.brandPrimary, modifier = Modifier.size(28.dp)) }
                            }
                            Text("No friends yet", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary, textAlign = TextAlign.Center)
                            Button(onClick = onOpenQr, shape = RoundedCornerShape(999.dp), colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White)) {
                                Icon(Icons.Rounded.Add, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.size(4.dp)); Text("Add Friend", fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            } else if (filteredFriends.isEmpty() && filteredFollowing.isEmpty() && filteredIntroductions.isEmpty() && filteredFriendInvites.isEmpty()) {
                item(key = "no-match") {
                    Text("No matching friends for \"$needle\"", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(vertical = 32.dp))
                }
            } else {
                if (filteredFriendInvites.isNotEmpty()) {
                    item(key = "hdr-friend-requests") {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text("Friend Requests", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
                            Surface(shape = RoundedCornerShape(999.dp), color = colors.brandTint) {
                                Text(
                                    text = filteredFriendInvites.size.toString(),
                                    color = colors.brandPrimary,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                )
                            }
                        }
                    }
                    items(filteredFriendInvites, key = { "req-${it.rootId}-${it.direction}" }) { req ->
                        PendingFriendInviteCard(
                            invite = req,
                            onAccept = { onAcceptFriendInvite(req.rootId) },
                            onDecline = { onDeclineFriendInvite(req.rootId, req.isOutbound) },
                        )
                    }
                }
                if (filteredIntroductions.isNotEmpty()) {
                    item(key = "hdr-introductions") {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .clickable { introductionsExpanded = !introductionsExpanded }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("Introductions", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
                                Surface(shape = RoundedCornerShape(999.dp), color = colors.brandTint) {
                                    Text(
                                        text = filteredIntroductions.size.toString(),
                                        color = colors.brandPrimary,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Bold,
                                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                    )
                                }
                            }
                            Icon(
                                imageVector = if (introductionsExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                contentDescription = if (introductionsExpanded) "Collapse introductions" else "Expand introductions",
                                tint = colors.inkSecondary,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }
                    if (introductionsExpanded) {
                        items(filteredIntroductions, key = { "intro-${it.id}" }) { intro ->
                            IntroductionCard(
                                intro = intro,
                                onViewProfile = { onOpenIntroductionProfile(intro) },
                                onOpenIntroducerProfile = {
                                    onOpenUserProfile(
                                        intro.introducerPeerId.ifBlank { intro.introducerRootId }.takeIf { it.isNotBlank() },
                                        intro.introducerHandle.takeIf { it.isNotBlank() },
                                        intro.introducerDisplayName.takeIf { it.isNotBlank() },
                                        null,
                                        intro.introducerRootId.takeIf { it.isNotBlank() },
                                    )
                                },
                                onMessage = { onMessageIntroducedPeer(intro) },
                                onAccept = { onAcceptIntroduction(intro.id) },
                                onReject = { onRejectIntroduction(intro.id) },
                            )
                        }
                    }
                }
                if (filteredFriends.isNotEmpty()) {
                    items(filteredFriends, key = { "friend-${it.id}" }) { friend ->
                        val isMuted = (friend.rootId.isNotBlank() && friend.rootId in mutedRootSet) ||
                            friend.id in mutedRootSet ||
                            friend.handle.lowercase() in mutedSet ||
                            (friend.isFollowing && friend.isMuted)
                        FriendRowCard(
                            friend = friend,
                            isHandleMuted = isMuted,
                            onClick = { onOpenProfile(friend.id) },
                            onMessage = { onMessageFriend(friend) },
                            onFollow = { onFollow(friend.id) },
                            onUnfollow = { onUnfollow(friend.id) },
                            onToggleMute = { onToggleMuteHandle(friend.handle, friend.rootId, friend.id) },
                            onRequestRemove = { confirmRemoveFriend = friend },
                            onBlock = { onBlockAccount(friend) },
                            onReport = { onReportAccount(friend) },
                        )
                    }
                }
                if (filteredFollowing.isNotEmpty()) {
                    item(key = "hdr-following") {
                        Text("Following", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary, modifier = Modifier.padding(top = if (filteredFriends.isNotEmpty()) 8.dp else 2.dp, bottom = 2.dp))
                    }
                    items(filteredFollowing, key = { "following-${it.id}" }) { author ->
                        val isAuthorMuted = (author.rootId.isNotBlank() && author.rootId in mutedRootSet) ||
                            author.id in mutedRootSet ||
                            (author.handle.isNotBlank() && author.handle.lowercase() in mutedSet)
                        var showFollowingMenu by remember(author.id) { mutableStateOf(false) }
                        Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).border(1.dp, colors.hairline, RoundedCornerShape(16.dp)).clickable { onOpenProfile(author.id) }) {
                            Row(modifier = Modifier.fillMaxWidth().padding(start = 12.dp, top = 10.dp, bottom = 10.dp, end = 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                FriendAvatar(author.displayName, author.avatarColorHex, size = 42.dp, avatarData = author.avatarDataUrl)
                                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(author.displayName, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                        HandleWithTag(
                                            handle = author.handle,
                                            shortTag = author.shortTag,
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = colors.inkSecondary,
                                            modifier = Modifier.weight(1f, fill = false),
                                        )
                                        if (isAuthorMuted) {
                                            Text("· Muted", fontSize = 12.sp, color = colors.likeRose, maxLines = 1)
                                        }
                                    }
                                }
                                OutlinedButton(onClick = { onUnfollowPublicAuthor(author) }, shape = RoundedCornerShape(999.dp), contentPadding = PaddingValues(12.dp, 6.dp)) {
                                    Text("Following", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                }
                                Box {
                                    IconButton(onClick = { showFollowingMenu = true }, modifier = Modifier.size(34.dp)) {
                                        Icon(Icons.Rounded.MoreHoriz, "Account options", tint = colors.inkSecondary, modifier = Modifier.size(20.dp))
                                    }
                                    DropdownMenu(expanded = showFollowingMenu, onDismissRequest = { showFollowingMenu = false }) {
                                        DropdownMenuItem(
                                            text = { Text(if (author.isFollowing) "Unfollow" else "Follow") },
                                            onClick = {
                                                showFollowingMenu = false
                                                if (author.isFollowing) onUnfollowPublicAuthor(author) else onFollowPublicAuthor(author)
                                            },
                                        )
                                        DropdownMenuItem(
                                            text = { Text(if (isAuthorMuted) "Unmute" else "Mute") },
                                            onClick = {
                                                showFollowingMenu = false
                                                onToggleMuteHandle(author.handle, author.rootId, author.id)
                                            },
                                        )
                                        DropdownMenuItem(
                                            text = { Text("Block", color = colors.likeRose) },
                                            leadingIcon = { Icon(Icons.Outlined.Block, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                                            onClick = {
                                                showFollowingMenu = false
                                                onBlockAccount(author)
                                            },
                                        )
                                        DropdownMenuItem(
                                            text = { Text("Report…", color = colors.likeRose) },
                                            leadingIcon = { Icon(Icons.Outlined.Flag, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                                            onClick = {
                                                showFollowingMenu = false
                                                onReportAccount(author)
                                            },
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        }
    }

    if (showCreateGroupDialog) {
        CreateGroupDialog(
            friends = allFriends,
            onDismiss = { showCreateGroupDialog = false },
            onCreate = { title, desc, policy, chatEnabled, members ->
                onCreateGroup(title, desc, policy, chatEnabled, members)
                showCreateGroupDialog = false
            },
        )
    }

    activeGroupDetailId?.let { gid ->
        groups.find { it.id == gid }?.let { group ->
            val grpPosts = remember(posts, group.id) {
                posts.filter { it.groupId == group.id }
            }
            GroupDetailBottomSheet(
                group = group,
                localRootId = localRootId,
                groupPosts = grpPosts,
                friends = allFriends,
                onDismiss = { activeGroupDetailId = null },
                onOpenGroupChat = onOpenGroupChat,
                onCreateGroupPost = onCreateGroupPost,
                onCreateGroupEvent = onCreateGroupEvent,
                onInductFriend = onInductGroupMember,
                onUpdateMemberRole = onUpdateGroupMemberRole,
                onRemoveMember = onRemoveGroupMember,
                onLeaveGroup = onLeaveGroup,
                onOpenPostThread = onOpenPostThread,
            )
        }
    }

    confirmRemoveFriend?.takeIf { target -> allFriends.any { it.id == target.id } }?.let { target ->
        AlertDialog(
            onDismissRequest = { confirmRemoveFriend = null },
            containerColor = colors.elevated,
            title = { Text("Remove ${target.displayName}?", color = colors.inkPrimary) },
            text = { Text("They will be removed from your friends. Past messages, replies, and shared groups will stay visible.", color = colors.inkSecondary) },
            confirmButton = {
                TextButton(onClick = { confirmRemoveFriend = null; onRemoveFriend(target.id) }) {
                    Text("Remove", color = colors.likeRose, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = { TextButton(onClick = { confirmRemoveFriend = null }) { Text("Cancel", color = colors.inkSecondary) } },
        )
    }
}

@Composable
private fun FriendRowCard(
    friend: FriendProfile,
    isHandleMuted: Boolean,
    onClick: () -> Unit,
    onMessage: () -> Unit,
    onFollow: () -> Unit,
    onUnfollow: () -> Unit,
    onToggleMute: () -> Unit,
    onRequestRemove: () -> Unit,
    onBlock: () -> Unit = {},
    onReport: () -> Unit = {},
) {
    val colors = LocalMyceliumColors.current
    var showOverflow by remember(friend.id) { mutableStateOf(false) }
    Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).border(1.dp, colors.hairline, RoundedCornerShape(16.dp)).clickable(onClick = onClick)) {
        Row(modifier = Modifier.fillMaxWidth().padding(start = 12.dp, top = 10.dp, bottom = 10.dp, end = 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            FriendAvatar(
                friend.displayName,
                friend.avatarColorHex,
                size = 46.dp,
                showOnlineDot = friend.isOnline && friend.isFollowing,
                avatarData = friend.avatarDataUrl,
                dotBorderColor = colors.subtle,
            )
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(friend.displayName, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    HandleWithTag(
                        handle = friend.handle,
                        shortTag = friend.shortTag,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.inkSecondary,
                        suffix = if (!friend.isFollowing) " · Unfollowed" else "",
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (isHandleMuted) Text("· Muted", fontSize = 12.sp, color = colors.likeRose, maxLines = 1)
                }
                if (friend.bio.isNotBlank()) Text(friend.bio, style = MaterialTheme.typography.bodyMedium, color = colors.inkTertiary, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onMessage, modifier = Modifier.size(38.dp)) {
                    Icon(Icons.Outlined.ChatBubbleOutline, "Message ${friend.displayName}", tint = colors.brandPrimary, modifier = Modifier.size(20.dp))
                }
                Box {
                    IconButton(onClick = { showOverflow = true }, modifier = Modifier.size(36.dp)) {
                        Icon(Icons.Rounded.MoreVert, "Friend options", tint = colors.inkSecondary, modifier = Modifier.size(20.dp))
                    }
                    DropdownMenu(expanded = showOverflow, onDismissRequest = { showOverflow = false }) {
                        DropdownMenuItem(text = { Text(if (friend.isFollowing) "Unfollow" else "Follow") }, onClick = { showOverflow = false; if (friend.isFollowing) onUnfollow() else onFollow() })
                        if (friend.rootId.isNotBlank() || (friend.handle.isNotBlank() && friend.handle != "@friend")) {
                            DropdownMenuItem(text = { Text(if (isHandleMuted) "Unmute" else "Mute") }, onClick = { showOverflow = false; onToggleMute() })
                        }
                        if (friend.isFriend) {
                            DropdownMenuItem(text = { Text("Remove friend", color = colors.likeRose) }, onClick = { showOverflow = false; onRequestRemove() })
                        }
                        DropdownMenuItem(
                            text = { Text("Block", color = colors.likeRose) },
                            leadingIcon = { Icon(Icons.Outlined.Block, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                            onClick = { showOverflow = false; onBlock() },
                        )
                        DropdownMenuItem(
                            text = { Text("Report…", color = colors.likeRose) },
                            leadingIcon = { Icon(Icons.Outlined.Flag, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                            onClick = { showOverflow = false; onReport() },
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun IntroductionCard(
    intro: FriendIntroduction,
    onViewProfile: () -> Unit,
    onOpenIntroducerProfile: () -> Unit,
    onMessage: () -> Unit,
    onAccept: () -> Unit,
    onReject: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val introducer = intro.introducerDisplayName.ifBlank { intro.introducerHandle.ifBlank { "A friend" } }
    val formattedHandle = intro.otherHandle.let { h ->
        when {
            h.isBlank() -> ""
            h.startsWith("@") -> h
            else -> "@$h"
        }
    }
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.subtle,
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, colors.hairline, RoundedCornerShape(16.dp)),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(modifier = Modifier.clickable(onClick = onViewProfile)) {
                    FriendAvatar(
                        name = intro.otherDisplayName,
                        colorHex = intro.avatarColorHex,
                        size = 44.dp,
                        avatarData = intro.otherAvatarDataUrl,
                    )
                }
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = introducer,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.brandPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier
                                .weight(1f, fill = false)
                                .clip(RoundedCornerShape(4.dp))
                                .clickable(onClick = onOpenIntroducerProfile),
                        )
                        Text(
                            text = "introduced you to",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.inkSecondary,
                            maxLines = 1,
                            softWrap = false,
                        )
                    }
                    Row(
                        modifier = Modifier.clip(RoundedCornerShape(6.dp)).clickable(onClick = onViewProfile),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = intro.otherDisplayName,
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.inkPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        if (formattedHandle.isNotBlank()) {
                            HandleWithTag(
                                handle = formattedHandle,
                                shortTag = intro.shortTag,
                                style = MaterialTheme.typography.bodyMedium,
                                color = colors.inkSecondary,
                            )
                        }
                    }
                }
            }
            if (intro.note.isNotBlank()) {
                Surface(shape = RoundedCornerShape(10.dp), color = colors.canvas, modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = intro.note,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.inkSecondary,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                    )
                }
            }
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                OutlinedButton(
                    onClick = onViewProfile,
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                ) {
                    Text("Profile", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                }
                OutlinedButton(
                    onClick = onMessage,
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                ) {
                    Text("Message", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                }
                if (intro.canAccept) {
                    Button(
                        onClick = onAccept,
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                    ) {
                        Text("Add Friend", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
                if (intro.canReject) {
                    TextButton(
                        onClick = onReject,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    ) {
                        Text("Dismiss", fontSize = 13.sp, color = colors.inkSecondary, fontWeight = FontWeight.Medium)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PendingFriendInviteCard(
    invite: PendingFriendInvite,
    onAccept: () -> Unit,
    onDecline: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val primaryName = invite.displayName.ifBlank { invite.handle.ifBlank { "Friend" } }
    val formattedHandle = invite.handle.trim().let { h ->
        when {
            h.isBlank() -> ""
            h.startsWith("@") -> h
            else -> "@$h"
        }
    }
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.subtle,
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, colors.hairline, RoundedCornerShape(16.dp)),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                FriendAvatar(
                    name = primaryName,
                    colorHex = invite.avatarColorHex,
                    size = 44.dp,
                    avatarData = invite.avatarDataUrl,
                )
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = primaryName,
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.inkPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (formattedHandle.isNotBlank() && !formattedHandle.equals(primaryName, ignoreCase = true)) {
                            HandleWithTag(
                                handle = formattedHandle,
                                shortTag = invite.shortTag,
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.inkSecondary,
                                modifier = Modifier.weight(1f, fill = false),
                            )
                        }
                        Text(
                            text = if (invite.isInbound) "Wants to connect" else "Request sent",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (invite.isInbound) colors.brandPrimary else colors.inkTertiary,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (invite.isInbound) {
                    Button(
                        onClick = onAccept,
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
                    ) {
                        Text("Accept", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                    OutlinedButton(
                        onClick = onDecline,
                        shape = RoundedCornerShape(999.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                    ) {
                        Text("Decline", fontSize = 13.sp, color = colors.inkSecondary, fontWeight = FontWeight.SemiBold)
                    }
                } else {
                    OutlinedButton(
                        onClick = onDecline,
                        shape = RoundedCornerShape(999.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                    ) {
                        Text("Cancel", fontSize = 13.sp, color = colors.inkSecondary, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PendingGroupInductionCard(
    induction: PendingGroupInduction,
    onAccept: () -> Unit,
    onDecline: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val inductorLabel = induction.inductorDisplayName.ifBlank { induction.inductorHandle.ifBlank { "A friend" } }
    val candidateLabel = induction.candidateDisplayName.ifBlank { induction.candidateHandle.ifBlank { "Friend" } }
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.subtle,
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, colors.brandPrimary.copy(alpha = 0.25f), RoundedCornerShape(16.dp)),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(42.dp)) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(Icons.Outlined.Group, null, tint = colors.brandPrimary, modifier = Modifier.size(20.dp))
                    }
                }
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = induction.groupTitle,
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.inkPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = if (induction.isInbound) {
                            "Invited by $inductorLabel"
                        } else {
                            "Invited $candidateLabel · Pending"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.inkSecondary,
                    )
                }
            }
            if (induction.groupDescription.isNotBlank()) {
                Text(
                    text = induction.groupDescription,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.inkTertiary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (induction.note.isNotBlank()) {
                Surface(shape = RoundedCornerShape(10.dp), color = colors.canvas, modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = induction.note,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.inkSecondary,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    )
                }
            }
            if (induction.isInbound) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Button(
                        onClick = onAccept,
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
                    ) {
                        Text("Accept", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                    OutlinedButton(
                        onClick = onDecline,
                        shape = RoundedCornerShape(999.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                    ) {
                        Text("Decline", fontSize = 13.sp, color = colors.inkSecondary, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun IntroduceFriendsSheet(
    friends: List<FriendProfile>,
    initialFriendAId: String?,
    onDismiss: () -> Unit,
    onSubmit: (friendAId: String, friendBId: String, note: String) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val sortedFriends = remember(friends) { friends.filter { it.isFriend }.sortedBy { it.displayName.lowercase() } }
    var friendAId by remember(initialFriendAId, sortedFriends) {
        mutableStateOf(
            initialFriendAId?.takeIf { id -> sortedFriends.any { it.id == id } }
                ?: sortedFriends.firstOrNull()?.id.orEmpty(),
        )
    }
    var friendBId by remember(initialFriendAId, sortedFriends) {
        mutableStateOf(sortedFriends.firstOrNull { it.id != friendAId }?.id.orEmpty())
    }
    var noteDraft by remember { mutableStateOf("") }

    val selectedA = sortedFriends.find { it.id == friendAId }
    val selectedB = sortedFriends.find { it.id == friendBId }
    val canSubmit = friendAId.isNotBlank() && friendBId.isNotBlank() && friendAId != friendBId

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
            Text("Introduce Two Friends", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
            Text(
                text = "Help two friends connect directly with a personal note.",
                style = MaterialTheme.typography.bodyMedium,
                color = colors.inkSecondary,
            )

            FriendPickerField(
                label = "First friend",
                selected = selectedA,
                candidates = sortedFriends,
                onSelect = { chosen ->
                    val prevA = friendAId
                    friendAId = chosen.id
                    if (friendBId == chosen.id) {
                        friendBId = prevA.takeIf { it.isNotBlank() && it != chosen.id }
                            ?: sortedFriends.firstOrNull { it.id != chosen.id }?.id.orEmpty()
                    }
                },
            )

            FriendPickerField(
                label = "Second friend",
                selected = selectedB,
                candidates = sortedFriends,
                onSelect = { chosen ->
                    val prevB = friendBId
                    friendBId = chosen.id
                    if (friendAId == chosen.id) {
                        friendAId = prevB.takeIf { it.isNotBlank() && it != chosen.id }
                            ?: sortedFriends.firstOrNull { it.id != chosen.id }?.id.orEmpty()
                    }
                },
            )

            OutlinedTextField(
                value = noteDraft,
                onValueChange = { if (it.length <= 240) noteDraft = it },
                label = { Text("Note (optional)") },
                placeholder = { Text("Add a short note for both friends...", color = colors.inkTertiary) },
                maxLines = 3,
                modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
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

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TextButton(onClick = onDismiss) {
                    Text("Cancel", color = colors.inkSecondary)
                }
                Spacer(Modifier.size(8.dp))
                Button(
                    onClick = {
                        if (canSubmit) {
                            onSubmit(friendAId, friendBId, noteDraft.trim())
                            onDismiss()
                        }
                    },
                    enabled = canSubmit,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                ) {
                    Text("Send Introduction", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
private fun FriendPickerField(
    label: String,
    selected: FriendProfile?,
    candidates: List<FriendProfile>,
    onSelect: (FriendProfile) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    var expanded by remember { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(label, style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
        Box(modifier = Modifier.fillMaxWidth()) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = colors.subtle,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .border(1.dp, colors.hairline, RoundedCornerShape(14.dp))
                    .clickable(enabled = candidates.isNotEmpty()) { expanded = true },
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (selected != null) {
                        FriendAvatar(selected.displayName, selected.avatarColorHex, size = 34.dp, avatarData = selected.avatarDataUrl)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(selected.displayName, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            HandleWithTag(
                                handle = selected.handle,
                                shortTag = selected.shortTag,
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.inkSecondary,
                            )
                        }
                    } else {
                        Text("Select a friend", style = MaterialTheme.typography.bodyMedium, color = colors.inkTertiary, modifier = Modifier.weight(1f))
                    }
                    Icon(Icons.Rounded.ExpandMore, "Choose $label", tint = colors.inkSecondary)
                }
            }
            DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                candidates.forEach { friend ->
                    DropdownMenuItem(
                        text = {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                FriendAvatar(friend.displayName, friend.avatarColorHex, size = 28.dp, avatarData = friend.avatarDataUrl)
                                Column {
                                    Text(friend.displayName, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = colors.inkPrimary)
                                    HandleWithTag(
                                        handle = friend.handle,
                                        shortTag = friend.shortTag,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.inkSecondary,
                                    )
                                }
                            }
                        },
                        onClick = {
                            expanded = false
                            onSelect(friend)
                        },
                    )
                }
            }
        }
    }
}

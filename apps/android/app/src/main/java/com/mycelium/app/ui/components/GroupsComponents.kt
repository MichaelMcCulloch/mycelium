package com.mycelium.app.ui.components

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ExitToApp
import androidx.compose.material.icons.outlined.ChatBubbleOutline
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Event
import androidx.compose.material.icons.outlined.Group
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Create
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.PersonAdd
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import com.mycelium.app.model.FeedPost
import com.mycelium.app.model.FriendProfile
import com.mycelium.app.model.GroupMemberItem
import com.mycelium.app.model.GroupSummary
import com.mycelium.app.model.formatGroupRoleLabel
import com.mycelium.app.ui.theme.LocalMyceliumColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CreateGroupDialog(
    friends: List<FriendProfile>,
    onDismiss: () -> Unit,
    onCreate: (
        title: String,
        description: String,
        joinPolicyKind: String,
        chatEnabled: Boolean,
        memberRootIds: List<String>,
    ) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    var title by remember { mutableStateOf("") }
    var description by remember { mutableStateOf("") }
    var joinPolicy by remember { mutableStateOf("steward_invite_only") }
    var chatEnabled by remember { mutableStateOf(true) }
    var selectedFriendRoots by remember { mutableStateOf<Set<String>>(emptySet()) }
    val eligibleFriends = remember(friends) {
        friends.filter { it.isFriend }.sortedBy { it.displayName.lowercase() }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(decorFitsSystemWindows = false),
        modifier = Modifier.statusBarsPadding().navigationBarsPadding().imePadding(),
        containerColor = colors.elevated,
        title = { Text("Create Group", color = colors.inkPrimary) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OutlinedTextField(
                    value = title,
                    onValueChange = { if (it.length <= 80) title = it },
                    label = { Text("Group name") },
                    placeholder = { Text("Neighborhood Garden") },
                    singleLine = true,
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
                OutlinedTextField(
                    value = description,
                    onValueChange = { if (it.length <= 320) description = it },
                    label = { Text("Description (optional)") },
                    placeholder = { Text("What is this group about?") },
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
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Who can invite members", style = MaterialTheme.typography.labelMedium, color = colors.inkSecondary)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(
                            "steward_invite_only" to "Admin invite only",
                            "member_vouched" to "Members can invite",
                            "local_proximity_open" to "Nearby open",
                        ).forEach { (kind, label) ->
                            FilterChip(
                                selected = joinPolicy == kind,
                                onClick = { joinPolicy = kind },
                                label = { Text(label, fontSize = 12.sp) },
                                shape = RoundedCornerShape(999.dp),
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = colors.brandTint,
                                    selectedLabelColor = colors.brandPrimary,
                                    containerColor = colors.subtle,
                                    labelColor = colors.inkSecondary,
                                ),
                            )
                        }
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .clickable { chatEnabled = !chatEnabled }
                        .padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Enable group chat", style = MaterialTheme.typography.bodyMedium, color = colors.inkPrimary)
                    Switch(
                        checked = chatEnabled,
                        onCheckedChange = { chatEnabled = it },
                        colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = colors.brandPrimary),
                    )
                }
                if (eligibleFriends.isNotEmpty()) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = if (selectedFriendRoots.isEmpty()) "Add friends (optional)" else "Add friends (${selectedFriendRoots.size})",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.inkSecondary,
                        )
                        Column(
                            modifier = Modifier.fillMaxWidth().heightIn(max = 180.dp).verticalScroll(rememberScrollState()),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            eligibleFriends.forEach { friend ->
                                val key = friend.rootId.ifBlank { friend.id }
                                val selected = key in selectedFriendRoots
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = if (selected) colors.brandTint else colors.subtle,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(12.dp))
                                        .border(1.dp, if (selected) colors.brandPrimary else colors.hairline, RoundedCornerShape(12.dp))
                                        .clickable {
                                            selectedFriendRoots = if (selected) selectedFriendRoots - key else selectedFriendRoots + key
                                        },
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        FriendAvatar(friend.displayName, friend.avatarColorHex, size = 28.dp, avatarData = friend.avatarDataUrl)
                                        Text(friend.displayName, style = MaterialTheme.typography.bodyMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                                        Checkbox(
                                            checked = selected,
                                            onCheckedChange = {
                                                selectedFriendRoots = if (selected) selectedFriendRoots - key else selectedFriendRoots + key
                                            },
                                            colors = CheckboxDefaults.colors(checkedColor = colors.brandPrimary, uncheckedColor = colors.inkSecondary, checkmarkColor = Color.White),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    onCreate(title.trim(), description.trim(), joinPolicy, chatEnabled, selectedFriendRoots.toList())
                },
                enabled = title.isNotBlank(),
            ) {
                Text("Create", color = if (title.isNotBlank()) colors.brandPrimary else colors.inkTertiary, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = colors.inkSecondary)
            }
        },
    )
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun GroupDetailBottomSheet(
    group: GroupSummary,
    localRootId: String,
    groupPosts: List<FeedPost>,
    friends: List<FriendProfile>,
    onDismiss: () -> Unit,
    onOpenGroupChat: (GroupSummary) -> Unit,
    onCreateGroupPost: (GroupSummary) -> Unit,
    onCreateGroupEvent: (GroupSummary) -> Unit,
    onInductFriend: (groupId: String, memberRootId: String) -> Unit,
    onUpdateMemberRole: (groupId: String, memberRootId: String, role: String) -> Unit = { _, _, _ -> },
    onRemoveMember: (groupId: String, memberRootId: String, evictSubtree: Boolean) -> Unit,
    onLeaveGroup: (String) -> Unit,
    onOpenPostThread: (FeedPost) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var showInductPicker by remember(group.id) { mutableStateOf(false) }
    var confirmLeave by remember(group.id) { mutableStateOf(false) }
    var pendingRemoveMember by remember(group.id) { mutableStateOf<Pair<GroupMemberItem, Boolean>?>(null) }

    val existingMemberRoots = remember(group.members) {
        group.members.mapTo(HashSet()) { it.rootId.lowercase() }
    }
    val eligibleFriends = remember(friends, existingMemberRoots) {
        friends.filter { f ->
            f.isFriend && f.rootId.ifBlank { f.id }.lowercase() !in existingMemberRoots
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
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(48.dp)) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(Icons.Outlined.Group, null, tint = colors.brandPrimary, modifier = Modifier.size(24.dp))
                    }
                }
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(group.title, style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
                    Text(
                        text = "${group.memberCount} ${if (group.memberCount == 1) "member" else "members"} · ${group.joinPolicy.label}",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.inkSecondary,
                    )
                }
            }
            if (group.description.isNotBlank()) {
                Text(group.description, style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary)
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (group.chatEnabled) {
                    Button(
                        onClick = { onDismiss(); onOpenGroupChat(group) },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                    ) {
                        Icon(Icons.Outlined.ChatBubbleOutline, null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Open Group Chat", fontWeight = FontWeight.SemiBold)
                    }
                }
                OutlinedButton(
                    onClick = { onDismiss(); onCreateGroupPost(group) },
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                ) {
                    Icon(Icons.Rounded.Create, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Post to Group", fontWeight = FontWeight.SemiBold)
                }
                OutlinedButton(
                    onClick = { onDismiss(); onCreateGroupEvent(group) },
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                ) {
                    Icon(Icons.Outlined.Event, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Create Group Event", fontWeight = FontWeight.SemiBold)
                }
                if (group.canInvite && eligibleFriends.isNotEmpty()) {
                    OutlinedButton(
                        onClick = { showInductPicker = !showInductPicker },
                        shape = RoundedCornerShape(999.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                    ) {
                        Icon(Icons.Rounded.PersonAdd, null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Invite Friend", fontWeight = FontWeight.SemiBold)
                    }
                }
            }

            if (showInductPicker && eligibleFriends.isNotEmpty()) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.subtle,
                    modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Invite a friend to ${group.title}", style = MaterialTheme.typography.labelLarge, color = colors.inkPrimary)
                        eligibleFriends.forEach { f ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .clickable {
                                        onInductFriend(group.id, f.rootId.ifBlank { f.id })
                                        showInductPicker = false
                                    }
                                    .padding(vertical = 6.dp, horizontal = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                FriendAvatar(f.displayName, f.avatarColorHex, size = 30.dp, avatarData = f.avatarDataUrl)
                                Text(f.displayName, style = MaterialTheme.typography.bodyMedium, color = colors.inkPrimary, modifier = Modifier.weight(1f))
                                Icon(Icons.Rounded.Add, "Invite", tint = colors.brandPrimary, modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }
            }

            HorizontalDivider(thickness = 1.dp, color = colors.hairline)

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Group Feed", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
                if (groupPosts.isEmpty()) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = colors.subtle,
                        modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
                    ) {
                        Text(
                            text = "No group posts yet. Share an update with the group!",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.inkSecondary,
                            modifier = Modifier.padding(14.dp),
                        )
                    }
                } else {
                    groupPosts.take(5).forEach { post ->
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = colors.subtle,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .border(1.dp, colors.hairline, RoundedCornerShape(14.dp))
                                .clickable { onDismiss(); onOpenPostThread(post) },
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(post.effectiveAuthorName, style = MaterialTheme.typography.labelLarge, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text(dynamicRelativeTimestamp(post.timestamp, post.timestampUnixS), style = MaterialTheme.typography.labelSmall, color = colors.inkTertiary)
                                }
                                Text(
                                    text = post.effectiveBody.ifBlank { "Shared media" },
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = colors.inkPrimary,
                                    maxLines = 3,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }

            HorizontalDivider(thickness = 1.dp, color = colors.hairline)

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Members (${group.members.size})", style = MaterialTheme.typography.labelLarge, color = colors.inkSecondary)
                group.members.forEach { member ->
                    val isMe = member.rootId.equals(localRootId, ignoreCase = true)
                    val isFounder = member.role == "founder"
                    var showMenu by remember(member.rootId) { mutableStateOf(false) }
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = colors.subtle,
                        modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(12.dp)),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        text = if (isMe) "${member.displayName} (You)" else member.displayName,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        color = colors.inkPrimary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Surface(shape = RoundedCornerShape(999.dp), color = colors.brandTint) {
                                        Text(
                                            text = formatGroupRoleLabel(member.role),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = colors.brandPrimary,
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                                        )
                                    }
                                }
                                val inviterName = member.vouchedByRootId.takeIf { it.isNotBlank() && !it.equals(member.rootId, ignoreCase = true) }?.let { invRoot ->
                                    group.members.firstOrNull { it.rootId.equals(invRoot, ignoreCase = true) }?.displayName?.takeIf { it.isNotBlank() }
                                }
                                val secondaryLine = listOfNotNull(
                                    member.handle.takeIf { it.isNotBlank() },
                                    inviterName?.let { "Invited by $it" },
                                ).joinToString(" · ")
                                if (secondaryLine.isNotBlank()) {
                                    Text(secondaryLine, style = MaterialTheme.typography.labelSmall, color = colors.inkSecondary)
                                }
                            }
                            if (group.canManageMembers && !isFounder && !isMe) {
                                Box {
                                    IconButton(onClick = { showMenu = true }, modifier = Modifier.size(32.dp)) {
                                        Icon(Icons.Rounded.MoreVert, "Member options", tint = colors.inkSecondary, modifier = Modifier.size(18.dp))
                                    }
                                    DropdownMenu(expanded = showMenu, onDismissRequest = { showMenu = false }) {
                                        if (group.myRole == "founder") {
                                            val isSteward = member.role.equals("steward", ignoreCase = true)
                                            DropdownMenuItem(
                                                text = { Text(if (isSteward) "Make Member" else "Make Admin") },
                                                onClick = {
                                                    showMenu = false
                                                    onUpdateMemberRole(group.id, member.rootId, if (isSteward) "member" else "steward")
                                                },
                                            )
                                        }
                                        DropdownMenuItem(
                                            text = { Text("Remove member", color = colors.likeRose) },
                                            leadingIcon = { Icon(Icons.Outlined.Delete, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                                            onClick = {
                                                showMenu = false
                                                pendingRemoveMember = member to false
                                            },
                                        )
                                        DropdownMenuItem(
                                            text = { Text("Remove & invited guests", color = colors.likeRose) },
                                            leadingIcon = { Icon(Icons.Outlined.Delete, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                                            onClick = {
                                                showMenu = false
                                                pendingRemoveMember = member to true
                                            },
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (group.myRole != "founder") {
                OutlinedButton(
                    onClick = { confirmLeave = true },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(1.dp, colors.likeRose.copy(alpha = 0.45f)),
                ) {
                    Icon(Icons.AutoMirrored.Rounded.ExitToApp, null, tint = colors.likeRose, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Leave Group", color = colors.likeRose, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }

    pendingRemoveMember?.let { (member, evictSubtree) ->
        AlertDialog(
            onDismissRequest = { pendingRemoveMember = null },
            containerColor = colors.elevated,
            title = { Text(if (evictSubtree) "Remove ${member.displayName} & invited guests?" else "Remove ${member.displayName}?", color = colors.inkPrimary) },
            text = {
                Text(
                    text = if (evictSubtree) {
                        "${member.displayName} and everyone they invited to this group will lose access."
                    } else {
                        "${member.displayName} will lose access to this group."
                    },
                    color = colors.inkSecondary,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    pendingRemoveMember = null
                    onRemoveMember(group.id, member.rootId, evictSubtree)
                }) {
                    Text("Remove", color = colors.likeRose, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingRemoveMember = null }) {
                    Text("Cancel", color = colors.inkSecondary)
                }
            },
        )
    }

    if (confirmLeave) {
        AlertDialog(
            onDismissRequest = { confirmLeave = false },
            containerColor = colors.elevated,
            title = { Text("Leave ${group.title}?", color = colors.inkPrimary) },
            text = { Text("You will stop receiving posts and messages from this group.", color = colors.inkSecondary) },
            confirmButton = {
                TextButton(onClick = {
                    confirmLeave = false
                    onDismiss()
                    onLeaveGroup(group.id)
                }) {
                    Text("Leave", color = colors.likeRose, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmLeave = false }) {
                    Text("Cancel", color = colors.inkSecondary)
                }
            },
        )
    }
}

package com.mycelium.app.ui.screens

import android.net.Uri
import android.text.format.DateFormat
import android.view.HapticFeedbackConstants
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.InsertDriveFile
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.rounded.Reply
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.automirrored.rounded.VolumeOff
import androidx.compose.material.icons.automirrored.rounded.VolumeUp
import androidx.compose.material.icons.outlined.Archive
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.ChatBubbleOutline
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Event
import androidx.compose.material.icons.outlined.Flag
import androidx.compose.material.icons.outlined.Group
import androidx.compose.material.icons.outlined.Unarchive
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AttachFile
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.MoreHoriz
import androidx.compose.material.icons.rounded.PermMedia
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Videocam
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.zIndex
import kotlin.math.abs
import kotlin.math.roundToInt
import com.mycelium.app.model.ChatMessage
import com.mycelium.app.model.ConversationParticipant
import com.mycelium.app.model.ConversationSummary
import com.mycelium.app.model.DEFAULT_QUICK_REACTIONS
import com.mycelium.app.model.EmojiCategoryDto
import com.mycelium.app.model.EmojiPreferences
import com.mycelium.app.model.FailedChatDraft
import com.mycelium.app.model.FriendProfile
import com.mycelium.app.model.GatheringEvent
import com.mycelium.app.model.MessageRecipientReceipt
import com.mycelium.app.model.canonicalHandleKey
import com.mycelium.app.ui.components.ConfirmDeleteDialog
import com.mycelium.app.ui.components.DmRestrictionSafetyBanner
import com.mycelium.app.ui.components.FriendAvatar
import com.mycelium.app.ui.components.HandleWithTag
import com.mycelium.app.ui.components.MentionAutocompleteBar
import com.mycelium.app.ui.components.MentionCandidate
import com.mycelium.app.ui.components.MentionRichText
import com.mycelium.app.ui.components.SharedPostChatCard
import com.mycelium.app.ui.components.SyncModalSheetSystemBars
import com.mycelium.app.ui.components.dynamicRelativeTimestamp
import com.mycelium.app.ui.components.formatLocalChatTime
import com.mycelium.app.ui.components.keepAboveKeyboard
import com.mycelium.app.ui.theme.LocalMyceliumColors
import com.mycelium.app.ui.util.AttachmentMediaView
import com.mycelium.app.ui.util.formatByteSize
import com.mycelium.app.ui.util.rememberUriAttachmentPreview
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch

internal sealed interface ComposerMode {
    val conversationId: String
    val draftText: String

    data class Composing(
        override val conversationId: String,
        override val draftText: String = "",
        val pendingAttachmentUri: Uri? = null,
    ) : ComposerMode

    data class Editing(
        override val conversationId: String,
        val targetMessage: ChatMessage,
        override val draftText: String,
    ) : ComposerMode
}

internal fun resolveComposerModeForConversation(
    current: ComposerMode?,
    activeConversationId: String,
): ComposerMode {
    if (current == null || current.conversationId != activeConversationId) {
        return ComposerMode.Composing(conversationId = activeConversationId)
    }
    if (current is ComposerMode.Editing && current.targetMessage.channel != activeConversationId) {
        return ComposerMode.Composing(conversationId = activeConversationId)
    }
    return current
}

internal fun applyFailedDraftForConversation(
    current: ComposerMode,
    activeConversationId: String,
    failedDraft: FailedChatDraft?,
    parseUri: (String) -> Uri? = { runCatching { Uri.parse(it) }.getOrNull() },
): Pair<ComposerMode, Boolean> {
    if (failedDraft == null || failedDraft.conversationId != activeConversationId) {
        return current to false
    }
    if (current is ComposerMode.Editing) {
        return current to false
    }
    val composing = current as? ComposerMode.Composing
        ?: ComposerMode.Composing(conversationId = activeConversationId)
    // Only restore into the composer if the user has not already started typing a new draft.
    if (composing.draftText.isNotBlank() || composing.pendingAttachmentUri != null) {
        return composing to true
    }
    val restoredUri = failedDraft.mediaUriString?.takeIf { it.isNotBlank() }?.let(parseUri)
    return ComposerMode.Composing(
        conversationId = activeConversationId,
        draftText = failedDraft.body,
        pendingAttachmentUri = restoredUri,
    ) to true
}

@Composable
fun MessagesScreen(
    conversations: List<ConversationSummary>,
    archivedConversations: List<ConversationSummary> = emptyList(),
    draftConversation: ConversationSummary?,
    activeThreadId: String?,
    messages: List<ChatMessage>,
    profiles: List<FriendProfile>,
    events: List<GatheringEvent> = emptyList(),
    mutedHandles: List<String> = emptyList(),
    mutedRootIds: List<String> = emptyList(),
    replyingTo: ChatMessage?,
    failedChatDraftsByChannel: Map<String, FailedChatDraft> = emptyMap(),
    onConsumeFailedDraft: (String) -> Unit = {},
    mentionCandidates: List<MentionCandidate> = emptyList(),
    emojiPreferences: EmojiPreferences = EmojiPreferences(),
    emojiCatalog: List<EmojiCategoryDto> = emptyList(),
    onEnsureEmojiCatalogLoaded: () -> Unit = {},
    onQueryEmojiCatalog: suspend (String) -> List<EmojiCategoryDto>? = { null },
    onOpenThread: (String) -> Unit,
    onCloseThread: () -> Unit,
    onTogglePin: (String) -> Unit,
    onToggleArchive: (String) -> Unit = {},
    onDeleteConversation: (String) -> Unit = {},
    onCreateConversation: (friends: List<FriendProfile>, groupTitle: String?) -> Unit,
    onSetReplyTo: (ChatMessage?) -> Unit,
    onSendMessage: (String, Uri?) -> Unit,
    onEditMessage: (conversationId: String, messageId: String, newBody: String) -> Unit = { _, _, _ -> },
    onDeleteMessage: (conversationId: String, messageId: String) -> Unit = { _, _ -> },
    onReactMessage: (messageId: String, emoji: String) -> Unit,
    onOpenQr: () -> Unit,
    onOpenEvent: (eventId: String) -> Unit,
    onOpenSharedPost: (postId: String) -> Unit = {},
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit = { _, _, _, _, _ -> },
    onOpenMedia: (String) -> Unit = {},
    onToggleMutePartner: (ConversationSummary) -> Unit = {},
    onBlockPartner: (ConversationSummary) -> Unit = {},
    onReportPartner: (ConversationSummary) -> Unit = {},
    onReportMessage: (ChatMessage) -> Unit = {},
    onVisibleMessagesChanged: (conversationId: String, visibleUpToTimestampMs: Long?) -> Unit = { _, _ -> },
    backLabel: String = "Back",
    modalDismissEpoch: Long = 0L,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    val composerByConversation = remember { mutableStateMapOf<String, ComposerMode>() }
    val currentConvKey = activeThreadId.orEmpty()
    val composerMode = resolveComposerModeForConversation(
        current = composerByConversation[currentConvKey],
        activeConversationId = currentConvKey,
    )
    fun updateComposerFor(convId: String, next: ComposerMode) {
        if (convId.isBlank()) return
        if (next is ComposerMode.Composing && next.draftText.isEmpty() && next.pendingAttachmentUri == null) {
            composerByConversation.remove(convId)
        } else {
            composerByConversation[convId] = next
        }
    }
    var showAttachmentMenu by remember(activeThreadId) { mutableStateOf(false) }
    var deletingMessage by remember(activeThreadId) { mutableStateOf<ChatMessage?>(null) }
    var deliveryInfoMessageId by remember(activeThreadId) { mutableStateOf<String?>(null) }
    var deletingConversation by remember { mutableStateOf<ConversationSummary?>(null) }
    var activeReactionTargetId by remember(activeThreadId) { mutableStateOf<String?>(null) }
    var fullPickerTargetMessageId by remember(activeThreadId) { mutableStateOf<String?>(null) }
    var showNewChatSheet by remember { mutableStateOf(false) }
    var archivedExpanded by remember { mutableStateOf(false) }
    var channelFilter by remember { mutableStateOf("all") }
    val deliveryInfoMessage = remember(deliveryInfoMessageId, messages) {
        deliveryInfoMessageId?.let { id -> messages.find { it.id == id && !it.isDeleted } }
    }
    BackHandler(enabled = deliveryInfoMessage != null) {
        deliveryInfoMessageId = null
    }
    // Clear any transient Editing mode on previous conversations whenever activeThreadId changes.
    LaunchedEffect(currentConvKey) {
        val staleEditingKeys = composerByConversation.entries
            .filter { (convId, mode) -> convId != currentConvKey && mode is ComposerMode.Editing }
            .map { it.key }
        staleEditingKeys.forEach(composerByConversation::remove)
    }
    val pendingFailedDraft = if (currentConvKey.isNotEmpty()) failedChatDraftsByChannel[currentConvKey] else null
    LaunchedEffect(currentConvKey, pendingFailedDraft?.seq) {
        if (currentConvKey.isNotEmpty() && pendingFailedDraft != null) {
            val curMode = resolveComposerModeForConversation(composerByConversation[currentConvKey], currentConvKey)
            val (nextMode, consumed) = applyFailedDraftForConversation(curMode, currentConvKey, pendingFailedDraft)
            if (consumed) {
                updateComposerFor(currentConvKey, nextMode)
                onConsumeFailedDraft(currentConvKey)
            }
        }
    }
    LaunchedEffect(modalDismissEpoch) {
        if (modalDismissEpoch > 0L) {
            showAttachmentMenu = false
            val editKeys = composerByConversation.entries
                .filter { it.value is ComposerMode.Editing }
                .map { it.key }
            editKeys.forEach(composerByConversation::remove)
            deletingMessage = null
            deliveryInfoMessageId = null
            deletingConversation = null
            activeReactionTargetId = null
            fullPickerTargetMessageId = null
            showNewChatSheet = false
        }
    }

    val latestConvKey by rememberUpdatedState(currentConvKey)
    val visualMediaPicker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        val targetConv = latestConvKey
        if (uri != null && targetConv.isNotEmpty()) {
            val cur = resolveComposerModeForConversation(composerByConversation[targetConv], targetConv)
            if (cur is ComposerMode.Composing) {
                updateComposerFor(targetConv, cur.copy(pendingAttachmentUri = uri))
            }
        }
    }
    val documentPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val targetConv = latestConvKey
        if (uri != null && targetConv.isNotEmpty()) {
            val cur = resolveComposerModeForConversation(composerByConversation[targetConv], targetConv)
            if (cur is ComposerMode.Composing) {
                updateComposerFor(targetConv, cur.copy(pendingAttachmentUri = uri))
            }
        }
    }

    LaunchedEffect(replyingTo, currentConvKey) {
        if (replyingTo != null && currentConvKey.isNotEmpty() && replyingTo.channel == currentConvKey) {
            val cur = composerByConversation[currentConvKey]
            if (cur is ComposerMode.Editing) {
                composerByConversation.remove(currentConvKey)
            }
        }
    }

    val followingFriends = remember(profiles) { profiles.filter { it.isFriend && it.isFollowing && !it.isBlocked } }
    val hasFriends = followingFriends.isNotEmpty()
    val allConversations = remember(conversations, archivedConversations) { conversations + archivedConversations }
    val filteredConversations = remember(conversations, channelFilter) {
        if (channelFilter == "all") conversations
        else conversations.filter { it.channelKind.equals(channelFilter, ignoreCase = true) }
    }
    val filteredArchived = remember(archivedConversations, channelFilter) {
        if (channelFilter == "all") archivedConversations
        else archivedConversations.filter { it.channelKind.equals(channelFilter, ignoreCase = true) }
    }
    val activeConversation = activeThreadId?.let { tid ->
        allConversations.find { it.id == tid } ?: draftConversation?.takeIf { it.id == tid }
    }

    if (activeThreadId != null && activeConversation == null) {
        Column(modifier = modifier.fillMaxSize().background(colors.canvas)) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                IconButton(onClick = onCloseThread) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, backLabel, tint = colors.inkPrimary)
                }
                Text(
                    text = "Conversation",
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.inkPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            HorizontalDivider(thickness = 1.dp, color = colors.hairline)
            Box(
                modifier = Modifier.weight(1f).fillMaxWidth().padding(24.dp),
                contentAlignment = Alignment.Center,
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    CircularProgressIndicator(color = colors.brandPrimary)
                    Text(
                        text = "Loading conversation…",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.inkSecondary,
                        textAlign = TextAlign.Center,
                    )
                }
            }
        }
    } else if (activeConversation == null) {
        Column(modifier = modifier.fillMaxSize().background(colors.canvas)) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(start = 12.dp, end = 16.dp, top = 8.dp, bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                LazyRow(
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    items(
                        listOf(
                            "all" to "All",
                            "dm" to "DMs",
                            "group" to "Groups",
                            "event" to "Events",
                        ),
                        key = { it.first },
                    ) { (key, label) ->
                        val selected = channelFilter == key
                        FilterChip(
                            selected = selected,
                            onClick = { channelFilter = key },
                            label = { Text(label, maxLines = 1, softWrap = false) },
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
                Button(
                    onClick = { if (hasFriends) showNewChatSheet = true else onOpenQr() },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                    contentPadding = PaddingValues(12.dp, 8.dp),
                ) {
                    Icon(Icons.Rounded.Add, null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.size(4.dp))
                    Text(if (hasFriends) "New Message" else "Add Friend", fontWeight = FontWeight.SemiBold, maxLines = 1, softWrap = false)
                }
            }
            HorizontalDivider(thickness = 1.dp, color = colors.hairline)

            LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 96.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (filteredConversations.isEmpty() && filteredArchived.isEmpty()) {
                    item(key = "empty-inbox") {
                        Surface(shape = RoundedCornerShape(22.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp).border(1.dp, colors.hairline, RoundedCornerShape(22.dp))) {
                            Column(modifier = Modifier.fillMaxWidth().padding(24.dp, 28.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(54.dp)) {
                                    Box(contentAlignment = Alignment.Center) { Icon(Icons.Outlined.ChatBubbleOutline, null, tint = colors.brandPrimary, modifier = Modifier.size(26.dp)) }
                                }
                                Text(
                                    text = if (channelFilter == "all") "No messages yet" else "No matching conversations",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = colors.inkPrimary,
                                    textAlign = TextAlign.Center,
                                )
                                Button(
                                    onClick = { if (hasFriends) showNewChatSheet = true else onOpenQr() },
                                    shape = RoundedCornerShape(999.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                                    modifier = Modifier.padding(top = 4.dp),
                                ) {
                                    Icon(if (hasFriends) Icons.Rounded.Add else Icons.Rounded.QrCode2, null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(if (hasFriends) "New Message" else "Add a Friend", fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }
                } else {
                    if (filteredConversations.isEmpty()) {
                        item(key = "no-active-convs") {
                            Text(
                                text = "All conversations are archived.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = colors.inkSecondary,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp),
                            )
                        }
                    } else {
                        items(filteredConversations, key = { it.id }) { conv ->
                            ConversationInboxRow(
                                conv = conv,
                                onClick = { onOpenThread(conv.id) },
                                onAvatarClick = if (conv.kind == "dm") {
                                    { onOpenUserProfile(conv.partnerPeerId, conv.partnerHandle, conv.title, conv.avatarDataUrl, conv.partnerRootId) }
                                } else null,
                                onTogglePin = { onTogglePin(conv.id) },
                                onToggleArchive = { onToggleArchive(conv.id) },
                                onRequestDelete = { deletingConversation = conv },
                            )
                        }
                    }
                    if (filteredArchived.isNotEmpty()) {
                        item(key = "archived-header") {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 8.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable { archivedExpanded = !archivedExpanded }
                                    .padding(horizontal = 4.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Icon(Icons.Outlined.Archive, null, tint = colors.inkSecondary, modifier = Modifier.size(18.dp))
                                    Text(
                                        text = "Archived (${filteredArchived.size})",
                                        style = MaterialTheme.typography.labelLarge,
                                        color = colors.inkSecondary,
                                    )
                                }
                                Icon(
                                    imageVector = if (archivedExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                    contentDescription = if (archivedExpanded) "Collapse archived" else "Expand archived",
                                    tint = colors.inkSecondary,
                                    modifier = Modifier.size(20.dp),
                                )
                            }
                        }
                        if (archivedExpanded) {
                            items(filteredArchived, key = { "arch-${it.id}" }) { conv ->
                                ConversationInboxRow(
                                    conv = conv,
                                    onClick = { onOpenThread(conv.id) },
                                    onAvatarClick = if (conv.kind == "dm") {
                                        { onOpenUserProfile(conv.partnerPeerId, conv.partnerHandle, conv.title, conv.avatarDataUrl, conv.partnerRootId) }
                                    } else null,
                                    onTogglePin = { onTogglePin(conv.id) },
                                    onToggleArchive = { onToggleArchive(conv.id) },
                                    onRequestDelete = { deletingConversation = conv },
                                )
                            }
                        }
                    }
                }
            }
        }
    } else {
        val channelMessages = remember(messages, activeConversation.id) { messages.filter { it.channel == activeConversation.id } }
        val messageById = remember(channelMessages) { channelMessages.associateBy { it.id } }
        val threadListState = key(activeConversation.id) { rememberLazyListState() }
        val coroutineScope = rememberCoroutineScope()
        val latestMessages by rememberUpdatedState(channelMessages)
        val isEventChat = activeConversation.channelKind.equals("event", ignoreCase = true) ||
            activeConversation.kind.equals("event", ignoreCase = true) ||
            activeConversation.eventId != null
        val eventIdForChat = activeConversation.eventId
        val isGroupChat = !isEventChat && (
            activeConversation.channelKind.equals("group", ignoreCase = true) ||
                activeConversation.kind.equals("group", ignoreCase = true) ||
                activeConversation.groupId != null
            )
        val isDraftOnly = draftConversation?.id == activeConversation.id && allConversations.none { it.id == activeConversation.id }
        var participantsExpanded by remember(activeConversation.id) { mutableStateOf(false) }
        var eventAttendeesExpanded by remember(activeConversation.id) { mutableStateOf(false) }
        var showThreadOverflow by remember(activeConversation.id) { mutableStateOf(false) }
        val groupParticipants = remember(activeConversation.id, activeConversation.participants, isGroupChat) {
            resolveGroupParticipants(activeConversation, isGroupChat)
        }
        val matchingPartnerProfile = remember(activeConversation, profiles) {
            if (activeConversation.kind != "dm") null
            else profiles.find { p ->
                (!activeConversation.partnerRootId.isNullOrBlank() && p.rootId.equals(activeConversation.partnerRootId, ignoreCase = true)) ||
                    (!activeConversation.partnerPeerId.isNullOrBlank() && (p.id.equals(activeConversation.partnerPeerId, ignoreCase = true) || p.rootId.equals(activeConversation.partnerPeerId, ignoreCase = true)))
            }
        }
        val isDmPartnerMuted = remember(activeConversation, matchingPartnerProfile, mutedHandles, mutedRootIds) {
            if (activeConversation.kind != "dm") false
            else {
                val pRoot = activeConversation.partnerRootId ?: matchingPartnerProfile?.rootId.orEmpty()
                val pPeer = activeConversation.partnerPeerId ?: matchingPartnerProfile?.id.orEmpty()
                val pHandle = canonicalHandleKey(
                    activeConversation.canonicalHandle ?: matchingPartnerProfile?.canonicalHandle,
                    activeConversation.partnerHandle ?: matchingPartnerProfile?.handle,
                )
                (pRoot.isNotBlank() && mutedRootIds.any { it.equals(pRoot, ignoreCase = true) }) ||
                    (pPeer.isNotBlank() && mutedRootIds.any { it.equals(pPeer, ignoreCase = true) }) ||
                    (pHandle.isNotBlank() && mutedHandles.any { canonicalHandleKey(null, it) == pHandle })
            }
        }
        val effectivePartnerRestrictionTier = maxOf(
            activeConversation.partnerRestrictionTier,
            matchingPartnerProfile?.restrictionTier ?: 0,
        )
        val matchingEvent = remember(events, eventIdForChat, activeConversation.id, isEventChat) {
            if (!isEventChat) null
            else events.find { ev ->
                (eventIdForChat != null && ev.eventId == eventIdForChat) ||
                    ev.conversationId == activeConversation.id
            }
        }
        val eventGoingAttendees = remember(activeConversation.id, activeConversation.goingAttendees, matchingEvent?.goingAttendees) {
            val fromConv = activeConversation.goingAttendees
            val fromEvent = matchingEvent?.goingAttendees?.map { a ->
                ConversationParticipant(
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
            }.orEmpty()
            if (fromEvent.size > fromConv.size) fromEvent else fromConv
        }
        val eventGoingCount = maxOf(matchingEvent?.goingCount ?: 0, eventGoingAttendees.size)

        LaunchedEffect(activeConversation.id, threadListState) {
            snapshotFlow {
                val visibleKeys = threadListState.layoutInfo.visibleItemsInfo.mapNotNull { it.key as? String }.toSet()
                latestMessages
                    .asSequence()
                    .filter { it.id in visibleKeys && it.timestampMs > 0L }
                    .maxOfOrNull { it.timestampMs }
            }
                .distinctUntilChanged()
                .collectLatest { maxVisibleTs ->
                    delay(120L)
                    onVisibleMessagesChanged(activeConversation.id, maxVisibleTs)
                }
        }

        val density = LocalDensity.current
        val imeBottomPx = WindowInsets.ime.getBottom(density)
        var wasNearBottom by remember(activeConversation.id) { mutableStateOf(true) }
        var prevImeBottomPx by remember(activeConversation.id) { mutableIntStateOf(imeBottomPx) }
        var hasScrolledOnOpen by remember(activeConversation.id) { mutableStateOf(false) }
        var prevMessageCount by remember(activeConversation.id) { mutableIntStateOf(channelMessages.size) }
        var prevLastMessageId by remember(activeConversation.id) { mutableStateOf(channelMessages.lastOrNull()?.id) }
        val latestImeBottomPx by rememberUpdatedState(imeBottomPx)
        val latestChannelSize by rememberUpdatedState(channelMessages.size)

        LaunchedEffect(activeConversation.id, channelMessages.size) {
            if (!hasScrolledOnOpen && channelMessages.isNotEmpty()) {
                val lastIdx = channelMessages.lastIndex
                withFrameNanos { }
                threadListState.scrollToItem(lastIdx)
                threadListState.scrollBy(100_000f)
                hasScrolledOnOpen = true
                wasNearBottom = true
                prevMessageCount = channelMessages.size
                prevLastMessageId = channelMessages.lastOrNull()?.id
            }
        }

        LaunchedEffect(activeConversation.id, threadListState) {
            snapshotFlow {
                val lastIdx = latestChannelSize - 1
                if (lastIdx < 0) {
                    true
                } else {
                    val lastVisible = threadListState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: -1
                    !threadListState.canScrollForward || lastVisible >= (lastIdx - 1).coerceAtLeast(0)
                }
            }
                .distinctUntilChanged()
                .collect { nearBottom ->
                    if (nearBottom || threadListState.isScrollInProgress || latestImeBottomPx <= prevImeBottomPx) {
                        wasNearBottom = nearBottom
                    }
                }
        }

        val lastMessage = channelMessages.lastOrNull()
        val lastMessageId = lastMessage?.id
        LaunchedEffect(activeConversation.id, channelMessages.size, lastMessageId) {
            if (!hasScrolledOnOpen) return@LaunchedEffect
            val grew = channelMessages.size > prevMessageCount
            val lastChanged = lastMessageId != null && lastMessageId != prevLastMessageId
            val replacedOwnOptimistic = !grew && prevLastMessageId?.startsWith("opt-") == true
            if ((grew || lastChanged) && channelMessages.isNotEmpty()) {
                val lastIdx = channelMessages.lastIndex
                val shouldScroll = when {
                    replacedOwnOptimistic -> wasNearBottom
                    lastMessage?.isFromMe == true -> true
                    else -> wasNearBottom
                }
                if (shouldScroll) {
                    withFrameNanos { }
                    threadListState.animateScrollToItem(lastIdx)
                    threadListState.scrollBy(100_000f)
                    wasNearBottom = true
                }
            }
            prevMessageCount = channelMessages.size
            prevLastMessageId = lastMessageId
        }

        LaunchedEffect(activeConversation.id, imeBottomPx, channelMessages.size) {
            val lastIdx = channelMessages.lastIndex
            if (imeBottomPx > prevImeBottomPx && wasNearBottom && lastIdx >= 0) {
                withFrameNanos { }
                threadListState.scrollToItem(lastIdx)
                threadListState.scrollBy(100_000f)
            }
            prevImeBottomPx = imeBottomPx
        }

        Column(modifier = modifier.fillMaxSize().background(colors.canvas).imePadding()) {
            Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                IconButton(onClick = onCloseThread) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, backLabel, tint = colors.inkPrimary) }
                when {
                    isEventChat -> {
                        Row(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(12.dp))
                                .then(
                                    if (eventIdForChat != null) {
                                        Modifier.clickable { onOpenEvent(eventIdForChat) }
                                    } else {
                                        Modifier
                                    },
                                )
                                .padding(horizontal = 4.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            if (eventGoingAttendees.isNotEmpty()) {
                                GroupParticipantAvatarStack(participants = eventGoingAttendees)
                            } else {
                                ConversationLeadingBadge(activeConversation, size = 36.dp)
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(activeConversation.title, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                val subtitleText = if (eventGoingCount > 0) "$eventGoingCount going" else "Event Chat"
                                Text(
                                    text = subtitleText,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = colors.inkSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                        if (eventIdForChat != null) {
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = colors.brandTint,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(999.dp))
                                    .border(1.dp, colors.brandPrimary.copy(alpha = 0.28f), RoundedCornerShape(999.dp))
                                    .clickable { onOpenEvent(eventIdForChat) },
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Icon(Icons.Outlined.Event, null, tint = colors.brandPrimary, modifier = Modifier.size(15.dp))
                                    Text("Event", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = colors.brandPrimary)
                                }
                            }
                        }
                        IconButton(
                            onClick = { eventAttendeesExpanded = !eventAttendeesExpanded },
                            modifier = Modifier.size(32.dp),
                        ) {
                            Icon(
                                imageVector = if (eventAttendeesExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                contentDescription = if (eventAttendeesExpanded) "Hide attendees" else "Show attendees",
                                tint = colors.inkSecondary,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }
                    isGroupChat && groupParticipants.isNotEmpty() -> {
                        Row(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(12.dp))
                                .clickable { participantsExpanded = !participantsExpanded }
                                .padding(horizontal = 4.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            GroupParticipantAvatarStack(participants = groupParticipants)
                            Column(modifier = Modifier.weight(1f)) {
                                Text(activeConversation.title, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                val subtitleText = activeConversation.subtitle.takeIf { it.isNotBlank() }
                                    ?: "${groupParticipants.size} ${if (groupParticipants.size == 1) "member" else "members"}"
                                Text(
                                    text = subtitleText,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = colors.inkSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Icon(
                                imageVector = if (participantsExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                contentDescription = if (participantsExpanded) "Collapse participants" else "Expand participants",
                                tint = colors.inkSecondary,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }
                    else -> {
                        val openPartnerProfile: () -> Unit = {
                            onOpenUserProfile(
                                activeConversation.partnerPeerId,
                                activeConversation.partnerHandle,
                                activeConversation.title,
                                activeConversation.avatarDataUrl,
                                activeConversation.partnerRootId,
                            )
                        }
                        Row(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(12.dp))
                                .then(if (activeConversation.kind == "dm") Modifier.clickable(onClick = openPartnerProfile) else Modifier)
                                .padding(horizontal = 4.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            ConversationLeadingBadge(activeConversation, size = 38.dp)
                            Column(modifier = Modifier.weight(1f)) {
                                val headerTitle = remember(activeConversation.title, activeConversation.kind, matchingPartnerProfile?.displayName) {
                                    if (activeConversation.kind == "dm" &&
                                        (activeConversation.title.isBlank() || activeConversation.title.startsWith("@")) &&
                                        !matchingPartnerProfile?.displayName.isNullOrBlank()
                                    ) {
                                        matchingPartnerProfile!!.displayName
                                    } else {
                                        activeConversation.title
                                    }
                                }
                                Text(headerTitle, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                val isDm = activeConversation.kind == "dm"
                                if (isDm && !activeConversation.partnerHandle.isNullOrBlank()) {
                                    val dmShortTag = remember(activeConversation, profiles) {
                                        activeConversation.shortTag.ifBlank {
                                            val partner = profiles.find { p ->
                                                (!activeConversation.partnerRootId.isNullOrBlank() && p.rootId == activeConversation.partnerRootId) ||
                                                    (!activeConversation.partnerPeerId.isNullOrBlank() && p.id == activeConversation.partnerPeerId)
                                            }
                                            val partnerPart = activeConversation.participants.find { !it.isMe }
                                            partner?.shortTag?.ifBlank { partnerPart?.shortTag.orEmpty() }.orEmpty()
                                        }
                                    }
                                    val subColor = if (activeConversation.isOnline) colors.onlineGreen else colors.inkSecondary
                                    HandleWithTag(
                                        handle = activeConversation.partnerHandle,
                                        shortTag = dmShortTag,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = subColor,
                                        tagColor = subColor.copy(alpha = 0.65f),
                                        suffix = if (activeConversation.isOnline) " · Online" else "",
                                    )
                                } else {
                                    val subtitleText = when {
                                        isDm && activeConversation.isOnline -> "Online"
                                        activeConversation.subtitle.isNotBlank() -> activeConversation.subtitle
                                        else -> ""
                                    }
                                    if (subtitleText.isNotBlank()) {
                                        Text(
                                            text = subtitleText,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = if (isDm && activeConversation.isOnline) colors.onlineGreen else colors.inkSecondary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
                if (!isDraftOnly || activeConversation.kind == "dm") {
                    Box {
                        IconButton(onClick = { showThreadOverflow = true }, modifier = Modifier.size(36.dp)) {
                            Icon(Icons.Rounded.MoreHoriz, "Conversation options", tint = colors.inkSecondary, modifier = Modifier.size(20.dp))
                        }
                        DropdownMenu(expanded = showThreadOverflow, onDismissRequest = { showThreadOverflow = false }) {
                            if (!isDraftOnly) {
                                if (!activeConversation.isArchived) {
                                    DropdownMenuItem(
                                        text = { Text(if (activeConversation.isPinned) "Unpin conversation" else "Pin conversation") },
                                        onClick = { showThreadOverflow = false; onTogglePin(activeConversation.id) },
                                    )
                                }
                                DropdownMenuItem(
                                    text = { Text(if (activeConversation.isArchived) "Unarchive conversation" else "Archive conversation") },
                                    onClick = { showThreadOverflow = false; onToggleArchive(activeConversation.id) },
                                )
                            }
                            if (activeConversation.kind == "dm") {
                                DropdownMenuItem(
                                    text = { Text(if (isDmPartnerMuted) "Unmute" else "Mute") },
                                    leadingIcon = {
                                        Icon(
                                            imageVector = if (isDmPartnerMuted) Icons.AutoMirrored.Rounded.VolumeUp else Icons.AutoMirrored.Rounded.VolumeOff,
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp),
                                        )
                                    },
                                    onClick = { showThreadOverflow = false; onToggleMutePartner(activeConversation) },
                                )
                                DropdownMenuItem(
                                    text = { Text("Block", color = colors.likeRose) },
                                    leadingIcon = { Icon(Icons.Outlined.Block, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                                    onClick = { showThreadOverflow = false; onBlockPartner(activeConversation) },
                                )
                                DropdownMenuItem(
                                    text = { Text("Report…", color = colors.likeRose) },
                                    leadingIcon = { Icon(Icons.Outlined.Flag, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                                    onClick = { showThreadOverflow = false; onReportPartner(activeConversation) },
                                )
                            }
                            if (!isDraftOnly) {
                                DropdownMenuItem(
                                    text = { Text("Delete conversation", color = colors.likeRose) },
                                    leadingIcon = { Icon(Icons.Outlined.Delete, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                                    onClick = { showThreadOverflow = false; deletingConversation = activeConversation },
                                )
                            }
                        }
                    }
                }
            }
            HorizontalDivider(thickness = 1.dp, color = colors.hairline)
            if (activeConversation.kind == "dm" && effectivePartnerRestrictionTier >= 2) {
                DmRestrictionSafetyBanner()
            }

            AnimatedVisibility(visible = isGroupChat && participantsExpanded && groupParticipants.isNotEmpty()) {
                GroupParticipantsDrawer(
                    headerTitle = "Participants (${groupParticipants.size})",
                    participants = groupParticipants,
                    onClickParticipant = { p ->
                        onOpenUserProfile(p.peerId.takeIf { it.isNotBlank() }, p.handle.takeIf { it.isNotBlank() }, p.displayName.takeIf { it.isNotBlank() }, p.avatarDataUrl, p.rootId.takeIf { it.isNotBlank() })
                    },
                )
            }

            AnimatedVisibility(visible = isEventChat && eventAttendeesExpanded) {
                GroupParticipantsDrawer(
                    headerTitle = "Attendees ($eventGoingCount)",
                    participants = eventGoingAttendees,
                    emptyText = "No attendees marked Going yet.",
                    trailingActionLabel = if (eventIdForChat != null) "View Event" else null,
                    onTrailingAction = if (eventIdForChat != null) {
                        {
                            eventAttendeesExpanded = false
                            onOpenEvent(eventIdForChat)
                        }
                    } else null,
                    onClickParticipant = { p ->
                        onOpenUserProfile(p.peerId.takeIf { it.isNotBlank() }, p.handle.takeIf { it.isNotBlank() }, p.displayName.takeIf { it.isNotBlank() }, p.avatarDataUrl, p.rootId.takeIf { it.isNotBlank() })
                    },
                )
            }

            LazyColumn(state = threadListState, modifier = Modifier.weight(1f).fillMaxWidth(), contentPadding = PaddingValues(14.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (channelMessages.isEmpty()) {
                    item(key = "empty-chat") {
                        Surface(shape = RoundedCornerShape(22.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().padding(vertical = 24.dp).border(1.dp, colors.hairline, RoundedCornerShape(22.dp))) {
                            Column(modifier = Modifier.fillMaxWidth().padding(24.dp, 28.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(54.dp)) {
                                    Box(contentAlignment = Alignment.Center) { Icon(Icons.Outlined.ChatBubbleOutline, null, tint = colors.brandPrimary, modifier = Modifier.size(26.dp)) }
                                }
                                Text("No messages yet", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, textAlign = TextAlign.Center)
                            }
                        }
                    }
                } else {
                    items(channelMessages, key = { it.id }) { msg ->
                        val replyTargetIdx = msg.replyToId?.let { tid ->
                            channelMessages.indexOfFirst { it.id == tid }
                        }?.takeIf { it >= 0 }
                        val replyTarget = replyTargetIdx?.let { channelMessages[it] } ?: msg.replyToId?.let { messageById[it] }
                        val replyAuthorIsMe = msg.replyAuthorIsMe || (replyTarget?.isFromMe == true)
                        val resolvedReplySender = msg.replySenderDisplayName
                            ?: replyTarget?.let { if (it.isFromMe) "You" else it.senderDisplayName.ifBlank { it.senderHandle } }
                            ?: if (replyAuthorIsMe) "You" else null
                        val resolvedReplyIsDeleted = msg.replyIsDeleted || (replyTarget?.isDeleted == true)
                        val targetMediaOrBody = replyTarget?.let { t ->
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
                        val resolvedReplyBody = if (resolvedReplyIsDeleted) "Message deleted" else (msg.replyPreviewText ?: targetMediaOrBody)
                        ChatBubbleRow(
                            message = msg,
                            showSenderName = activeConversation.kind != "dm",
                            replyAuthorIsMe = replyAuthorIsMe,
                            replySender = resolvedReplySender,
                            replyBody = resolvedReplyBody,
                            replyIsDeleted = resolvedReplyIsDeleted,
                            onClickQuote = if (replyTargetIdx != null) {
                                { coroutineScope.launch { threadListState.animateScrollToItem(replyTargetIdx) } }
                            } else null,
                            quickReactions = emojiPreferences.quickReactions.ifEmpty { DEFAULT_QUICK_REACTIONS },
                            showReactionPicker = !msg.isDeleted && activeReactionTargetId == msg.id,
                            onToggleReactionPicker = {
                                if (!msg.isDeleted) {
                                    activeReactionTargetId = if (activeReactionTargetId == msg.id) null else msg.id
                                }
                            },
                            onReact = { emoji -> onReactMessage(msg.id, emoji); activeReactionTargetId = null },
                            onOpenFullEmojiPicker = {
                                fullPickerTargetMessageId = msg.id
                                activeReactionTargetId = null
                            },
                            onReply = {
                                val cur = composerByConversation[activeConversation.id]
                                if (cur is ComposerMode.Editing) {
                                    composerByConversation.remove(activeConversation.id)
                                }
                                onSetReplyTo(msg)
                                activeReactionTargetId = null
                            },
                            onEdit = {
                                if (msg.isFromMe && msg.canEdit && msg.channel == activeConversation.id) {
                                    onSetReplyTo(null)
                                    updateComposerFor(
                                        activeConversation.id,
                                        ComposerMode.Editing(
                                            conversationId = activeConversation.id,
                                            targetMessage = msg,
                                            draftText = msg.body,
                                        ),
                                    )
                                    activeReactionTargetId = null
                                }
                            },
                            onDelete = {
                                activeReactionTargetId = null
                                if (msg.isFromMe && msg.canDelete) {
                                    deletingMessage = msg
                                }
                            },
                            onShowDeliveryInfo = {
                                activeReactionTargetId = null
                                deliveryInfoMessageId = msg.id
                            },
                            onReport = {
                                activeReactionTargetId = null
                                onReportMessage(msg)
                            },
                            onOpenSharedPost = onOpenSharedPost,
                            onOpenUserProfile = onOpenUserProfile,
                            onOpenMedia = onOpenMedia,
                        )
                    }
                }
            }

            val activeComposer = resolveComposerModeForConversation(
                current = composerByConversation[activeConversation.id] ?: composerMode,
                activeConversationId = activeConversation.id,
            )
            val currentEdit = (activeComposer as? ComposerMode.Editing)?.targetMessage
            val activeAttachmentUri = (activeComposer as? ComposerMode.Composing)?.pendingAttachmentUri
            val activeDraftText = activeComposer.draftText
            val activeReplyingTo = replyingTo?.takeIf { it.channel == activeConversation.id }
            if (currentEdit != null) {
                Surface(color = colors.subtle, modifier = Modifier.fillMaxWidth()) {
                    Row(modifier = Modifier.fillMaxWidth().padding(16.dp, 8.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Editing message", style = MaterialTheme.typography.labelSmall, color = colors.brandPrimary, fontWeight = FontWeight.SemiBold)
                            Text(currentEdit.body, style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        IconButton(
                            onClick = { composerByConversation.remove(activeConversation.id) },
                            modifier = Modifier.size(28.dp),
                        ) {
                            Icon(Icons.Rounded.Close, "Cancel edit", tint = colors.inkSecondary, modifier = Modifier.size(18.dp))
                        }
                    }
                }
            } else if (activeReplyingTo != null) {
                Surface(color = colors.subtle, modifier = Modifier.fillMaxWidth()) {
                    Row(modifier = Modifier.fillMaxWidth().padding(16.dp, 8.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(6.dp))
                                .clickable {
                                    onOpenUserProfile(
                                        activeReplyingTo.senderPeerId.takeIf { it.isNotBlank() },
                                        activeReplyingTo.senderHandle.takeIf { it.isNotBlank() },
                                        activeReplyingTo.senderDisplayName.takeIf { it.isNotBlank() },
                                        activeReplyingTo.senderAvatarDataUrl,
                                        activeReplyingTo.senderRootId.takeIf { it.isNotBlank() },
                                    )
                                },
                        ) {
                            val replyWho = if (activeReplyingTo.isFromMe) "You" else activeReplyingTo.senderDisplayName.ifBlank { activeReplyingTo.senderHandle }
                            val replySnippet = when {
                                activeReplyingTo.body.isNotBlank() -> activeReplyingTo.body
                                !activeReplyingTo.mediaFilename.isNullOrBlank() -> activeReplyingTo.mediaFilename
                                activeReplyingTo.mediaKind == "video" || activeReplyingTo.mediaMime?.startsWith("video/") == true -> "Video"
                                activeReplyingTo.mediaKind == "image" || activeReplyingTo.mediaMime?.startsWith("image/") == true || !activeReplyingTo.mediaDataUrl.isNullOrBlank() -> "Photo"
                                else -> "Shared post"
                            }
                            Text("Replying to $replyWho", style = MaterialTheme.typography.labelSmall, color = colors.brandPrimary, fontWeight = FontWeight.SemiBold)
                            Text(replySnippet, style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        IconButton(onClick = { onSetReplyTo(null) }, modifier = Modifier.size(28.dp)) {
                            Icon(Icons.Rounded.Close, "Cancel reply", tint = colors.inkSecondary, modifier = Modifier.size(18.dp))
                        }
                    }
                }
            }

            if (currentEdit == null && activeAttachmentUri != null) {
                val preview = rememberUriAttachmentPreview(activeAttachmentUri)
                Surface(
                    color = colors.subtle,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                        .border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        val thumb = preview?.thumbnail
                        if (thumb != null) {
                            Box(modifier = Modifier.size(44.dp).clip(RoundedCornerShape(8.dp))) {
                                Image(
                                    bitmap = thumb,
                                    contentDescription = preview.filename,
                                    contentScale = ContentScale.Crop,
                                    modifier = Modifier.fillMaxSize(),
                                )
                            }
                        } else {
                            Surface(shape = RoundedCornerShape(8.dp), color = colors.brandTint, modifier = Modifier.size(44.dp)) {
                                Box(contentAlignment = Alignment.Center) {
                                    val icon = when (preview?.mediaKind) {
                                        "video" -> Icons.Rounded.Videocam
                                        "image" -> Icons.Rounded.PermMedia
                                        else -> Icons.AutoMirrored.Rounded.InsertDriveFile
                                    }
                                    Icon(icon, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
                                }
                            }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = preview?.filename ?: "Attachment",
                                style = MaterialTheme.typography.labelLarge,
                                color = colors.inkPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            val subtitle = buildString {
                                when (preview?.mediaKind) {
                                    "video" -> append("Video")
                                    "image" -> append("Photo")
                                    else -> append("File")
                                }
                                val bytes = preview?.sizeBytes ?: 0L
                                if (bytes > 0L) append(" · ").append(formatByteSize(bytes))
                            }
                            Text(
                                text = subtitle,
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.inkSecondary,
                                maxLines = 1,
                            )
                        }
                        IconButton(
                            onClick = {
                                val composing = activeComposer as? ComposerMode.Composing
                                if (composing != null) {
                                    updateComposerFor(
                                        activeConversation.id,
                                        composing.copy(pendingAttachmentUri = null),
                                    )
                                }
                            },
                            modifier = Modifier.size(28.dp),
                        ) {
                            Icon(Icons.Rounded.Close, "Remove attachment", tint = colors.inkSecondary, modifier = Modifier.size(18.dp))
                        }
                    }
                }
            }

            HorizontalDivider(thickness = 1.dp, color = colors.hairline)
            MentionAutocompleteBar(
                draft = activeDraftText,
                candidates = mentionCandidates,
                onSelectMention = { updated ->
                    if (updated.length <= 2000) {
                        val next = when (activeComposer) {
                            is ComposerMode.Editing -> activeComposer.copy(draftText = updated)
                            is ComposerMode.Composing -> activeComposer.copy(draftText = updated)
                        }
                        updateComposerFor(activeConversation.id, next)
                    }
                },
            )
            val canSend = if (currentEdit != null) activeDraftText.isNotBlank() else (activeDraftText.isNotBlank() || activeAttachmentUri != null)
            Row(modifier = Modifier.fillMaxWidth().background(colors.canvas).padding(horizontal = 10.dp, vertical = 10.dp), verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Box {
                    IconButton(
                        onClick = { showAttachmentMenu = true },
                        enabled = currentEdit == null,
                        modifier = Modifier.size(40.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.AttachFile,
                            contentDescription = "Attach photo, video, or file",
                            tint = if (currentEdit == null) colors.brandPrimary else colors.inkTertiary,
                            modifier = Modifier.size(22.dp),
                        )
                    }
                    DropdownMenu(
                        expanded = showAttachmentMenu,
                        onDismissRequest = { showAttachmentMenu = false },
                    ) {
                        DropdownMenuItem(
                            text = { Text("Photo or Video") },
                            leadingIcon = { Icon(Icons.Rounded.PermMedia, null, tint = colors.brandPrimary) },
                            onClick = {
                                showAttachmentMenu = false
                                visualMediaPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo))
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("File") },
                            leadingIcon = { Icon(Icons.AutoMirrored.Rounded.InsertDriveFile, null, tint = colors.brandPrimary) },
                            onClick = {
                                showAttachmentMenu = false
                                documentPicker.launch(arrayOf("*/*"))
                            },
                        )
                    }
                }
                Box(modifier = Modifier.weight(1f).clip(RoundedCornerShape(22.dp)).background(colors.subtle).padding(16.dp, 11.dp)) {
                    if (activeDraftText.isEmpty()) Text("Write a message...", color = colors.inkTertiary, fontSize = 15.sp)
                    BasicTextField(
                        value = activeDraftText,
                        onValueChange = { updated ->
                            if (updated.length <= 2000) {
                                val next = when (activeComposer) {
                                    is ComposerMode.Editing -> activeComposer.copy(draftText = updated)
                                    is ComposerMode.Composing -> activeComposer.copy(draftText = updated)
                                }
                                updateComposerFor(activeConversation.id, next)
                            }
                        },
                        textStyle = TextStyle(color = colors.inkPrimary, fontSize = 15.sp),
                        cursorBrush = SolidColor(colors.brandPrimary),
                        modifier = Modifier.fillMaxWidth(),
                        maxLines = 4,
                    )
                }
                Surface(
                    shape = CircleShape,
                    color = if (canSend) colors.brandPrimary else colors.subtle,
                    modifier = Modifier.size(42.dp).clip(CircleShape).clickable(enabled = canSend) {
                        when (activeComposer) {
                            is ComposerMode.Editing -> {
                                if (activeComposer.conversationId == activeConversation.id &&
                                    activeComposer.targetMessage.channel == activeConversation.id
                                ) {
                                    onEditMessage(activeConversation.id, activeComposer.targetMessage.id, activeComposer.draftText)
                                }
                                composerByConversation.remove(activeConversation.id)
                            }
                            is ComposerMode.Composing -> {
                                composerByConversation.remove(activeConversation.id)
                                onSendMessage(activeComposer.draftText, activeComposer.pendingAttachmentUri)
                            }
                        }
                    },
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(Icons.AutoMirrored.Rounded.Send, if (currentEdit != null) "Save edit" else "Send", tint = if (canSend) Color.White else colors.inkTertiary, modifier = Modifier.size(20.dp))
                    }
                }
            }
        }
    }

    deletingMessage?.let { target ->
        val convId = activeConversation?.id
        if (convId != null && target.channel == convId && target.isFromMe && target.canDelete) {
            ConfirmDeleteDialog(
                title = "Delete message?",
                message = "This will remove the message for everyone in this chat.",
                onDismiss = { deletingMessage = null },
                onConfirm = {
                    onDeleteMessage(convId, target.id)
                    val curComp = composerByConversation[convId]
                    if (curComp is ComposerMode.Editing && curComp.targetMessage.id == target.id) {
                        composerByConversation.remove(convId)
                    }
                    deletingMessage = null
                },
            )
        }
    }

    deletingConversation?.let { target ->
        ConfirmDeleteDialog(
            title = "Delete conversation?",
            message = "This will permanently remove \"${target.title}\" and its messages from this device.",
            onDismiss = { deletingConversation = null },
            onConfirm = {
                onDeleteConversation(target.id)
                deletingConversation = null
            },
        )
    }

    deliveryInfoMessage?.let { target ->
        MessageDeliveryInfoBottomSheet(
            message = target,
            onDismiss = { deliveryInfoMessageId = null },
            onOpenUserProfile = { peerId, handle, displayName, avatarDataUrl, rootId ->
                deliveryInfoMessageId = null
                onOpenUserProfile(peerId, handle, displayName, avatarDataUrl, rootId)
            },
        )
    }

    fullPickerTargetMessageId?.let { targetMsgId ->
        val targetMsg = messages.find { it.id == targetMsgId }
        FullEmojiReactionPickerSheet(
            emojiCatalog = emojiCatalog,
            myReactions = targetMsg?.myReactions.orEmpty(),
            onEnsureCatalogLoaded = onEnsureEmojiCatalogLoaded,
            onQueryCatalog = onQueryEmojiCatalog,
            onSelectEmoji = { emoji ->
                onReactMessage(targetMsgId, emoji)
                fullPickerTargetMessageId = null
                activeReactionTargetId = null
            },
            onDismiss = { fullPickerTargetMessageId = null },
        )
    }

    if (showNewChatSheet) {
        NewConversationBottomSheet(
            friends = followingFriends,
            onDismiss = { showNewChatSheet = false },
            onStartConversation = { selected, title -> onCreateConversation(selected, title); showNewChatSheet = false },
        )
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ConversationInboxRow(
    conv: ConversationSummary,
    onClick: () -> Unit,
    onAvatarClick: (() -> Unit)? = null,
    onTogglePin: () -> Unit,
    onToggleArchive: () -> Unit,
    onRequestDelete: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val density = LocalDensity.current
    var showMenu by remember(conv.id) { mutableStateOf(false) }
    val actionCount = if (conv.isArchived) 2 else 3
    val actionSlotWidth = 66.dp
    val maxRevealPx = with(density) { (actionSlotWidth * actionCount).toPx() }
    var dragOffsetPx by remember(conv.id, conv.isArchived) { mutableFloatStateOf(0f) }
    var isDragging by remember(conv.id) { mutableStateOf(false) }
    val animatedOffsetPx by animateFloatAsState(
        targetValue = dragOffsetPx,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioNoBouncy,
            stiffness = Spring.StiffnessMedium,
        ),
        label = "inboxRowSwipe",
    )
    val displayedOffsetPx = if (isDragging) dragOffsetPx else animatedOffsetPx

    Box(modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp))) {
        if (displayedOffsetPx < -2f) {
            Row(
                modifier = Modifier
                    .matchParentSize()
                    .background(colors.subtle)
                    .padding(end = 4.dp),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (!conv.isArchived) {
                    InboxSwipeActionButton(
                        label = if (conv.isPinned) "Unpin" else "Pin",
                        icon = Icons.Rounded.PushPin,
                        tint = colors.brandPrimary,
                        width = actionSlotWidth,
                        onClick = {
                            dragOffsetPx = 0f
                            onTogglePin()
                        },
                    )
                }
                InboxSwipeActionButton(
                    label = if (conv.isArchived) "Unarchive" else "Archive",
                    icon = if (conv.isArchived) Icons.Outlined.Unarchive else Icons.Outlined.Archive,
                    tint = colors.inkPrimary,
                    width = actionSlotWidth,
                    onClick = {
                        dragOffsetPx = 0f
                        onToggleArchive()
                    },
                )
                InboxSwipeActionButton(
                    label = "Delete",
                    icon = Icons.Outlined.Delete,
                    tint = colors.likeRose,
                    width = actionSlotWidth,
                    onClick = {
                        dragOffsetPx = 0f
                        onRequestDelete()
                    },
                )
            }
        }

        val rowBg = if (conv.isPinned) colors.brandTint.copy(alpha = 0.4f) else colors.subtle
        val dotHalo = if (conv.isPinned) rowBg.compositeOver(colors.canvas) else colors.subtle
        val hasUnread = conv.unreadCount > 0
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = rowBg,
            modifier = Modifier
                .fillMaxWidth()
                .offset { IntOffset(displayedOffsetPx.roundToInt(), 0) }
                .clip(RoundedCornerShape(16.dp))
                .border(1.dp, if (conv.isPinned) colors.brandPrimary.copy(alpha = 0.25f) else colors.hairline, RoundedCornerShape(16.dp))
                .draggable(
                    orientation = Orientation.Horizontal,
                    state = rememberDraggableState { delta ->
                        dragOffsetPx = (dragOffsetPx + delta).coerceIn(-maxRevealPx, 0f)
                    },
                    onDragStarted = { isDragging = true },
                    onDragStopped = { velocity ->
                        isDragging = false
                        val shouldOpen = dragOffsetPx <= -maxRevealPx * 0.35f || velocity <= -450f
                        val shouldClose = velocity >= 450f
                        dragOffsetPx = if (shouldOpen && !shouldClose) -maxRevealPx else 0f
                    },
                )
                .combinedClickable(
                    onClick = {
                        if (dragOffsetPx < -8f) {
                            dragOffsetPx = 0f
                        } else {
                            onClick()
                        }
                    },
                    onLongClick = { showMenu = true },
                ),
        ) {
            Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Box(modifier = if (onAvatarClick != null) Modifier.clickable(onClick = onAvatarClick) else Modifier) {
                    ConversationLeadingBadge(conv, size = 46.dp, dotBorderColor = dotHalo)
                }
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                            Text(
                                text = conv.title,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = if (hasUnread) FontWeight.Bold else FontWeight.SemiBold,
                                color = colors.inkPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false),
                            )
                            if (conv.isPinned) Icon(Icons.Rounded.PushPin, "Pinned", tint = colors.brandPrimary, modifier = Modifier.size(14.dp))
                        }
                        val timeText = dynamicRelativeTimestamp(conv.relativeTime, conv.lastActivityUnixS)
                        if (timeText.isNotBlank()) {
                            Text(
                                text = timeText,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = if (hasUnread) FontWeight.SemiBold else FontWeight.Normal,
                                color = if (hasUnread) colors.brandPrimary else colors.inkTertiary,
                                maxLines = 1,
                            )
                        }
                    }
                    val lastSenderLabel = conv.lastSenderDisplayName?.takeIf { it.isNotBlank() }
                        ?: conv.lastSenderHandle?.takeIf { it.isNotBlank() }
                    val formattedPreview = when {
                        conv.lastMessagePreview.isBlank() -> "No messages yet"
                        conv.kind != "dm" &&
                            lastSenderLabel != null &&
                            !conv.lastMessagePreview.startsWith("$lastSenderLabel:") &&
                            !conv.lastMessagePreview.startsWith("You:") -> "$lastSenderLabel: ${conv.lastMessagePreview}"
                        else -> conv.lastMessagePreview
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = formattedPreview,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = if (hasUnread) FontWeight.SemiBold else FontWeight.Normal,
                            color = when {
                                hasUnread -> colors.inkPrimary
                                conv.lastMessagePreview.isNotBlank() -> colors.inkSecondary
                                else -> colors.inkTertiary
                            },
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        if (hasUnread) {
                            val badgeLabel = if (conv.unreadCount > 99) "99+" else conv.unreadCount.toString()
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = colors.brandPrimary,
                                modifier = Modifier.defaultMinSize(minWidth = 22.dp),
                            ) {
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                ) {
                                    Text(
                                        text = badgeLabel,
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.Bold,
                                        color = Color.White,
                                        maxLines = 1,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
        DropdownMenu(expanded = showMenu, onDismissRequest = { showMenu = false }) {
            if (!conv.isArchived) {
                DropdownMenuItem(
                    text = { Text(if (conv.isPinned) "Unpin conversation" else "Pin conversation") },
                    onClick = { showMenu = false; onTogglePin() },
                )
            }
            DropdownMenuItem(
                text = { Text(if (conv.isArchived) "Unarchive conversation" else "Archive conversation") },
                onClick = { showMenu = false; onToggleArchive() },
            )
            DropdownMenuItem(
                text = { Text("Delete conversation", color = colors.likeRose) },
                leadingIcon = { Icon(Icons.Outlined.Delete, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                onClick = { showMenu = false; onRequestDelete() },
            )
        }
    }
}

@Composable
private fun InboxSwipeActionButton(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    tint: Color,
    width: Dp,
    onClick: () -> Unit,
) {
    Column(
        modifier = Modifier
            .width(width)
            .fillMaxHeight()
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(icon, contentDescription = label, tint = tint, modifier = Modifier.size(18.dp))
        Spacer(Modifier.height(2.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = tint,
            maxLines = 1,
        )
    }
}

@Composable
private fun ConversationLeadingBadge(
    conv: ConversationSummary,
    size: Dp,
    dotBorderColor: Color = LocalMyceliumColors.current.canvas,
) {
    val colors = LocalMyceliumColors.current
    when {
        conv.kind == "event" || conv.eventId != null -> Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(size)) {
            Box(contentAlignment = Alignment.Center) { Icon(Icons.Outlined.Event, null, tint = colors.brandPrimary, modifier = Modifier.size(size * 0.48f)) }
        }
        conv.kind == "dm" -> FriendAvatar(
            conv.title,
            conv.avatarColorHex,
            size = size,
            showOnlineDot = conv.isOnline,
            avatarData = conv.avatarDataUrl,
            dotBorderColor = dotBorderColor,
        )
        else -> Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(size)) {
            Box(contentAlignment = Alignment.Center) { Icon(Icons.Outlined.Group, null, tint = colors.brandPrimary, modifier = Modifier.size(size * 0.48f)) }
        }
    }
}

private fun resolveGroupParticipants(
    conv: ConversationSummary,
    isGroupChat: Boolean,
): List<ConversationParticipant> = if (isGroupChat) conv.participants else emptyList()

@Composable
private fun GroupParticipantAvatarStack(
    participants: List<ConversationParticipant>,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    val visible = participants.take(5)
    val overflow = (participants.size - 5).coerceAtLeast(0)
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy((-8).dp),
        ) {
            visible.forEachIndexed { index, participant ->
                val nameForAvatar = participant.displayName.ifBlank {
                    participant.handle.trim().removePrefix("@").ifBlank { "Member" }
                }
                FriendAvatar(
                    name = nameForAvatar,
                    colorHex = participant.avatarColorLong,
                    size = 28.dp,
                    avatarData = participant.avatarDataUrl,
                    ringWidth = 1.5.dp,
                    ringColor = colors.canvas,
                    modifier = Modifier.zIndex((visible.size - index).toFloat()),
                )
            }
        }
        if (overflow > 0) {
            Surface(
                shape = CircleShape,
                color = colors.brandTint,
                modifier = Modifier
                    .height(28.dp)
                    .defaultMinSize(minWidth = 28.dp)
                    .border(1.5.dp, colors.canvas, CircleShape),
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier.padding(horizontal = 6.dp),
                ) {
                    Text(
                        text = "+$overflow",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = colors.brandPrimary,
                    )
                }
            }
        }
    }
}

@Composable
private fun GroupParticipantsDrawer(
    headerTitle: String,
    participants: List<ConversationParticipant>,
    emptyText: String? = null,
    trailingActionLabel: String? = null,
    onTrailingAction: (() -> Unit)? = null,
    onClickParticipant: (ConversationParticipant) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    Surface(
        color = colors.subtle,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 260.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = headerTitle,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.inkSecondary,
                        modifier = Modifier.weight(1f),
                    )
                    if (trailingActionLabel != null && onTrailingAction != null) {
                        Row(
                            modifier = Modifier.clip(RoundedCornerShape(8.dp)).clickable(onClick = onTrailingAction).padding(horizontal = 6.dp, vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            Text(trailingActionLabel, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = colors.brandPrimary)
                            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = colors.brandPrimary, modifier = Modifier.size(16.dp))
                        }
                    }
                }
                if (participants.isEmpty() && !emptyText.isNullOrBlank()) {
                    Text(emptyText, style = MaterialTheme.typography.bodySmall, color = colors.inkTertiary)
                } else {
                    participants.forEach { participant ->
                        GroupParticipantRow(participant = participant, onClick = { onClickParticipant(participant) })
                    }
                }
            }
            HorizontalDivider(thickness = 1.dp, color = colors.hairline)
        }
    }
}

@Composable
private fun GroupParticipantRow(participant: ConversationParticipant, onClick: () -> Unit) {
    val colors = LocalMyceliumColors.current
    val displayName = participant.displayName.ifBlank {
        participant.handle.trim().removePrefix("@").ifBlank { participant.peerId.take(8).ifBlank { "Member" } }
    }
    val formattedHandle = participant.handle.trim().let { h ->
        when {
            h.isBlank() -> ""
            h.startsWith("@") -> h
            else -> "@$h"
        }
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(vertical = 3.dp, horizontal = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        FriendAvatar(
            name = displayName,
            colorHex = participant.avatarColorLong,
            size = 34.dp,
            showOnlineDot = participant.isOnline,
            avatarData = participant.avatarDataUrl,
            dotBorderColor = colors.subtle,
        )
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = displayName,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.inkPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (participant.isMe) {
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = colors.brandTint,
                    ) {
                        Text(
                            text = "You",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.brandPrimary,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                        )
                    }
                }
            }
            if (formattedHandle.isNotBlank()) {
                HandleWithTag(
                    handle = formattedHandle,
                    shortTag = participant.shortTag,
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.inkSecondary,
                )
            }
        }
        if (participant.isOnline) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(colors.onlineGreen),
                )
                Text(
                    text = "Online",
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Medium,
                    color = colors.onlineGreen,
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NewConversationBottomSheet(friends: List<FriendProfile>, onDismiss: () -> Unit, onStartConversation: (List<FriendProfile>, String?) -> Unit) {
    val colors = LocalMyceliumColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var selectedIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    var groupName by remember { mutableStateOf("") }
    val selectedFriends = remember(friends, selectedIds) { friends.filter { it.id in selectedIds } }

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState, containerColor = colors.elevated, contentColor = colors.inkPrimary) {
        SyncModalSheetSystemBars()
        Column(modifier = Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(bottom = 28.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("New Message", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
            if (selectedFriends.size >= 2) {
                OutlinedTextField(
                    value = groupName, onValueChange = { if (it.length <= 60) groupName = it }, modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                    label = { Text("Group name (optional)") }, placeholder = { Text("Weekend Crew", color = colors.inkTertiary) }, singleLine = true, shape = RoundedCornerShape(14.dp),
                )
            }
            LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 320.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(friends, key = { it.id }) { friend ->
                    val sel = friend.id in selectedIds
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = if (sel) colors.brandTint else colors.subtle,
                        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).border(1.dp, if (sel) colors.brandPrimary else colors.hairline, RoundedCornerShape(14.dp)).clickable { selectedIds = if (sel) selectedIds - friend.id else selectedIds + friend.id },
                    ) {
                        Row(modifier = Modifier.fillMaxWidth().padding(12.dp, 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            FriendAvatar(friend.displayName, friend.avatarColorHex, size = 38.dp, avatarData = friend.avatarDataUrl)
                            Column(modifier = Modifier.weight(1f)) {
                                Text(friend.displayName, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                HandleWithTag(
                                    handle = friend.handle,
                                    shortTag = friend.shortTag,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = colors.inkSecondary,
                                )
                            }
                            Checkbox(
                                checked = sel,
                                onCheckedChange = { c -> selectedIds = if (c) selectedIds + friend.id else selectedIds - friend.id },
                                colors = CheckboxDefaults.colors(checkedColor = colors.brandPrimary, uncheckedColor = colors.inkSecondary, checkmarkColor = Color.White),
                            )
                        }
                    }
                }
            }
            Button(
                onClick = { onStartConversation(selectedFriends, if (selectedFriends.size >= 2) groupName.trim().takeIf { it.isNotEmpty() } else null) },
                enabled = selectedFriends.isNotEmpty(),
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
            ) {
                Icon(Icons.Rounded.Check, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(6.dp))
                Text("Start", fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class, ExperimentalFoundationApi::class)
@Composable
private fun ChatBubbleRow(
    message: ChatMessage,
    showSenderName: Boolean,
    replyAuthorIsMe: Boolean,
    replySender: String?,
    replyBody: String?,
    replyIsDeleted: Boolean,
    onClickQuote: (() -> Unit)?,
    quickReactions: List<String>,
    showReactionPicker: Boolean,
    onToggleReactionPicker: () -> Unit,
    onReact: (String) -> Unit,
    onOpenFullEmojiPicker: () -> Unit,
    onReply: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    onShowDeliveryInfo: () -> Unit = {},
    onReport: () -> Unit = {},
    onOpenSharedPost: (postId: String) -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit,
    onOpenMedia: (String) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val density = LocalDensity.current
    val view = LocalView.current
    val hasReactions = !message.isDeleted && message.reactions.isNotEmpty()
    val hasQuoteCard = !message.isDeleted && (message.replyToId != null || !replyBody.isNullOrBlank())
    val hasLocalUriMedia = !message.mediaUri.isNullOrBlank() && message.mediaDataUrl.isNullOrBlank()
    val hasMedia = !message.mediaDataUrl.isNullOrBlank() || hasLocalUriMedia || !message.mediaFilename.isNullOrBlank() || message.mediaLabel == "withheld"
    val replySwipeThresholdPx = with(density) { 56.dp.toPx() }
    val maxReplySwipePx = with(density) { 78.dp.toPx() }
    var replySwipeOffsetPx by remember(message.id) { mutableFloatStateOf(0f) }
    var isSwipingReply by remember(message.id) { mutableStateOf(false) }
    var replyHapticTriggered by remember(message.id) { mutableStateOf(false) }
    val animatedReplySwipePx by animateFloatAsState(
        targetValue = if (isSwipingReply) replySwipeOffsetPx else 0f,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessMedium,
        ),
        label = "chatBubbleReplySwipe",
    )
    val displayedReplySwipePx = if (isSwipingReply) replySwipeOffsetPx else animatedReplySwipePx
    val replyRevealProgress = (abs(displayedReplySwipePx) / replySwipeThresholdPx).coerceIn(0f, 1f)
    val bubbleShape = if (message.isFromMe) RoundedCornerShape(20.dp, 20.dp, 6.dp, 20.dp) else RoundedCornerShape(20.dp, 20.dp, 20.dp, 6.dp)
    val pillShape = RoundedCornerShape(999.dp)
    val bubbleColor = when {
        message.isDeleted -> colors.subtle
        message.isFromMe -> colors.brandPrimary
        else -> colors.subtle
    }
    val context = LocalContext.current
    val is24Hour = remember(context) { DateFormat.is24HourFormat(context) }
    val fallbackTimeLabel = message.spacetimeTimeLabel.ifBlank { dynamicRelativeTimestamp(message.relativeTime, message.timestampUnixS) }
    val timeLabel = formatLocalChatTime(
        displayTimestampMs = message.displayTimestampMs.takeIf { it > 0L } ?: message.timestampMs,
        fallbackLabel = fallbackTimeLabel,
        is24Hour = is24Hour,
    )
    val effectiveTime = timeLabel.ifBlank { message.editedTimeLabel }
    val displayTime = if (message.isEdited && !message.isDeleted) {
        if (effectiveTime.isNotBlank()) "Edited · $effectiveTime" else "Edited"
    } else {
        timeLabel
    }
    val receiptStatus = resolveInlineReceiptStatus(message)
    val openSenderProfile: () -> Unit = {
        onOpenUserProfile(
            message.senderPeerId.takeIf { it.isNotBlank() },
            message.senderHandle.takeIf { it.isNotBlank() },
            message.senderDisplayName.takeIf { it.isNotBlank() },
            message.senderAvatarDataUrl,
            message.senderRootId.takeIf { it.isNotBlank() },
        )
    }
    Column(modifier = Modifier.fillMaxWidth(), horizontalAlignment = if (message.isFromMe) Alignment.End else Alignment.Start) {
        if (!message.isFromMe && showSenderName) {
            Text(
                text = message.senderDisplayName.ifBlank { message.senderHandle },
                style = MaterialTheme.typography.labelSmall,
                color = colors.inkSecondary,
                modifier = Modifier
                    .padding(start = 44.dp, bottom = 3.dp)
                    .clip(RoundedCornerShape(4.dp))
                    .clickable(onClick = openSenderProfile),
            )
        }
        Column(
            verticalArrangement = Arrangement.spacedBy((-6).dp),
            horizontalAlignment = if (message.isFromMe) Alignment.End else Alignment.Start,
        ) {
            Box(contentAlignment = if (message.isFromMe) Alignment.CenterEnd else Alignment.CenterStart) {
                if (abs(displayedReplySwipePx) > 2f && !message.isDeleted) {
                    val iconAlign = if (displayedReplySwipePx >= 0f) Alignment.CenterStart else Alignment.CenterEnd
                    Surface(
                        shape = CircleShape,
                        color = if (replyRevealProgress >= 1f) colors.brandPrimary else colors.brandTint,
                        modifier = Modifier
                            .align(iconAlign)
                            .padding(horizontal = 6.dp)
                            .size(30.dp)
                            .scale(0.65f + 0.35f * replyRevealProgress),
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.Reply,
                                contentDescription = "Reply",
                                tint = if (replyRevealProgress >= 1f) Color.White else colors.brandPrimary,
                                modifier = Modifier.size(16.dp),
                            )
                        }
                    }
                }
            Row(
                verticalAlignment = Alignment.Bottom,
                modifier = Modifier
                    .offset { IntOffset(displayedReplySwipePx.roundToInt(), 0) }
                    .draggable(
                        enabled = !message.isDeleted,
                        orientation = Orientation.Horizontal,
                        state = rememberDraggableState { delta ->
                            val minBound = if (message.isFromMe) -maxReplySwipePx else 0f
                            val maxBound = maxReplySwipePx
                            val next = (replySwipeOffsetPx + delta).coerceIn(minBound, maxBound)
                            replySwipeOffsetPx = next
                            if (!replyHapticTriggered && abs(next) >= replySwipeThresholdPx) {
                                replyHapticTriggered = true
                                view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                            } else if (replyHapticTriggered && abs(next) < replySwipeThresholdPx * 0.85f) {
                                replyHapticTriggered = false
                            }
                        },
                        onDragStarted = { isSwipingReply = true },
                        onDragStopped = {
                            val triggered = abs(replySwipeOffsetPx) >= replySwipeThresholdPx
                            isSwipingReply = false
                            replySwipeOffsetPx = 0f
                            replyHapticTriggered = false
                            if (triggered && !message.isDeleted) {
                                onReply()
                            }
                        },
                    ),
            ) {
                if (!message.isFromMe) {
                    Box(modifier = Modifier.clickable(onClick = openSenderProfile)) {
                        FriendAvatar(
                            name = message.senderDisplayName,
                            colorHex = message.avatarColorHex,
                            size = 32.dp,
                            avatarData = message.senderAvatarDataUrl,
                        )
                    }
                    Spacer(Modifier.size(8.dp))
                }
                Box {
                    Surface(
                        shape = bubbleShape,
                        color = bubbleColor,
                        modifier = Modifier
                            .widthIn(max = 285.dp)
                            .then(if (hasQuoteCard && !hasMedia && message.sharedPost == null) Modifier.width(IntrinsicSize.Max) else Modifier)
                            .clip(bubbleShape)
                            .then(if (message.isDeleted) Modifier.border(1.dp, colors.hairline, bubbleShape) else Modifier)
                            .combinedClickable(
                                enabled = !message.isDeleted,
                                onClick = onToggleReactionPicker,
                                onLongClick = onToggleReactionPicker,
                            ),
                    ) {
                        Column(
                            modifier = Modifier.padding(start = 14.dp, top = 9.dp, end = 14.dp, bottom = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            if (message.isDeleted) {
                                Text(
                                    text = "Message deleted",
                                    color = colors.inkTertiary,
                                    fontSize = 14.5.sp,
                                    fontStyle = FontStyle.Italic,
                                    lineHeight = 20.sp,
                                )
                            } else {
                                if (message.replyToId != null || !replyBody.isNullOrBlank()) {
                                    val quoteLabel = if (replyAuthorIsMe) "You" else (replySender?.takeIf { it.isNotBlank() } ?: "Message")
                                    val quoteText = replyBody?.takeIf { it.isNotBlank() } ?: if (replyIsDeleted) "Message deleted" else "Message"
                                    Surface(
                                        shape = RoundedCornerShape(10.dp),
                                        color = if (message.isFromMe) Color.Black.copy(alpha = 0.24f) else colors.canvas,
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clip(RoundedCornerShape(10.dp))
                                            .then(
                                                if (onClickQuote != null) Modifier.clickable(onClick = onClickQuote)
                                                else Modifier,
                                            ),
                                    ) {
                                        Row(
                                            modifier = Modifier
                                                .height(IntrinsicSize.Min),
                                        ) {
                                            Box(
                                                modifier = Modifier
                                                    .width(3.5.dp)
                                                    .fillMaxHeight()
                                                    .background(if (message.isFromMe) Color.White else colors.brandPrimary),
                                            )
                                            Column(
                                                modifier = Modifier
                                                    .padding(horizontal = 10.dp, vertical = 6.dp),
                                                verticalArrangement = Arrangement.spacedBy(1.dp),
                                            ) {
                                                Text(
                                                    text = quoteLabel,
                                                    fontSize = 12.5.sp,
                                                    fontWeight = FontWeight.Bold,
                                                    color = if (message.isFromMe) Color.White else colors.brandPrimary,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                                Text(
                                                    text = quoteText,
                                                    fontSize = 13.sp,
                                                    maxLines = 2,
                                                    overflow = TextOverflow.Ellipsis,
                                                    fontStyle = if (replyIsDeleted) FontStyle.Italic else FontStyle.Normal,
                                                    color = if (message.isFromMe) Color.White.copy(alpha = 0.90f) else colors.inkSecondary,
                                                )
                                            }
                                        }
                                    }
                                }
                                if (message.sharedPost != null) {
                                    SharedPostChatCard(
                                        sharedPost = message.sharedPost,
                                        isFromMe = message.isFromMe,
                                        onOpenAuthorProfile = { pid, h, dn, av, rid -> onOpenUserProfile(pid, h, dn, av, rid) },
                                        onOpenMention = { pid, h, dn, rid -> onOpenUserProfile(pid, h, dn, null, rid) },
                                    ) { onOpenSharedPost(message.sharedPost.id) }
                                }
                                if (hasMedia) {
                                    val localUri = remember(message.mediaUri) {
                                        message.mediaUri?.takeIf { it.isNotBlank() }?.let { runCatching { Uri.parse(it) }.getOrNull() }
                                    }
                                    val localPreview = if (hasLocalUriMedia && localUri != null) {
                                        rememberUriAttachmentPreview(localUri)
                                    } else {
                                        null
                                    }
                                    if (localPreview?.thumbnail != null) {
                                        Image(
                                            bitmap = localPreview.thumbnail,
                                            contentDescription = message.mediaFilename ?: localPreview.filename,
                                            contentScale = ContentScale.Crop,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .heightIn(max = 220.dp)
                                                .clip(RoundedCornerShape(12.dp)),
                                        )
                                    } else {
                                        AttachmentMediaView(
                                            mediaDataUrl = message.mediaDataUrl,
                                            mediaMime = message.mediaMime,
                                            mediaFilename = message.mediaFilename ?: localPreview?.filename,
                                            mediaKind = message.mediaKind ?: localPreview?.mediaKind,
                                            mediaSizeBytes = if (message.mediaSizeBytes > 0L) message.mediaSizeBytes else (localPreview?.sizeBytes ?: 0L),
                                            mediaLabel = message.mediaLabel,
                                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)),
                                            contentDescription = message.mediaFilename ?: "Message attachment",
                                            onOpenImage = onOpenMedia,
                                            isOnDarkBubble = message.isFromMe,
                                            maxHeight = 260.dp,
                                        )
                                    }
                                }
                                if (message.body.isNotBlank()) {
                                    MentionRichText(
                                        body = message.body,
                                        spans = message.bodySpans,
                                        color = if (message.isFromMe) Color.White else colors.inkPrimary,
                                        mentionColor = if (message.isFromMe) Color.White else colors.brandPrimary,
                                        fontSize = 15.sp,
                                        lineHeight = 20.sp,
                                        onMentionClick = { pid, h, dn, rid -> onOpenUserProfile(pid, h, dn, null, rid) },
                                    )
                                }
                            }
                        }
                    }
                }
            }
            }
            if (hasReactions) {
                FlowRow(
                    modifier = Modifier
                        .padding(start = if (message.isFromMe) 0.dp else 46.dp, end = if (message.isFromMe) 6.dp else 0.dp, bottom = 2.dp)
                        .widthIn(max = 275.dp)
                        .zIndex(1f),
                    horizontalArrangement = Arrangement.spacedBy(5.dp, if (message.isFromMe) Alignment.End else Alignment.Start),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    message.reactions.forEach { (emoji, count) ->
                        val isMine = emoji in message.myReactions
                        Surface(
                            shape = pillShape,
                            color = if (isMine) colors.brandTint else colors.elevated,
                            tonalElevation = 2.dp,
                            shadowElevation = 2.dp,
                            modifier = Modifier
                                .heightIn(min = 22.dp)
                                .border(
                                    width = if (isMine) 1.5.dp else 1.dp,
                                    color = if (isMine) colors.brandPrimary else colors.hairline,
                                    shape = pillShape,
                                )
                                .clip(pillShape)
                                .clickable { onReact(emoji) },
                        ) {
                            Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)) {
                                Text(
                                    text = if (count > 1) "$emoji $count" else emoji,
                                    fontSize = 11.5.sp,
                                    lineHeight = 14.sp,
                                    fontWeight = if (isMine) FontWeight.SemiBold else FontWeight.Normal,
                                    color = if (isMine) colors.brandPrimary else colors.inkPrimary,
                                )
                            }
                        }
                    }
                }
            }
        }
        if (displayTime.isNotBlank() || receiptStatus != null) {
            val canOpenDeliveryInfo = message.isFromMe && !message.isDeleted
            Row(
                modifier = Modifier
                    .padding(
                        top = 3.dp,
                        start = if (message.isFromMe) 0.dp else 44.dp,
                        end = if (message.isFromMe) 2.dp else 0.dp,
                    )
                    .then(
                        if (canOpenDeliveryInfo) {
                            Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .clickable(onClick = onShowDeliveryInfo)
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        } else {
                            Modifier.padding(horizontal = 2.dp)
                        },
                    ),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (displayTime.isNotBlank()) {
                    Text(
                        text = displayTime,
                        fontSize = 11.sp,
                        lineHeight = 14.sp,
                        color = colors.inkTertiary,
                    )
                }
                if (receiptStatus != null) {
                    SignalReceiptIcon(
                        status = receiptStatus,
                        bubbleColor = colors.canvas,
                        foregroundColor = if (receiptStatus == "read") colors.brandPrimary else colors.inkSecondary,
                    )
                }
            }
        }
        if (showReactionPicker && !message.isDeleted) {
            Column(
                modifier = Modifier.padding(start = if (message.isFromMe) 0.dp else 40.dp, top = 4.dp),
                horizontalAlignment = if (message.isFromMe) Alignment.End else Alignment.Start,
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Surface(
                    shape = pillShape,
                    color = colors.elevated,
                    tonalElevation = 4.dp,
                    shadowElevation = 4.dp,
                    modifier = Modifier.border(1.dp, colors.hairline, pillShape),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        quickReactions.take(6).forEach { emoji ->
                            val isMine = emoji in message.myReactions
                            Box(
                                modifier = Modifier
                                    .size(36.dp)
                                    .clip(CircleShape)
                                    .then(
                                        if (isMine) {
                                            Modifier
                                                .background(colors.brandTint)
                                                .border(1.5.dp, colors.brandPrimary, CircleShape)
                                        } else Modifier,
                                    )
                                    .clickable { onReact(emoji) },
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(text = emoji, fontSize = 22.sp)
                            }
                        }
                        Box(
                            modifier = Modifier
                                .size(32.dp)
                                .clip(CircleShape)
                                .background(colors.subtle)
                                .clickable(onClick = onOpenFullEmojiPicker),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.MoreHoriz,
                                contentDescription = "More emojis",
                                tint = colors.inkSecondary,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }
                }
                Surface(
                    shape = pillShape,
                    color = colors.elevated,
                    tonalElevation = 2.dp,
                    shadowElevation = 2.dp,
                    modifier = Modifier.border(1.dp, colors.hairline, pillShape),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Reply", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = colors.brandPrimary, modifier = Modifier.clickable(onClick = onReply))
                        if (!message.isFromMe) {
                            Text("Report", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = colors.likeRose, modifier = Modifier.clickable(onClick = onReport))
                        }
                        if (message.isFromMe) {
                            Text("Info", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = colors.brandPrimary, modifier = Modifier.clickable(onClick = onShowDeliveryInfo))
                        }
                        if (message.isFromMe && message.canEdit) {
                            Text("Edit", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = colors.brandPrimary, modifier = Modifier.clickable(onClick = onEdit))
                        }
                        if (message.isFromMe && message.canDelete) {
                            Text("Delete", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = colors.likeRose, modifier = Modifier.clickable(onClick = onDelete))
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MessageDeliveryInfoBottomSheet(
    message: ChatMessage,
    onDismiss: () -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val density = LocalDensity.current
    val is24Hour = remember(context) { DateFormat.is24HourFormat(context) }
    val dismissThresholdPx = with(density) { 64.dp.toPx() }
    var dragOffsetPx by remember(message.id) { mutableFloatStateOf(0f) }
    var isDragging by remember(message.id) { mutableStateOf(false) }
    val animatedDragOffsetPx by animateFloatAsState(
        targetValue = dragOffsetPx,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessMedium,
        ),
        label = "deliveryInfoSnapBack",
    )
    val displayedDragOffsetPx = if (isDragging) dragOffsetPx else animatedDragOffsetPx

    val receipts = message.recipientReceipts
    val readReceipts = remember(receipts) { receipts.filter { it.status == "read" } }
    val deliveredReceipts = remember(receipts) { receipts.filter { it.status == "received" } }
    val sentReceipts = remember(receipts) { receipts.filter { it.status == "sent" } }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            dismissOnBackPress = true,
            dismissOnClickOutside = true,
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
        ),
    ) {
        SyncModalSheetSystemBars()
        Box(modifier = Modifier.fillMaxSize()) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Black.copy(alpha = 0.42f))
                    .semantics { contentDescription = "Dismiss delivery info" }
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        onClick = onDismiss,
                    ),
            )
            Surface(
                shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
                color = colors.elevated,
                contentColor = colors.inkPrimary,
                tonalElevation = 6.dp,
                shadowElevation = 12.dp,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .widthIn(max = 640.dp)
                    .offset { IntOffset(0, displayedDragOffsetPx.roundToInt()) }
                    .draggable(
                        orientation = Orientation.Vertical,
                        state = rememberDraggableState { delta ->
                            dragOffsetPx = (dragOffsetPx + delta).coerceAtLeast(0f)
                        },
                        onDragStarted = { isDragging = true },
                        onDragStopped = { velocity ->
                            isDragging = false
                            if (dragOffsetPx >= dismissThresholdPx || velocity >= 600f) {
                                onDismiss()
                            } else {
                                dragOffsetPx = 0f
                            }
                        },
                    )
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        onClick = {},
                    ),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .navigationBarsPadding(),
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 12.dp, bottom = 8.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(width = 36.dp, height = 4.dp)
                                .clip(CircleShape)
                                .background(colors.hairline),
                        )
                    }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .verticalScroll(rememberScrollState())
                            .padding(horizontal = 20.dp)
                            .padding(bottom = 28.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.Top,
                        ) {
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text("Delivery info", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
                                val sentAtMs = message.sentTimestampMs ?: message.displayTimestampMs.takeIf { it > 0L } ?: message.timestampMs
                                val sentTime = formatLocalChatTime(sentAtMs, message.spacetimeTimeLabel.ifBlank { message.relativeTime }, is24Hour)
                                if (sentTime.isNotBlank()) {
                                    Text("Sent $sentTime", style = MaterialTheme.typography.labelMedium, color = colors.inkSecondary)
                                }
                            }
                            IconButton(
                                onClick = onDismiss,
                                modifier = Modifier.size(32.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Close,
                                    contentDescription = "Close delivery info",
                                    tint = colors.inkSecondary,
                                    modifier = Modifier.size(20.dp),
                                )
                            }
                        }

                        if (readReceipts.isNotEmpty()) {
                            DeliveryReceiptSection(
                                title = "Read by",
                                status = "read",
                                receipts = readReceipts,
                                is24Hour = is24Hour,
                                iconTint = colors.brandPrimary,
                                onOpenUserProfile = onOpenUserProfile,
                            )
                        }
                        if (deliveredReceipts.isNotEmpty()) {
                            DeliveryReceiptSection(
                                title = "Delivered to",
                                status = "received",
                                receipts = deliveredReceipts,
                                is24Hour = is24Hour,
                                iconTint = colors.inkSecondary,
                                onOpenUserProfile = onOpenUserProfile,
                            )
                        }
                        if (sentReceipts.isNotEmpty()) {
                            DeliveryReceiptSection(
                                title = "Sent to",
                                status = "sent",
                                receipts = sentReceipts,
                                is24Hour = is24Hour,
                                iconTint = colors.inkSecondary,
                                onOpenUserProfile = onOpenUserProfile,
                            )
                        }
                        if (readReceipts.isEmpty() && deliveredReceipts.isEmpty() && sentReceipts.isEmpty()) {
                            val fallbackStatus = resolveDeliveryInfoFallbackStatus(message)
                            val fallbackLabel = when (fallbackStatus) {
                                "read" -> "Read"
                                "received" -> "Delivered"
                                "sending" -> "Sending"
                                else -> "Sent"
                            }
                            val fallbackTs = when (fallbackStatus) {
                                "read" -> message.readTimestampMs ?: message.statusTimestampMs ?: message.displayTimestampMs
                                "received" -> message.receivedTimestampMs ?: message.statusTimestampMs ?: message.displayTimestampMs
                                else -> message.sentTimestampMs ?: message.statusTimestampMs ?: message.displayTimestampMs
                            }
                            val fallbackTime = formatLocalChatTime(fallbackTs, "", is24Hour)
                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = colors.canvas,
                                modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    SignalReceiptIcon(
                                        status = fallbackStatus,
                                        bubbleColor = colors.canvas,
                                        foregroundColor = if (fallbackStatus == "read") colors.brandPrimary else colors.inkSecondary,
                                    )
                                    Text(
                                        text = fallbackLabel,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        color = colors.inkPrimary,
                                        modifier = Modifier.weight(1f),
                                    )
                                    if (fallbackTime.isNotBlank()) {
                                        Text(
                                            text = fallbackTime,
                                            style = MaterialTheme.typography.labelMedium,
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
    }
}

@Composable
private fun DeliveryReceiptSection(
    title: String,
    status: String,
    receipts: List<MessageRecipientReceipt>,
    is24Hour: Boolean,
    iconTint: Color,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            SignalReceiptIcon(
                status = status,
                bubbleColor = colors.elevated,
                foregroundColor = iconTint,
            )
            Text(
                text = if (receipts.size > 1) "$title (${receipts.size})" else title,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                color = colors.inkSecondary,
            )
        }
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = colors.canvas,
            modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
        ) {
            Column {
                receipts.forEachIndexed { idx, r ->
                    val timeText = formatLocalChatTime(r.timestampMs, "", is24Hour)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = r.peerId.isNotBlank() || r.rootId.isNotBlank() || r.handle.isNotBlank()) {
                                onOpenUserProfile(
                                    r.peerId.takeIf { it.isNotBlank() },
                                    r.handle.takeIf { it.isNotBlank() },
                                    r.displayName.takeIf { it.isNotBlank() },
                                    r.avatarDataUrl,
                                    r.rootId.takeIf { it.isNotBlank() },
                                )
                            }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        FriendAvatar(
                            name = r.displayName.ifBlank { r.handle },
                            colorHex = r.avatarColorHex,
                            size = 34.dp,
                            avatarData = r.avatarDataUrl,
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = r.displayName.ifBlank { r.handle },
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.inkPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            val formattedHandle = r.handle.trim().let { h ->
                                when {
                                    h.isBlank() -> ""
                                    h.startsWith("@") -> h
                                    else -> "@$h"
                                }
                            }
                            if (formattedHandle.isNotBlank()) {
                                HandleWithTag(
                                    handle = formattedHandle,
                                    shortTag = r.shortTag,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = colors.inkSecondary,
                                )
                            }
                        }
                        if (timeText.isNotBlank()) {
                            Text(
                                text = timeText,
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.inkSecondary,
                            )
                        }
                    }
                    if (idx < receipts.lastIndex) {
                        HorizontalDivider(thickness = 1.dp, color = colors.hairline, modifier = Modifier.padding(start = 56.dp))
                    }
                }
            }
        }
    }
}

internal fun resolveDeliveryInfoFallbackStatus(message: ChatMessage): String {
    val normalized = message.deliveryStatus?.trim()?.lowercase()
    return when (normalized) {
        "read" -> "read"
        "received" -> "received"
        "sending" -> "sending"
        "sent" -> "sent"
        else -> "sent"
    }
}

internal fun resolveInlineReceiptStatus(message: ChatMessage): String? {
    if (!message.isFromMe || message.isDeleted) return null
    val normalized = message.deliveryStatus?.trim()?.lowercase()
    return when {
        normalized == "read" || message.recipientReceipts.any { it.status.equals("read", ignoreCase = true) } -> "read"
        normalized == "received" || message.recipientReceipts.any { it.status.equals("received", ignoreCase = true) } -> "received"
        normalized == "sent" || message.recipientReceipts.any { it.status.equals("sent", ignoreCase = true) } -> "sent"
        normalized == "sending" -> "sending"
        else -> null
    }
}

@Composable
private fun SignalReceiptIcon(
    status: String,
    bubbleColor: Color,
    modifier: Modifier = Modifier,
    foregroundColor: Color = Color.White,
) {
    val normalized = status.lowercase()
    val isSingle = normalized == "sent" || normalized == "sending"
    val widthDp = if (isSingle) 14.dp else 20.dp
    val wireColor = if (foregroundColor == Color.White) Color.White.copy(alpha = 0.94f) else foregroundColor.copy(alpha = 0.85f)
    val filledColor = if (foregroundColor == Color.White) Color.White else foregroundColor
    val description = when (normalized) {
        "read" -> "Read"
        "received" -> "Delivered"
        "sending" -> "Sending"
        else -> "Sent"
    }

    Canvas(modifier = modifier.size(widthDp, 14.dp).semantics { contentDescription = description }) {
        val u = minOf(size.width / (if (isSingle) 14f else 20f), size.height / 14f)

        fun drawCheckPath(offsetX: Float, color: Color, strokeWidth: Float) {
            val path = Path().apply {
                moveTo((4.5f + offsetX) * u, 7.2f * u)
                lineTo((6.3f + offsetX) * u, 9.0f * u)
                lineTo((9.7f + offsetX) * u, 5.3f * u)
            }
            drawPath(
                path = path,
                color = color,
                style = Stroke(width = strokeWidth * u, cap = StrokeCap.Round, join = StrokeJoin.Round),
            )
        }

        when (normalized) {
            "sending" -> {
                val pendingColor = wireColor.copy(alpha = 0.68f)
                drawCircle(color = pendingColor, radius = 5.6f * u, center = Offset(7.0f * u, 7.0f * u), style = Stroke(width = 1.25f * u))
                val clockHands = Path().apply {
                    moveTo(7.0f * u, 4.3f * u)
                    lineTo(7.0f * u, 7.0f * u)
                    lineTo(9.0f * u, 8.2f * u)
                }
                drawPath(
                    path = clockHands,
                    color = pendingColor,
                    style = Stroke(width = 1.2f * u, cap = StrokeCap.Round, join = StrokeJoin.Round),
                )
            }
            "sent" -> {
                drawCircle(color = wireColor, radius = 5.8f * u, center = Offset(7.0f * u, 7.0f * u), style = Stroke(width = 1.35f * u))
                drawCheckPath(0f, wireColor, 1.35f)
            }
            "received" -> {
                drawCircle(color = wireColor, radius = 5.8f * u, center = Offset(6.8f * u, 7.0f * u), style = Stroke(width = 1.35f * u))
                drawCheckPath(-0.2f, wireColor, 1.35f)
                drawCircle(color = bubbleColor, radius = 7.0f * u, center = Offset(13.0f * u, 7.0f * u))
                drawCircle(color = wireColor, radius = 5.8f * u, center = Offset(13.0f * u, 7.0f * u), style = Stroke(width = 1.35f * u))
                drawCheckPath(6.0f, wireColor, 1.35f)
            }
            "read" -> {
                drawCircle(color = filledColor, radius = 5.8f * u, center = Offset(6.8f * u, 7.0f * u))
                drawCheckPath(-0.2f, bubbleColor, 1.45f)
                drawCircle(color = bubbleColor, radius = 7.0f * u, center = Offset(13.0f * u, 7.0f * u))
                drawCircle(color = filledColor, radius = 5.8f * u, center = Offset(13.0f * u, 7.0f * u))
                drawCheckPath(6.0f, bubbleColor, 1.45f)
            }
        }
    }
}

private sealed interface EmojiGridItem {
    data class Header(val categoryId: String, val label: String) : EmojiGridItem
    data class Cell(val categoryId: String, val index: Int, val emoji: String) : EmojiGridItem
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun FullEmojiReactionPickerSheet(
    emojiCatalog: List<EmojiCategoryDto>,
    myReactions: List<String>,
    onEnsureCatalogLoaded: () -> Unit,
    onQueryCatalog: suspend (String) -> List<EmojiCategoryDto>?,
    onSelectEmoji: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val gridState = rememberLazyGridState()
    val coroutineScope = rememberCoroutineScope()
    var searchQuery by remember { mutableStateOf("") }
    var searchCategories by remember { mutableStateOf<List<EmojiCategoryDto>?>(null) }
    var isSearching by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        onEnsureCatalogLoaded()
    }

    LaunchedEffect(searchQuery, emojiCatalog) {
        val q = searchQuery.trim()
        if (q.isEmpty()) {
            searchCategories = null
            isSearching = false
        } else {
            isSearching = true
            delay(120L)
            val remote = onQueryCatalog(q)
            searchCategories = remote ?: emojiCatalog.mapNotNull { cat ->
                val matchesLabel = cat.label.contains(q, ignoreCase = true) || cat.id.contains(q, ignoreCase = true)
                if (matchesLabel) cat else null
            }
            isSearching = false
        }
    }

    val displayedCategories = if (searchQuery.trim().isNotEmpty()) {
        searchCategories ?: emptyList()
    } else {
        emojiCatalog
    }

    val (gridItems, categoryStartIndex, categoryIdByItemIndex) = remember(displayedCategories) {
        val items = ArrayList<EmojiGridItem>()
        val startMap = HashMap<String, Int>()
        val idAtIndex = ArrayList<String>()
        for (cat in displayedCategories) {
            if (cat.emojis.isEmpty()) continue
            startMap[cat.id] = items.size
            items.add(EmojiGridItem.Header(cat.id, cat.label))
            idAtIndex.add(cat.id)
            cat.emojis.forEachIndexed { idx, emoji ->
                items.add(EmojiGridItem.Cell(cat.id, idx, emoji))
                idAtIndex.add(cat.id)
            }
        }
        Triple(items, startMap, idAtIndex)
    }

    val activeCategoryId = categoryIdByItemIndex.getOrNull(gridState.firstVisibleItemIndex)
        ?: displayedCategories.firstOrNull()?.id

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
                .fillMaxHeight(0.75f)
                .imePadding(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("Search emoji...", color = colors.inkTertiary) },
                leadingIcon = { Icon(Icons.Rounded.Search, null, tint = colors.inkSecondary) },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { searchQuery = "" }) {
                            Icon(Icons.Rounded.Close, "Clear search", tint = colors.inkSecondary)
                        }
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp),
            )

            if (searchQuery.isBlank() && emojiCatalog.isNotEmpty()) {
                LazyRow(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(horizontal = 16.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    items(emojiCatalog, key = { it.id }) { cat ->
                        val selected = cat.id == activeCategoryId
                        Box(
                            modifier = Modifier
                                .size(36.dp)
                                .clip(CircleShape)
                                .background(if (selected) colors.brandTint else Color.Transparent)
                                .then(
                                    if (selected) Modifier.border(1.5.dp, colors.brandPrimary, CircleShape)
                                    else Modifier,
                                )
                                .clickable {
                                    categoryStartIndex[cat.id]?.let { idx ->
                                        coroutineScope.launch { gridState.animateScrollToItem(idx) }
                                    }
                                },
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(text = cat.icon, fontSize = 19.sp)
                        }
                    }
                }
                HorizontalDivider(thickness = 1.dp, color = colors.hairline)
            }

            when {
                isSearching || (searchQuery.isBlank() && emojiCatalog.isEmpty()) -> {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentAlignment = Alignment.Center,
                    ) {
                        CircularProgressIndicator(color = colors.brandPrimary, modifier = Modifier.size(28.dp))
                    }
                }
                gridItems.isEmpty() -> {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = "No emojis found",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.inkSecondary,
                        )
                    }
                }
                else -> {
                    LazyVerticalGrid(
                        columns = GridCells.Adaptive(minSize = 44.dp),
                        state = gridState,
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 28.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        items(
                            items = gridItems,
                            key = { item ->
                                when (item) {
                                    is EmojiGridItem.Header -> "hdr-${item.categoryId}"
                                    is EmojiGridItem.Cell -> "${item.categoryId}-${item.index}-${item.emoji}"
                                }
                            },
                            span = { item ->
                                when (item) {
                                    is EmojiGridItem.Header -> GridItemSpan(maxLineSpan)
                                    is EmojiGridItem.Cell -> GridItemSpan(1)
                                }
                            },
                        ) { item ->
                            when (item) {
                                is EmojiGridItem.Header -> {
                                    Text(
                                        text = item.label,
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        color = colors.inkSecondary,
                                        modifier = Modifier.padding(top = 8.dp, bottom = 4.dp),
                                    )
                                }
                                is EmojiGridItem.Cell -> {
                                    val isMine = item.emoji in myReactions
                                    Box(
                                        modifier = Modifier
                                            .size(44.dp)
                                            .clip(RoundedCornerShape(10.dp))
                                            .then(
                                                if (isMine) {
                                                    Modifier
                                                        .background(colors.brandTint)
                                                        .border(1.5.dp, colors.brandPrimary, RoundedCornerShape(10.dp))
                                                } else Modifier,
                                            )
                                            .clickable { onSelectEmoji(item.emoji) },
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        Text(text = item.emoji, fontSize = 24.sp)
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

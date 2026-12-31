package com.mycelium.app.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.automirrored.rounded.VolumeOff
import androidx.compose.material.icons.automirrored.rounded.VolumeUp
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Flag
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Favorite
import androidx.compose.material.icons.rounded.MoreHoriz
import androidx.compose.material.icons.rounded.RadioButtonChecked
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.mycelium.app.model.ALL_REPORT_CATEGORIES
import com.mycelium.app.model.ContextNoteUi
import com.mycelium.app.model.FeedPost
import com.mycelium.app.model.TribunalBallot
import com.mycelium.app.model.TribunalDiscoveryNotice
import com.mycelium.app.model.TribunalDurationPreset
import com.mycelium.app.model.TribunalInboxSnapshot
import com.mycelium.app.model.TribunalTranscriptEntry
import com.mycelium.app.model.resolveDurationInterval
import com.mycelium.app.ui.theme.LocalMyceliumColors
import com.mycelium.app.ui.util.WithheldMediaCard

@Immutable
data class ReportTarget(
    val targetKind: String, // "post" | "message" | "account"
    val entityId: String,
    val actorRootId: String = "",
    val actorHandle: String = "",
    val actorDisplayName: String = "",
    val channelId: String = "",
    val postForContextNote: FeedPost? = null,
)

@Immutable
data class BlockTarget(
    val rootId: String,
    val handle: String = "",
    val peerId: String = "",
    val displayName: String = "",
)

fun isPostAuthorMuted(
    post: FeedPost,
    mutedHandles: List<String>,
    mutedRootIds: List<String>,
): Boolean {
    if (post.isMuted) return true
    val effRoot = post.effectiveAuthorRootId
    if (effRoot.isNotBlank() && mutedRootIds.any { it.equals(effRoot, ignoreCase = true) }) return true
    val effPeer = post.effectiveAuthorPeerId
    if (effPeer.isNotBlank() && mutedRootIds.any { it.equals(effPeer, ignoreCase = true) }) return true
    val normPostHandle = com.mycelium.app.model.canonicalHandleKey(
        post.effectiveCanonicalHandle,
        post.effectiveAuthorHandle,
    )
    if (normPostHandle.isNotBlank()) {
        return mutedHandles.any {
            com.mycelium.app.model.canonicalHandleKey(null, it) == normPostHandle
        }
    }
    return false
}

@Composable
fun PostOverflowMenuButton(
    post: FeedPost,
    isAuthorMuted: Boolean = post.isMuted,
    buttonSize: Dp = 28.dp,
    iconSize: Dp = 18.dp,
    onEdit: () -> Unit = {},
    onDelete: () -> Unit = {},
    onAddContextNote: () -> Unit = {},
    onToggleMuteAuthor: () -> Unit = {},
    onBlockAuthor: () -> Unit = {},
    onBlockLocalNeighbor: () -> Unit = {},
    onReportPost: () -> Unit = {},
) {
    if (post.isDeleted) return
    val isSelf = post.isFromMe
    val hasSelfItems = post.canEdit || post.canDelete || post.canAuthorContextNote
    if (isSelf && !hasSelfItems) return

    val colors = LocalMyceliumColors.current
    var expanded by remember(post.id) { mutableStateOf(false) }
    val canAccountMuteOrBlock = !isSelf && !(post.isLocal && post.isPseudonymous) &&
        (post.effectiveAuthorRootId.isNotBlank() || post.effectiveAuthorPeerId.isNotBlank() || post.effectiveAuthorHandle.isNotBlank())

    Box {
        IconButton(onClick = { expanded = true }, modifier = Modifier.size(buttonSize)) {
            Icon(
                imageVector = Icons.Rounded.MoreHoriz,
                contentDescription = "Post options",
                tint = colors.inkSecondary,
                modifier = Modifier.size(iconSize),
            )
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            if (post.canAuthorContextNote) {
                DropdownMenuItem(
                    text = { Text("Add context note") },
                    leadingIcon = { Icon(Icons.Outlined.Info, null, modifier = Modifier.size(18.dp)) },
                    onClick = {
                        expanded = false
                        onAddContextNote()
                    },
                )
            }
            if (isSelf) {
                if (post.canEdit) {
                    DropdownMenuItem(
                        text = { Text("Edit") },
                        leadingIcon = { Icon(Icons.Outlined.Edit, null, modifier = Modifier.size(18.dp)) },
                        onClick = {
                            expanded = false
                            onEdit()
                        },
                    )
                }
                if (post.canDelete) {
                    DropdownMenuItem(
                        text = { Text("Delete", color = colors.likeRose) },
                        leadingIcon = { Icon(Icons.Outlined.Delete, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                        onClick = {
                            expanded = false
                            onDelete()
                        },
                    )
                }
            } else {
                if (canAccountMuteOrBlock) {
                    DropdownMenuItem(
                        text = { Text(if (isAuthorMuted) "Unmute" else "Mute") },
                        leadingIcon = {
                            Icon(
                                imageVector = if (isAuthorMuted) Icons.AutoMirrored.Rounded.VolumeUp else Icons.AutoMirrored.Rounded.VolumeOff,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                        },
                        onClick = {
                            expanded = false
                            onToggleMuteAuthor()
                        },
                    )
                    if (!post.isLocal) {
                        DropdownMenuItem(
                            text = { Text("Block", color = colors.likeRose) },
                            leadingIcon = { Icon(Icons.Outlined.Block, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                            onClick = {
                                expanded = false
                                onBlockAuthor()
                            },
                        )
                    }
                }
                if (post.isLocal) {
                    DropdownMenuItem(
                        text = { Text("Block & hide", color = colors.likeRose) },
                        leadingIcon = { Icon(Icons.Outlined.Block, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                        onClick = {
                            expanded = false
                            onBlockLocalNeighbor()
                        },
                    )
                }
                DropdownMenuItem(
                    text = { Text("Report…", color = colors.likeRose) },
                    leadingIcon = { Icon(Icons.Outlined.Flag, null, tint = colors.likeRose, modifier = Modifier.size(18.dp)) },
                    onClick = {
                        expanded = false
                        onReportPost()
                    },
                )
            }
        }
    }
}

@Composable
fun DmRestrictionSafetyBanner(modifier: Modifier = Modifier) {
    val colors = LocalMyceliumColors.current
    Surface(
        color = colors.subtle,
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 9.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Shield,
                    contentDescription = null,
                    tint = colors.inkSecondary,
                    modifier = Modifier.size(17.dp),
                )
                Text(
                    text = "Safety notice: This account has limited network reach following a community review.",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.inkSecondary,
                    lineHeight = 17.sp,
                    modifier = Modifier.weight(1f),
                )
            }
            HorizontalDivider(thickness = 1.dp, color = colors.hairline)
        }
    }
}

@Composable
fun ContextNoteSection(
    post: FeedPost,
    onRateContextNote: (noteId: String, postId: String, rating: String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val bridgedNote = post.contextNote
    val proposed = post.proposedContextNotes
    if (bridgedNote == null && proposed.isEmpty()) return

    val colors = LocalMyceliumColors.current
    val targetPostId = post.canonicalPostId()

    if (bridgedNote != null) {
        ContextNoteCard(
            headerTitle = "Readers added context",
            note = bridgedNote,
            onRate = { rating -> onRateContextNote(bridgedNote.noteId, targetPostId, rating) },
            modifier = modifier.padding(top = 4.dp),
        )
    } else {
        var expanded by remember(post.id, proposed.size) { mutableStateOf(false) }
        Column(
            modifier = modifier
                .fillMaxWidth()
                .padding(top = 4.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = colors.subtle,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .border(1.dp, colors.hairline, RoundedCornerShape(12.dp))
                    .clickable { expanded = !expanded },
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(7.dp),
                    ) {
                        Icon(Icons.Outlined.Info, null, tint = colors.brandPrimary, modifier = Modifier.size(16.dp))
                        Text(
                            text = "Proposed context (${proposed.size})",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.inkPrimary,
                        )
                    }
                    Icon(
                        imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = if (expanded) "Collapse proposed context" else "Expand proposed context",
                        tint = colors.inkSecondary,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
            AnimatedVisibility(visible = expanded) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    proposed.forEach { note ->
                        ContextNoteCard(
                            headerTitle = "Proposed context",
                            note = note,
                            onRate = { rating -> onRateContextNote(note.noteId, targetPostId, rating) },
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ContextNoteCard(
    headerTitle: String,
    note: ContextNoteUi,
    onRate: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = colors.subtle,
        modifier = modifier
            .fillMaxWidth()
            .border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Icon(Icons.Outlined.Info, null, tint = colors.brandPrimary, modifier = Modifier.size(16.dp))
                Text(
                    text = headerTitle,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = colors.inkPrimary,
                )
            }
            if (note.body.isNotBlank()) {
                Text(
                    text = note.body,
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.inkPrimary,
                    lineHeight = 20.sp,
                )
            }
            val cleanUrl = note.sourceUrl.trim()
            if (cleanUrl.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .clickable { openOrCopyUrl(context, cleanUrl) }
                        .padding(vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                        contentDescription = "Open source link",
                        tint = colors.brandPrimary,
                        modifier = Modifier.size(14.dp),
                    )
                    Text(
                        text = cleanUrl,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.brandPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(
                        onClick = { copyTextToClipboard(context, "Source link", cleanUrl, "Link copied") },
                        modifier = Modifier.size(24.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.ContentCopy,
                            contentDescription = "Copy source link",
                            tint = colors.inkSecondary,
                            modifier = Modifier.size(13.dp),
                        )
                    }
                }
            }
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
                itemVerticalAlignment = Alignment.CenterVertically,
            ) {
                listOf(
                    Triple("helpful", "Helpful", note.helpfulCount),
                    Triple("somewhat", "Somewhat", note.somewhatCount),
                    Triple("not_helpful", "Not helpful", note.notHelpfulCount),
                ).forEach { (key, label, count) ->
                    val selected = note.myRating?.equals(key, ignoreCase = true) == true
                    val chipText = if (count > 0) "$label ($count)" else label
                    FilterChip(
                        selected = selected,
                        onClick = { onRate(key) },
                        label = { Text(chipText, fontSize = 12.sp, maxLines = 1) },
                        shape = RoundedCornerShape(999.dp),
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = colors.brandTint,
                            selectedLabelColor = colors.brandPrimary,
                            containerColor = colors.elevated,
                            labelColor = colors.inkSecondary,
                        ),
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AddContextNoteSheet(
    post: FeedPost,
    onDismiss: () -> Unit,
    onPublish: (postId: String, body: String, sourceUrl: String) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var bodyDraft by remember(post.id) { mutableStateOf("") }
    var sourceUrlDraft by remember(post.id) { mutableStateOf("") }
    val trimmedUrl = sourceUrlDraft.trim()
    val urlValid = trimmedUrl.isEmpty() || trimmedUrl.startsWith("https://") || trimmedUrl.startsWith("http://")
    val canSubmit = bodyDraft.trim().isNotEmpty() && urlValid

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
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Add context note", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
            Text(
                text = "Helpful notes share neutral, verifiable context that readers across different perspectives find useful.",
                style = MaterialTheme.typography.bodyMedium,
                color = colors.inkSecondary,
            )
            OutlinedTextField(
                value = bodyDraft,
                onValueChange = { if (it.length <= 500) bodyDraft = it },
                modifier = Modifier
                    .fillMaxWidth()
                    .keepAboveKeyboard(16.dp),
                label = { Text("Context note") },
                placeholder = { Text("Explain helpful background or context...", color = colors.inkTertiary) },
                minLines = 3,
                maxLines = 6,
                shape = RoundedCornerShape(14.dp),
            )
            OutlinedTextField(
                value = sourceUrlDraft,
                onValueChange = { if (it.length <= 300) sourceUrlDraft = it },
                modifier = Modifier
                    .fillMaxWidth()
                    .keepAboveKeyboard(16.dp),
                label = { Text("Source link (optional)") },
                placeholder = { Text("https://...", color = colors.inkTertiary) },
                singleLine = true,
                isError = !urlValid,
                shape = RoundedCornerShape(14.dp),
            )
            if (!urlValid) {
                Text(
                    text = "Enter a link starting with https:// or leave blank.",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.likeRose,
                )
            }
            Button(
                onClick = {
                    onPublish(post.canonicalPostId(), bodyDraft.trim(), trimmedUrl)
                    onDismiss()
                },
                enabled = canSubmit,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.brandPrimary,
                    contentColor = Color.White,
                ),
            ) {
                Text("Publish Note", fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ReportBottomSheet(
    target: ReportTarget,
    onDismiss: () -> Unit,
    onSwitchToContextNote: ((FeedPost) -> Unit)? = null,
    onSubmitReport: (ReportTarget, String) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var selectedCategoryKey by remember(target) { mutableStateOf<String?>(null) }
    val groupedCategories = remember {
        ALL_REPORT_CATEGORIES.groupBy { it.groupTitle }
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
            Text(
                text = when (target.targetKind) {
                    "post" -> "Report post"
                    "message" -> "Report message"
                    else -> "Report account"
                },
                style = MaterialTheme.typography.titleLarge,
                color = colors.inkPrimary,
            )

            val noteTargetPost = target.postForContextNote
            if (target.targetKind == "post" && noteTargetPost != null && onSwitchToContextNote != null) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.brandTint,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .clickable {
                            onDismiss()
                            onSwitchToContextNote(noteTargetPost)
                        },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Outlined.Info, null, tint = colors.brandPrimary, modifier = Modifier.size(19.dp))
                        Text(
                            text = "Disagree with a claim? Add a context note",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.brandPrimary,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            groupedCategories.forEach { (groupTitle, items) ->
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = groupTitle,
                        style = MaterialTheme.typography.labelLarge,
                        color = colors.inkSecondary,
                        modifier = Modifier.padding(horizontal = 2.dp),
                    )
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = colors.subtle,
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, colors.hairline, RoundedCornerShape(16.dp)),
                    ) {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            items.forEachIndexed { idx, spec ->
                                if (idx > 0) {
                                    HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                                }
                                val selected = selectedCategoryKey == spec.key
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { selectedCategoryKey = spec.key }
                                        .padding(horizontal = 14.dp, vertical = 12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    Icon(
                                        imageVector = if (selected) Icons.Rounded.RadioButtonChecked else Icons.Rounded.RadioButtonUnchecked,
                                        contentDescription = null,
                                        tint = if (selected) colors.brandPrimary else colors.inkTertiary,
                                        modifier = Modifier.size(20.dp),
                                    )
                                    Text(
                                        text = spec.label,
                                        style = MaterialTheme.typography.bodyLarge,
                                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                                        color = colors.inkPrimary,
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (selectedCategoryKey == "self_harm") {
                CrisisSupportInlineCard(context = context)
            }

            Button(
                onClick = {
                    val key = selectedCategoryKey ?: return@Button
                    onSubmitReport(target, key)
                    onDismiss()
                },
                enabled = selectedCategoryKey != null,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.brandPrimary,
                    contentColor = Color.White,
                ),
            ) {
                Text("Submit Report", fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun CrisisSupportInlineCard(
    context: Context,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.brandTint,
        modifier = modifier
            .fillMaxWidth()
            .border(1.dp, colors.brandPrimary.copy(alpha = 0.30f), RoundedCornerShape(16.dp)),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(Icons.Rounded.Favorite, null, tint = colors.brandPrimary, modifier = Modifier.size(18.dp))
                Text(
                    text = "988 Suicide & Crisis Lifeline",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = colors.inkPrimary,
                )
            }
            Text(
                text = "Free, confidential support is available 24/7 — call or text 988",
                style = MaterialTheme.typography.bodyMedium,
                color = colors.inkPrimary,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { dialOrCopy988(context) },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                ) {
                    Icon(Icons.Rounded.Call, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Call 988", fontWeight = FontWeight.SemiBold)
                }
                OutlinedButton(
                    onClick = { copyTextToClipboard(context, "Crisis Lifeline", "988", "Copied 988") },
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                ) {
                    Icon(Icons.Rounded.ContentCopy, null, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Copy 988", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
fun CrisisSupport988Dialog(
    onDismiss: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.elevated,
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(Icons.Rounded.Favorite, null, tint = colors.brandPrimary, modifier = Modifier.size(22.dp))
                Text("988 Suicide & Crisis Lifeline", color = colors.inkPrimary)
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Free, confidential support is available 24/7 — call or text 988",
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.inkPrimary,
                )
                Text(
                    text = "If you or someone you care about is going through a difficult moment, trained counselors are ready to listen anytime.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.inkSecondary,
                )
            }
        },
        confirmButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(
                    onClick = { copyTextToClipboard(context, "Crisis Lifeline", "988", "Copied 988") },
                ) {
                    Text("Copy 988", color = colors.brandPrimary, fontWeight = FontWeight.SemiBold)
                }
                Button(
                    onClick = { dialOrCopy988(context) },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                ) {
                    Icon(Icons.Rounded.Call, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Call 988", fontWeight = FontWeight.SemiBold)
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Close", color = colors.inkSecondary)
            }
        },
    )
}

@Composable
fun ConfirmBlockAccountDialog(
    target: BlockTarget,
    onDismiss: () -> Unit,
    onConfirm: (BlockTarget) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val name = target.displayName.ifBlank { target.handle.ifBlank { "this account" } }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.elevated,
        title = { Text("Block $name?", color = colors.inkPrimary) },
        text = {
            Text(
                text = "Their messages, posts, and replies will be hidden, and they won't be able to contact you. If you unblock them later, you'll need to wait 48 hours before blocking again.",
                color = colors.inkSecondary,
            )
        },
        confirmButton = {
            TextButton(
                onClick = {
                    onConfirm(target)
                    onDismiss()
                },
            ) {
                Text("Block", color = colors.likeRose, fontWeight = FontWeight.Bold)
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
fun CommunityReviewSheet(
    inbox: TribunalInboxSnapshot,
    reviewOptedIn: Boolean,
    isLoading: Boolean = false,
    busyCaseIds: Set<String> = emptySet(),
    onRefresh: () -> Unit,
    onCommitPhase1: (caseId: String, choice: String) -> Unit,
    onCommitPhase2: (caseId: String, minDurationHours: Int, maxDurationHours: Int, isPermanent: Boolean, reachTier: Int) -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        SyncModalSheetSystemBars()
        Surface(
            color = colors.canvas,
            contentColor = colors.inkPrimary,
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding(),
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 8.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        IconButton(onClick = onDismiss) {
                            Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Close review inbox", tint = colors.inkPrimary)
                        }
                        Column {
                            Text("Community Review", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
                            if (reviewOptedIn && inbox.evaluatorStandingPct > 0) {
                                Text(
                                    text = "Reviewer standing: ${inbox.evaluatorStandingPct}%",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = colors.inkSecondary,
                                )
                            }
                        }
                    }
                    if (isLoading) {
                        CircularProgressIndicator(
                            color = colors.brandPrimary,
                            strokeWidth = 2.dp,
                            modifier = Modifier
                                .padding(end = 12.dp)
                                .size(20.dp),
                        )
                    } else {
                        IconButton(onClick = onRefresh) {
                            Icon(Icons.Rounded.Refresh, "Refresh reviews", tint = colors.inkSecondary)
                        }
                    }
                }
                HorizontalDivider(thickness = 1.dp, color = colors.hairline)

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(16.dp, 16.dp, 16.dp, 40.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp),
                ) {
                    item(key = "section-notices-hdr") {
                        Text(
                            text = "Notices about your account",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = colors.inkPrimary,
                        )
                    }

                    if (inbox.discoveryNotices.isEmpty()) {
                        item(key = "section-notices-empty") {
                            Surface(
                                shape = RoundedCornerShape(16.dp),
                                color = colors.subtle,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .border(1.dp, colors.hairline, RoundedCornerShape(16.dp)),
                            ) {
                                Text(
                                    text = "No notices about your account.",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = colors.inkSecondary,
                                    modifier = Modifier.padding(16.dp),
                                )
                            }
                        }
                    } else {
                        items(inbox.discoveryNotices, key = { "notice-${it.caseId}" }) { notice ->
                            DiscoveryNoticeCard(notice = notice)
                        }
                    }

                    item(key = "section-pending-hdr") {
                        Text(
                            text = "Pending reviews",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = colors.inkPrimary,
                            modifier = Modifier.padding(top = 6.dp),
                        )
                    }

                    if (inbox.pendingBallots.isEmpty()) {
                        item(key = "section-pending-empty") {
                            Surface(
                                shape = RoundedCornerShape(16.dp),
                                color = colors.subtle,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .border(1.dp, colors.hairline, RoundedCornerShape(16.dp)),
                            ) {
                                Text(
                                    text = if (reviewOptedIn) {
                                        "No pending reviews right now."
                                    } else {
                                        "Community review is off in Settings."
                                    },
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = colors.inkSecondary,
                                    modifier = Modifier.padding(16.dp),
                                )
                            }
                        }
                    } else {
                        items(inbox.pendingBallots, key = { "ballot-${it.caseId}" }) { ballot ->
                            TribunalBallotCard(
                                ballot = ballot,
                                isSubmitting = ballot.caseId in busyCaseIds,
                                onCommitPhase1 = { choice -> onCommitPhase1(ballot.caseId, choice) },
                                onCommitPhase2 = { minH, maxH, isPerm, tier ->
                                    onCommitPhase2(ballot.caseId, minH, maxH, isPerm, tier)
                                },
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DiscoveryNoticeCard(notice: TribunalDiscoveryNotice) {
    val colors = LocalMyceliumColors.current
    val shortCase = notice.caseId.take(8)
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = colors.subtle,
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, colors.hairline, RoundedCornerShape(18.dp)),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "Case #$shortCase",
                        style = MaterialTheme.typography.titleSmall,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = colors.inkPrimary,
                    )
                    Surface(shape = RoundedCornerShape(999.dp), color = colors.brandTint) {
                        Text(
                            text = notice.categoryLabel,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.brandPrimary,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        )
                    }
                }
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = colors.elevated,
                    border = BorderStroke(1.dp, colors.hairline),
                ) {
                    Text(
                        text = notice.status,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Medium,
                        color = colors.inkSecondary,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                    )
                }
            }

            if (notice.entries.isNotEmpty()) {
                AnonymizedTranscriptColumn(entries = notice.entries)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TribunalBallotCard(
    ballot: TribunalBallot,
    isSubmitting: Boolean = false,
    onCommitPhase1: (String) -> Unit,
    onCommitPhase2: (minDurationHours: Int, maxDurationHours: Int, isPermanent: Boolean, reachTier: Int) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val shortCase = ballot.caseId.take(8)
    var minPreset by remember(ballot.caseId) { mutableStateOf(TribunalDurationPreset.D1) }
    var maxPreset by remember(ballot.caseId) { mutableStateOf(TribunalDurationPreset.D7) }
    var selectedReachTier by remember(ballot.caseId) { mutableIntStateOf(1) }
    var localPhase1Clicked by remember(ballot.caseId, ballot.phase1Locked, isSubmitting) { mutableStateOf(false) }
    var localPhase2Clicked by remember(ballot.caseId, ballot.phase2Submitted, isSubmitting) { mutableStateOf(false) }
    val step1Busy = isSubmitting || localPhase1Clicked
    val step2Busy = isSubmitting || localPhase2Clicked

    Surface(
        shape = RoundedCornerShape(18.dp),
        color = colors.subtle,
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, colors.hairline, RoundedCornerShape(18.dp)),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Case #$shortCase",
                    style = MaterialTheme.typography.titleSmall,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = colors.inkPrimary,
                )
                Surface(shape = RoundedCornerShape(999.dp), color = colors.brandTint) {
                    Text(
                        text = ballot.categoryLabel,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.brandPrimary,
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp),
                    )
                }
            }

            if (ballot.entries.isNotEmpty()) {
                AnonymizedTranscriptColumn(entries = ballot.entries)
            }

            when {
                !ballot.phase1Locked -> {
                    HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                    Text(
                        text = "Step 1 · Did the reported behavior break community rules?",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.inkPrimary,
                    )
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = {
                                if (!step1Busy) {
                                    localPhase1Clicked = true
                                    onCommitPhase1("indict")
                                }
                            },
                            enabled = !step1Busy,
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.likeRose, contentColor = Color.White),
                        ) {
                            Text("Violation", fontWeight = FontWeight.SemiBold)
                        }
                        OutlinedButton(
                            onClick = {
                                if (!step1Busy) {
                                    localPhase1Clicked = true
                                    onCommitPhase1("exonerate")
                                }
                            },
                            enabled = !step1Busy,
                            shape = RoundedCornerShape(999.dp),
                        ) {
                            Text("No violation", fontWeight = FontWeight.SemiBold)
                        }
                        TextButton(
                            onClick = {
                                if (!step1Busy) {
                                    localPhase1Clicked = true
                                    onCommitPhase1("abstain")
                                }
                            },
                            enabled = !step1Busy,
                        ) {
                            Text("Skip", color = colors.inkSecondary, fontWeight = FontWeight.Medium)
                        }
                    }
                }

                ballot.myPhase1Choice == "indict" && !ballot.phase2Submitted -> {
                    HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                    Text(
                        text = "Step 2 · Recommended duration & reach restriction",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.inkPrimary,
                    )

                    val priorCount = ballot.priorSummary?.confirmedCount ?: 0
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = colors.elevated,
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, colors.hairline, RoundedCornerShape(12.dp)),
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = "Prior confirmed violations: $priorCount",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.inkPrimary,
                            )
                            val cats = ballot.priorSummary?.categories.orEmpty()
                            if (cats.isNotEmpty()) {
                                Text(
                                    text = "Past categories: ${cats.joinToString(", ")}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.inkSecondary,
                                )
                            }
                            ballot.priorSummary?.summaryText?.takeIf { it.isNotBlank() }?.let { txt ->
                                Text(
                                    text = txt,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.inkSecondary,
                                )
                            }
                        }
                    }

                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = "Minimum duration",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.inkSecondary,
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            TribunalDurationPreset.entries.forEach { preset ->
                                FilterChip(
                                    selected = minPreset == preset,
                                    onClick = {
                                        minPreset = preset
                                        if (maxPreset.ordinal < preset.ordinal) {
                                            maxPreset = preset
                                        }
                                    },
                                    label = { Text(preset.label, fontSize = 12.5.sp) },
                                    shape = RoundedCornerShape(999.dp),
                                    colors = FilterChipDefaults.filterChipColors(
                                        selectedContainerColor = colors.brandTint,
                                        selectedLabelColor = colors.brandPrimary,
                                        containerColor = colors.elevated,
                                        labelColor = colors.inkSecondary,
                                    ),
                                )
                            }
                        }
                    }

                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = "Maximum duration",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.inkSecondary,
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            TribunalDurationPreset.entries.forEach { preset ->
                                FilterChip(
                                    selected = maxPreset == preset,
                                    onClick = {
                                        maxPreset = preset
                                        if (minPreset.ordinal > preset.ordinal) {
                                            minPreset = preset
                                        }
                                    },
                                    label = { Text(preset.label, fontSize = 12.5.sp) },
                                    shape = RoundedCornerShape(999.dp),
                                    colors = FilterChipDefaults.filterChipColors(
                                        selectedContainerColor = colors.brandTint,
                                        selectedLabelColor = colors.brandPrimary,
                                        containerColor = colors.elevated,
                                        labelColor = colors.inkSecondary,
                                    ),
                                )
                            }
                        }
                    }

                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = "Reach restriction",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.inkSecondary,
                        )
                        val tierSpecs = listOf(
                            Triple(1, "Public spaces only", "Limits public feeds and nearby boards; keeps existing friends and private chats."),
                            Triple(2, "Freeze invites & group invitations", "Also pauses introductions and group invitations; shows a safety notice in direct chats."),
                            Triple(3, "Remove from network", "Removes account access across the network."),
                        )
                        tierSpecs.forEach { (tier, title, subtitle) ->
                            val selected = selectedReachTier == tier
                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = if (selected) colors.brandTint else colors.elevated,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(14.dp))
                                    .border(
                                        width = if (selected) 1.5.dp else 1.dp,
                                        color = if (selected) colors.brandPrimary else colors.hairline,
                                        shape = RoundedCornerShape(14.dp),
                                    )
                                    .clickable { selectedReachTier = tier },
                            ) {
                                Row(
                                    modifier = Modifier.padding(12.dp),
                                    verticalAlignment = Alignment.Top,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    Icon(
                                        imageVector = if (selected) Icons.Rounded.RadioButtonChecked else Icons.Rounded.RadioButtonUnchecked,
                                        contentDescription = null,
                                        tint = if (selected) colors.brandPrimary else colors.inkTertiary,
                                        modifier = Modifier
                                            .padding(top = 2.dp)
                                            .size(18.dp),
                                    )
                                    Column(
                                        modifier = Modifier.weight(1f),
                                        verticalArrangement = Arrangement.spacedBy(2.dp),
                                    ) {
                                        Text(
                                            text = title,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            color = colors.inkPrimary,
                                        )
                                        Text(
                                            text = subtitle,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = colors.inkSecondary,
                                        )
                                    }
                                }
                            }
                        }
                    }

                    Button(
                        onClick = {
                            if (!step2Busy) {
                                localPhase2Clicked = true
                                val resolved = resolveDurationInterval(minPreset, maxPreset)
                                onCommitPhase2(
                                    resolved.minDurationHours,
                                    resolved.maxDurationHours,
                                    resolved.isPermanent,
                                    selectedReachTier,
                                )
                            }
                        },
                        enabled = !step2Busy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(46.dp),
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.brandPrimary,
                            contentColor = Color.White,
                        ),
                    ) {
                        Icon(Icons.Rounded.Check, null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Submit Decision", fontWeight = FontWeight.SemiBold)
                    }
                }

                else -> {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(22.dp)) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(Icons.Rounded.Check, null, tint = colors.brandPrimary, modifier = Modifier.size(14.dp))
                            }
                        }
                        Text(
                            text = "Decision submitted",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.brandPrimary,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AnonymizedTranscriptColumn(entries: List<TribunalTranscriptEntry>) {
    val colors = LocalMyceliumColors.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        entries.forEachIndexed { idx, entry ->
            val isRespondent = entry.speakerLabel.equals("Respondent", ignoreCase = true)
            val cardBg = if (entry.isTarget) colors.brandTint.copy(alpha = 0.45f) else colors.canvas
            val borderClr = if (entry.isTarget) colors.brandPrimary.copy(alpha = 0.40f) else colors.hairline
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = cardBg,
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, borderClr, RoundedCornerShape(12.dp)),
            ) {
                Column(
                    modifier = Modifier.padding(11.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = entry.speakerLabel.ifBlank { "Participant ${idx + 1}" },
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = if (isRespondent) colors.likeRose else colors.inkPrimary,
                            )
                            if (entry.isTarget) {
                                Surface(shape = RoundedCornerShape(999.dp), color = colors.brandPrimary.copy(alpha = 0.14f)) {
                                    Text(
                                        text = "Reported",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = colors.brandPrimary,
                                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 1.dp),
                                    )
                                }
                            }
                        }
                        if (entry.timestampLabel.isNotBlank()) {
                            Text(
                                text = entry.timestampLabel,
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.inkTertiary,
                            )
                        }
                    }

                    if (entry.kind == "withheld_stub" || entry.hasWithheldMedia) {
                        WithheldMediaCard(isOnDarkBubble = false)
                    }
                    if (entry.body.isNotBlank() && entry.kind != "withheld_stub") {
                        Text(
                            text = entry.body,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.inkPrimary,
                            lineHeight = 20.sp,
                        )
                    }
                }
            }
        }
    }
}

private fun dialOrCopy988(context: Context) {
    val dialIntent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:988")).apply {
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    val launched = runCatching { context.startActivity(dialIntent) }.isSuccess
    if (!launched) {
        copyTextToClipboard(context, "Crisis Lifeline", "988", "Copied 988")
    }
}

private fun openOrCopyUrl(context: Context, rawUrl: String) {
    val clean = rawUrl.trim()
    if (!clean.startsWith("https://") && !clean.startsWith("http://")) {
        copyTextToClipboard(context, "Source link", clean, "Link copied")
        return
    }
    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(clean)).apply {
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    val opened = runCatching { context.startActivity(intent) }.isSuccess
    if (!opened) {
        copyTextToClipboard(context, "Source link", clean, "Link copied")
    }
}

private fun copyTextToClipboard(context: Context, label: String, text: String, toastText: String) {
    runCatching {
        context.getSystemService(ClipboardManager::class.java)
            ?.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(context, toastText, Toast.LENGTH_SHORT).show()
    }
}

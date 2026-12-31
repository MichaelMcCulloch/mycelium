package com.mycelium.app.ui.screens

import android.Manifest
import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas as AndroidCanvas
import android.graphics.Paint
import android.graphics.Rect
import android.print.pdf.PrintedPdfDocument
import android.net.Uri
import android.os.Bundle
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.print.PageRange
import android.print.PrintAttributes
import android.print.PrintDocumentAdapter
import android.print.PrintDocumentInfo
import android.print.PrintManager
import android.provider.CalendarContract
import android.text.format.DateFormat
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.outlined.CalendarToday
import androidx.compose.material.icons.outlined.ChatBubbleOutline
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Event
import androidx.compose.material.icons.outlined.Group
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.PersonAdd
import androidx.compose.material.icons.rounded.Print
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DatePicker
import androidx.compose.material3.DatePickerDialog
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
import androidx.compose.material3.SelectableDates
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TimePicker
import androidx.compose.material3.rememberDatePickerState
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.material3.rememberTimePickerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import com.mycelium.app.model.EventAttendee
import com.mycelium.app.model.FriendProfile
import com.mycelium.app.model.GatheringEvent
import com.mycelium.app.model.GroupSummary
import com.mycelium.app.model.QrMatrixData
import com.mycelium.app.ui.components.CameraQrScannerView
import com.mycelium.app.ui.components.ConfirmDeleteDialog
import com.mycelium.app.ui.components.FriendAvatar
import com.mycelium.app.ui.components.HandleWithTag
import com.mycelium.app.ui.components.KeepScreenAwakeBrightQrEffect
import com.mycelium.app.ui.components.MentionAutocompleteBar
import com.mycelium.app.ui.components.MentionCandidate
import com.mycelium.app.ui.components.MentionRichText
import com.mycelium.app.ui.components.QrMatrixCanvas
import com.mycelium.app.ui.components.SyncModalSheetSystemBars
import com.mycelium.app.ui.components.formatLocalEventTime
import com.mycelium.app.ui.components.keepAboveKeyboard
import com.mycelium.app.ui.theme.LocalMyceliumColors
import java.io.File
import java.io.FileOutputStream
import java.time.Instant
import java.time.LocalDate
import java.time.LocalTime
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlinx.coroutines.delay

@Composable
fun EventsScreen(
    events: List<GatheringEvent>,
    profiles: List<FriendProfile> = emptyList(),
    groups: List<GroupSummary> = emptyList(),
    localBoardOptedIn: Boolean = true,
    focusedEventId: String? = null,
    mentionCandidates: List<MentionCandidate> = emptyList(),
    onClearFocusedEvent: () -> Unit = {},
    onRsvp: (eventId: String, status: String) -> Unit,
    onCreateEvent: (
        title: String,
        startsUnixS: Long,
        startsLabel: String,
        description: String,
        venue: String,
        invitees: List<Pair<FriendProfile, Boolean>>,
        rsvpDeadlineMode: String,
        rsvpDeadlineOffsetS: Long,
        rsvpDeadlineUnixS: Long?,
        parentGroupId: String?,
        isLocal: Boolean,
        checkinEnabled: Boolean,
    ) -> Unit,
    onEditEvent: (
        eventId: String,
        title: String,
        description: String,
        startsUnixS: Long,
        startsLabel: String,
        location: String,
        rsvpDeadlineMode: String?,
        rsvpDeadlineOffsetS: Long?,
        rsvpDeadlineUnixS: Long?,
        checkinEnabled: Boolean?,
    ) -> Unit = { _, _, _, _, _, _, _, _, _, _ -> },
    onDeleteEvent: (eventId: String) -> Unit = {},
    onInviteToEvent: (eventId: String, invitees: List<Pair<FriendProfile, Boolean>>) -> Unit = { _, _ -> },
    onFetchEventCheckinQr: (eventId: String, onResult: (uri: String?, matrix: QrMatrixData?, error: String?) -> Unit) -> Unit = { _, cb -> cb(null, null, "Unavailable") },
    onScanEventCheckinCode: (uri: String, onResult: (ok: Boolean, message: String) -> Unit) -> Unit = { _, cb -> cb(false, "Unavailable") },
    onOpenEventChat: (GatheringEvent) -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit = { _, _, _, _, _ -> },
    onShowToast: (String) -> Unit = {},
    showBackButton: Boolean = false,
    backLabel: String = "Back",
    onBack: () -> Unit = {},
    modalDismissEpoch: Long = 0L,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    val listState = rememberLazyListState()
    var showCreateSheet by remember { mutableStateOf(false) }
    var editingEvent by remember { mutableStateOf<GatheringEvent?>(null) }
    var deletingEvent by remember { mutableStateOf<GatheringEvent?>(null) }
    var invitingEvent by remember { mutableStateOf<GatheringEvent?>(null) }
    var checkinQrEvent by remember { mutableStateOf<GatheringEvent?>(null) }
    var checkinScanEvent by remember { mutableStateOf<GatheringEvent?>(null) }
    var highlightedEventId by remember { mutableStateOf<String?>(null) }
    var lastScrolledEventId by remember { mutableStateOf<String?>(null) }
    var eventScope by remember { mutableStateOf("following") }
    val friends = remember(profiles) { profiles.filter { it.isFriend } }
    val friendIds = remember(friends) {
        buildSet {
            friends.forEach {
                if (it.id.isNotBlank()) add(it.id)
                if (it.rootId.isNotBlank()) add(it.rootId)
            }
        }
    }
    val effectiveScope = if (!localBoardOptedIn && eventScope == "local") "following" else eventScope
    val filteredEvents = remember(events, effectiveScope, localBoardOptedIn, friendIds) {
        events.filter { ev ->
            matchesEventScope(ev, effectiveScope, localBoardOptedIn, friendIds)
        }
    }

    LaunchedEffect(modalDismissEpoch) {
        if (modalDismissEpoch > 0L) {
            showCreateSheet = false
            editingEvent = null
            deletingEvent = null
            invitingEvent = null
            checkinQrEvent = null
            checkinScanEvent = null
        }
    }

    LaunchedEffect(focusedEventId, eventScope, events.size) {
        val targetId = focusedEventId?.takeIf { it.isNotBlank() } ?: run {
            lastScrolledEventId = null
            highlightedEventId = null
            return@LaunchedEffect
        }
        if (targetId == lastScrolledEventId) return@LaunchedEffect
        val targetEv = events.find { it.eventId == targetId } ?: return@LaunchedEffect
        val desiredScope = resolveEventScopeForFocus(
            targetEvent = targetEv,
            currentEffectiveScope = effectiveScope,
            localBoardOptedIn = localBoardOptedIn,
            friendIds = friendIds,
        ) ?: return@LaunchedEffect
        if (effectiveScope != desiredScope) {
            // Switch scope first; LaunchedEffect(focusedEventId, eventScope, events.size) re-runs
            // immediately after filteredEvents recomposes with the new scope.
            eventScope = desiredScope
            return@LaunchedEffect
        }
        val idx = filteredEvents.indexOfFirst { it.eventId == targetId }
        if (idx >= 0) {
            highlightedEventId = targetId
            lastScrolledEventId = targetId
            listState.animateScrollToItem(idx)
            delay(2_400L)
            if (highlightedEventId == targetId) {
                highlightedEventId = null
            }
            onClearFocusedEvent()
        }
    }

    Column(modifier = modifier.fillMaxSize().background(colors.canvas)) {
        if (showBackButton) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 6.dp, end = 16.dp, top = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                IconButton(onClick = onBack) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescription = backLabel,
                        tint = colors.inkPrimary,
                    )
                }
                Text(
                    text = backLabel,
                    style = MaterialTheme.typography.labelLarge,
                    color = colors.inkSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(onClick = onBack)
                        .padding(horizontal = 4.dp, vertical = 6.dp),
                )
            }
        }
        val scopeTabs = buildList {
            add("following" to "Following")
            add("friends" to "Friends")
            if (localBoardOptedIn) add("local" to "Local")
        }
        if (showBackButton) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Upcoming Events", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
                Button(
                    onClick = { showCreateSheet = true },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                    contentPadding = PaddingValues(14.dp, 8.dp),
                ) {
                    Icon(Icons.Rounded.Add, null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.size(4.dp))
                    Text("Create Event", fontWeight = FontWeight.SemiBold)
                }
            }
            LazyRow(
                modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                contentPadding = PaddingValues(horizontal = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(scopeTabs, key = { it.first }) { (key, label) ->
                    FilterChip(
                        selected = effectiveScope == key,
                        onClick = { eventScope = key },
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
        } else {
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
                    items(scopeTabs, key = { it.first }) { (key, label) ->
                        FilterChip(
                            selected = effectiveScope == key,
                            onClick = { eventScope = key },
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
                    onClick = { showCreateSheet = true },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                    contentPadding = PaddingValues(12.dp, 8.dp),
                ) {
                    Icon(Icons.Rounded.Add, null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.size(4.dp))
                    Text("Create Event", fontWeight = FontWeight.SemiBold, maxLines = 1, softWrap = false)
                }
            }
        }

        LazyColumn(state = listState, modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 96.dp, top = 4.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            if (filteredEvents.isEmpty()) {
                item(key = "empty-events") {
                    Surface(shape = RoundedCornerShape(22.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp).border(1.dp, colors.hairline, RoundedCornerShape(22.dp))) {
                        Column(modifier = Modifier.fillMaxWidth().padding(24.dp, 28.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(56.dp)) {
                                Box(contentAlignment = Alignment.Center) { Icon(Icons.Outlined.Event, null, tint = colors.brandPrimary, modifier = Modifier.size(28.dp)) }
                            }
                            Text(if (effectiveScope == "local") "No nearby events yet" else "No upcoming events", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary, textAlign = TextAlign.Center)
                            Button(onClick = { showCreateSheet = true }, shape = RoundedCornerShape(999.dp), colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White)) {
                                Icon(Icons.Rounded.Add, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.size(4.dp)); Text("Create Event", fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            } else {
                items(filteredEvents, key = { it.eventId }) { event ->
                    val isFocused = highlightedEventId == event.eventId
                    EventCard(
                        event = event,
                        isFocused = isFocused,
                        onRsvp = onRsvp,
                        onOpenEventChat = { onOpenEventChat(event) },
                        onInvite = { invitingEvent = event },
                        onShowCheckinQr = { checkinQrEvent = event },
                        onScanCheckin = { checkinScanEvent = event },
                        onEdit = { editingEvent = event },
                        onDelete = { deletingEvent = event },
                        onOpenUserProfile = onOpenUserProfile,
                        onShowToast = onShowToast,
                        modifier = Modifier.animateItem(),
                    )
                }
            }
        }
    }

    if (showCreateSheet) {
        CreateEventBottomSheet(
            friends = friends,
            groups = groups,
            localBoardOptedIn = localBoardOptedIn,
            mentionCandidates = mentionCandidates,
            onDismiss = { showCreateSheet = false },
            onCreate = { title, unixS, label, desc, venue, invitees, dlMode, dlOffsetS, dlUnixS, parentGroupId, isLocal, checkinEnabled ->
                onCreateEvent(title, unixS, label, desc, venue, invitees, dlMode, dlOffsetS, dlUnixS, parentGroupId, isLocal, checkinEnabled)
                showCreateSheet = false
            },
        )
    }

    editingEvent?.let { target ->
        EditEventDialog(
            event = target,
            mentionCandidates = mentionCandidates,
            onDismiss = { editingEvent = null },
            onSave = { title, description, startsUnixS, startsLabel, location, dlMode, dlOffsetS, dlUnixS, checkinEnabled ->
                onEditEvent(target.eventId, title, description, startsUnixS, startsLabel, location, dlMode, dlOffsetS, dlUnixS, checkinEnabled)
                editingEvent = null
            },
        )
    }
    checkinQrEvent?.let { target ->
        EventCheckinQrDialog(
            event = target,
            onFetchCheckinQr = onFetchEventCheckinQr,
            onShowToast = onShowToast,
            onDismiss = { checkinQrEvent = null },
        )
    }
    checkinScanEvent?.let { target ->
        EventCheckinScannerDialog(
            event = target,
            onSubmitCode = { code, cb -> onScanEventCheckinCode(code, cb) },
            onDismiss = { checkinScanEvent = null },
        )
    }
    invitingEvent?.let { target ->
        InviteToEventBottomSheet(
            event = target,
            friends = friends,
            onDismiss = { invitingEvent = null },
            onInvite = { selected ->
                onInviteToEvent(target.eventId, selected)
                invitingEvent = null
            },
        )
    }
    deletingEvent?.let { target ->
        ConfirmDeleteDialog(
            title = "Delete event?",
            message = "This will cancel and remove the event for all guests.",
            onDismiss = { deletingEvent = null },
            onConfirm = {
                onDeleteEvent(target.eventId)
                deletingEvent = null
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class, ExperimentalFoundationApi::class)
@Composable
private fun EventCard(
    event: GatheringEvent,
    isFocused: Boolean,
    onRsvp: (eventId: String, status: String) -> Unit,
    onOpenEventChat: () -> Unit,
    onInvite: () -> Unit,
    onShowCheckinQr: () -> Unit,
    onScanCheckin: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit,
    onShowToast: (String) -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val is24Hour = remember(context) { DateFormat.is24HourFormat(context) }
    val eventTimeLabel = formatLocalEventTime(event.startsUnixS, event.startsLabel, is24Hour)
    val isDeclined = event.myRsvp == "not_going" && !event.isHost && !event.isDeleted
    var declinedExpanded by remember(event.eventId, isDeclined) { mutableStateOf(isFocused) }
    LaunchedEffect(isFocused) { if (isFocused) declinedExpanded = true }

    if (isDeclined && !declinedExpanded) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.subtle,
            border = BorderStroke(1.dp, colors.hairline),
            modifier = modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .clickable { declinedExpanded = true },
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(
                        text = event.title,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.inkSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "$eventTimeLabel · Not going",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.inkTertiary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Icon(
                    imageVector = Icons.Rounded.ExpandMore,
                    contentDescription = "Expand declined event",
                    tint = colors.inkTertiary,
                    modifier = Modifier.size(20.dp),
                )
            }
        }
        return
    }

    var guestsExpanded by remember(event.eventId) { mutableStateOf(isFocused) }
    LaunchedEffect(isFocused) { if (isFocused) guestsExpanded = true }
    val isGoing = event.myRsvp == "going"
    val cleanVenue = event.revealedVenue?.removePrefix("📍")?.trim()?.takeIf { it.isNotEmpty() }
    val showAddress = cleanVenue != null && (isGoing || event.isHost)
    val totalGuests = maxOf(
        event.goingAttendees.size + (if (!event.deadlinePassed) event.maybeAttendees.size else 0) + event.notGoingAttendees.size + event.invitedAttendees.size,
        event.checkedInAttendees.size,
    )

    Surface(
        shape = RoundedCornerShape(20.dp),
        color = colors.elevated,
        modifier = modifier
            .fillMaxWidth()
            .border(if (isFocused) 2.dp else 1.dp, if (isFocused) colors.brandPrimary else colors.hairline, RoundedCornerShape(20.dp)),
    ) {
        Column {
            Box(modifier = Modifier.fillMaxWidth().background(Brush.linearGradient(listOf(Color(event.bannerStartHex), Color(event.bannerEndHex)))).padding(18.dp)) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Surface(shape = RoundedCornerShape(999.dp), color = Color.White.copy(alpha = 0.22f)) {
                                Text(eventTimeLabel, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 11.5.sp, modifier = Modifier.padding(10.dp, 4.dp))
                            }
                            if (!event.parentGroupTitle.isNullOrBlank()) {
                                Surface(shape = RoundedCornerShape(999.dp), color = Color.White.copy(alpha = 0.22f)) {
                                    Row(modifier = Modifier.padding(9.dp, 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Icon(Icons.Outlined.Group, null, tint = Color.White, modifier = Modifier.size(12.dp))
                                        Text(event.parentGroupTitle, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 11.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    }
                                }
                            } else if (event.isLocal) {
                                Surface(shape = RoundedCornerShape(999.dp), color = Color.White.copy(alpha = 0.22f)) {
                                    Row(modifier = Modifier.padding(9.dp, 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                                        Icon(Icons.Rounded.LocationOn, null, tint = Color.White, modifier = Modifier.size(12.dp))
                                        Text("Local", color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 11.5.sp)
                                    }
                                }
                            }
                            if (event.checkinEnabled && (event.checkedInCount > 0 || event.myCheckedIn)) {
                                Surface(shape = RoundedCornerShape(999.dp), color = Color.White.copy(alpha = 0.25f)) {
                                    Row(modifier = Modifier.padding(9.dp, 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Icon(Icons.Rounded.CheckCircle, null, tint = Color.White, modifier = Modifier.size(12.dp))
                                        Text(
                                            text = if (event.checkedInCount > 0) "${event.checkedInCount} checked in" else "Checked in",
                                            color = Color.White,
                                            fontWeight = FontWeight.SemiBold,
                                            fontSize = 11.5.sp,
                                        )
                                    }
                                }
                            }
                        }
                        if (isDeclined || !event.isDeleted) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                if (!event.isDeleted) {
                                    Surface(
                                        shape = CircleShape,
                                        color = Color.White.copy(alpha = 0.22f),
                                        modifier = Modifier
                                            .size(28.dp)
                                            .clip(CircleShape)
                                            .clickable {
                                                shareEventExternally(context, event, eventTimeLabel)
                                            },
                                    ) {
                                        Box(contentAlignment = Alignment.Center) {
                                            Icon(
                                                imageVector = Icons.Rounded.Share,
                                                contentDescription = "Share event",
                                                tint = Color.White,
                                                modifier = Modifier.size(15.dp),
                                            )
                                        }
                                    }
                                }
                                if (isDeclined) {
                                    Surface(
                                        shape = RoundedCornerShape(999.dp),
                                        color = Color.White.copy(alpha = 0.22f),
                                        modifier = Modifier.clip(RoundedCornerShape(999.dp)).clickable { declinedExpanded = false },
                                    ) {
                                        Row(modifier = Modifier.padding(10.dp, 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Icon(Icons.Rounded.ExpandLess, "Collapse declined event", tint = Color.White, modifier = Modifier.size(14.dp))
                                            Text("Collapse", color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 11.5.sp)
                                        }
                                    }
                                }
                                if (!event.isDeleted && event.canEdit) {
                                    Surface(
                                        shape = RoundedCornerShape(999.dp),
                                        color = Color.White.copy(alpha = 0.22f),
                                        modifier = Modifier.clip(RoundedCornerShape(999.dp)).clickable(onClick = onEdit),
                                    ) {
                                        Row(modifier = Modifier.padding(10.dp, 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Icon(Icons.Outlined.Edit, "Edit event", tint = Color.White, modifier = Modifier.size(14.dp))
                                            Text("Edit", color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 11.5.sp)
                                        }
                                    }
                                }
                                if (!event.isDeleted && event.canDelete) {
                                    Surface(
                                        shape = RoundedCornerShape(999.dp),
                                        color = colors.likeRose,
                                        modifier = Modifier.clip(RoundedCornerShape(999.dp)).clickable(onClick = onDelete),
                                    ) {
                                        Row(modifier = Modifier.padding(10.dp, 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Icon(Icons.Outlined.Delete, "Delete event", tint = Color.White, modifier = Modifier.size(14.dp))
                                            Text("Delete", color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 11.5.sp)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Text(event.title, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 20.sp)
                    val editedSuffix = if (event.isEdited && !event.isDeleted) " · Edited" else ""
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Text("Hosted by", color = Color.White.copy(alpha = 0.88f), fontSize = 13.sp)
                        Text(
                            text = event.hostDisplayName.ifBlank { event.hostHandle },
                            color = Color.White,
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                            modifier = Modifier
                                .clip(RoundedCornerShape(4.dp))
                                .clickable {
                                    onOpenUserProfile(
                                        event.hostPeerId.takeIf { it.isNotBlank() },
                                        event.hostHandle.takeIf { it.isNotBlank() },
                                        event.hostDisplayName.takeIf { it.isNotBlank() },
                                        null,
                                        event.hostRootId.takeIf { it.isNotBlank() },
                                    )
                                },
                        )
                        val countSummary = buildString {
                            append("· ${event.goingCount} going")
                            if (event.maybeCount > 0) append(" · ${event.maybeCount} maybe")
                            if (event.notGoingCount > 0) append(" · ${event.notGoingCount} not going")
                            if (event.invitedCount > 0) append(" · ${event.invitedCount} invited")
                            append(editedSuffix)
                        }
                        Text(countSummary, color = Color.White.copy(alpha = 0.9f), fontSize = 13.sp)
                    }
                }
            }
            if (event.isDeleted) {
                Box(modifier = Modifier.padding(16.dp)) {
                    Text("Event deleted", style = MaterialTheme.typography.bodyLarge, fontStyle = FontStyle.Italic, color = colors.inkTertiary)
                }
            } else {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    if (event.description.isNotBlank()) {
                        MentionRichText(
                            body = event.description,
                            spans = event.descriptionSpans,
                            style = MaterialTheme.typography.bodyLarge,
                            color = colors.inkPrimary,
                            onMentionClick = { pid, h, dn, rid -> onOpenUserProfile(pid, h, dn, null, rid) },
                        )
                    }
                    if (event.rsvpDeadlineMode != "none" && (event.rsvpDeadlineUnixS ?: 0L) > 0L) {
                        val dlLabel = formatLocalEventTime(event.rsvpDeadlineUnixS!!, "", is24Hour)
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (event.deadlinePassed) colors.likeRose.copy(alpha = 0.12f) else colors.subtle,
                            modifier = Modifier.fillMaxWidth().border(1.dp, if (event.deadlinePassed) colors.likeRose.copy(alpha = 0.35f) else colors.hairline, RoundedCornerShape(12.dp)),
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp, 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Icon(Icons.Outlined.Schedule, null, tint = if (event.deadlinePassed) colors.likeRose else colors.inkSecondary, modifier = Modifier.size(16.dp))
                                Text(
                                    text = if (event.deadlinePassed) "RSVP deadline passed ($dlLabel)" else "RSVP deadline: $dlLabel",
                                    color = if (event.deadlinePassed) colors.likeRose else colors.inkSecondary,
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.Medium,
                                )
                            }
                        }
                    }
                    val copyAddress: () -> Unit = {
                        if (cleanVenue != null) {
                            context.getSystemService(ClipboardManager::class.java)
                                ?.setPrimaryClip(ClipData.newPlainText("Address", cleanVenue))
                            onShowToast("Address copied")
                        }
                    }
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = if (showAddress) colors.addressBg else colors.subtle,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .then(
                                if (showAddress) {
                                    Modifier.combinedClickable(
                                        onClick = {
                                            val mapIntent = Intent(
                                                Intent.ACTION_VIEW,
                                                Uri.parse("geo:0,0?q=${Uri.encode(cleanVenue)}"),
                                            )
                                            try {
                                                context.startActivity(mapIntent)
                                            } catch (_: ActivityNotFoundException) {
                                                copyAddress()
                                            }
                                        },
                                        onLongClick = copyAddress,
                                    )
                                } else {
                                    Modifier
                                },
                            ),
                    ) {
                        Row(modifier = Modifier.padding(12.dp, 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Icon(Icons.Rounded.LocationOn, null, tint = if (showAddress) colors.addressInk else colors.inkSecondary, modifier = Modifier.size(18.dp))
                            Text(
                                text = when {
                                    showAddress -> cleanVenue!!
                                    event.isHost -> "Address saved for Going guests"
                                    isGoing -> "Waiting for host to unlock address…"
                                    else -> "RSVP \"Going\" to see the address"
                                },
                                color = if (showAddress) colors.addressInk else colors.inkSecondary,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 13.5.sp,
                                modifier = Modifier.weight(1f),
                            )
                            if (showAddress) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                                    contentDescription = "Open in Maps",
                                    tint = colors.addressInk,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                        }
                    }
                    if (!event.isHost && event.showRsvpChoices) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                listOf("going" to "Going", "maybe" to "Maybe", "not_going" to "Not going").forEach { (code, label) ->
                                    val selected = event.myRsvp == code
                                    val enabled = code != "maybe" || event.canRsvpMaybe
                                    Surface(
                                        shape = RoundedCornerShape(999.dp),
                                        color = if (selected) colors.brandPrimary else colors.subtle,
                                        border = if (selected) null else BorderStroke(1.dp, colors.hairline),
                                        modifier = Modifier
                                            .weight(1f)
                                            .alpha(if (enabled) 1f else 0.45f)
                                            .clip(RoundedCornerShape(999.dp))
                                            .clickable(enabled = enabled) { onRsvp(event.eventId, code) },
                                    ) {
                                        Row(modifier = Modifier.padding(vertical = 10.dp), horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
                                            if (selected) { Icon(Icons.Rounded.Check, null, tint = Color.White, modifier = Modifier.size(15.dp)); Spacer(Modifier.size(4.dp)) }
                                            Text(label, color = if (selected) Color.White else colors.inkPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, maxLines = 1)
                                        }
                                    }
                                }
                            }
                            if (!event.canRsvpMaybe) {
                                Text(
                                    text = "Maybe closed after deadline",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = colors.inkTertiary,
                                )
                            }
                        }
                    }
                    if (totalGuests > 0) {
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = colors.subtle,
                            modifier = Modifier.fillMaxWidth().border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
                        ) {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { guestsExpanded = !guestsExpanded }
                                        .padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Icon(Icons.Outlined.Group, null, tint = colors.brandPrimary, modifier = Modifier.size(18.dp))
                                        Text("Guest List ($totalGuests)", style = MaterialTheme.typography.labelLarge, color = colors.inkPrimary)
                                    }
                                    Icon(
                                        imageVector = if (guestsExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                        contentDescription = if (guestsExpanded) "Collapse guest list" else "Expand guest list",
                                        tint = colors.inkSecondary,
                                        modifier = Modifier.size(20.dp),
                                    )
                                }
                                AnimatedVisibility(visible = guestsExpanded) {
                                    Column(
                                        modifier = Modifier.fillMaxWidth().padding(start = 12.dp, end = 12.dp, bottom = 12.dp),
                                        verticalArrangement = Arrangement.spacedBy(10.dp),
                                    ) {
                                        HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                                        if (event.checkinEnabled && event.checkedInAttendees.isNotEmpty()) {
                                            AttendeeGroupSection("Checked in (${event.checkedInAttendees.size})", event.checkedInAttendees, onOpenUserProfile)
                                        }
                                        if (event.goingAttendees.isNotEmpty()) {
                                            AttendeeGroupSection("Going (${event.goingAttendees.size})", event.goingAttendees, onOpenUserProfile)
                                        }
                                        if (!event.deadlinePassed && event.maybeAttendees.isNotEmpty()) {
                                            AttendeeGroupSection("Maybe (${event.maybeAttendees.size})", event.maybeAttendees, onOpenUserProfile)
                                        }
                                        if (event.notGoingAttendees.isNotEmpty()) {
                                            AttendeeGroupSection("Not going (${event.notGoingAttendees.size})", event.notGoingAttendees, onOpenUserProfile)
                                        }
                                        if (event.invitedAttendees.isNotEmpty()) {
                                            AttendeeGroupSection("Invited (${event.invitedAttendees.size})", event.invitedAttendees, onOpenUserProfile)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if (event.checkinEnabled) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            if (event.isHost) {
                                Button(
                                    onClick = onShowCheckinQr,
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(999.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                                ) {
                                    Icon(Icons.Rounded.QrCode2, null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(
                                        text = if (event.checkedInCount > 0) "Check-In QR · ${event.checkedInCount} checked in" else "Check-In QR",
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                    )
                                }
                            } else if (event.myCheckedIn) {
                                Surface(
                                    shape = RoundedCornerShape(999.dp),
                                    color = colors.onlineGreen.copy(alpha = 0.14f),
                                    border = BorderStroke(1.dp, colors.onlineGreen.copy(alpha = 0.35f)),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp, horizontal = 14.dp),
                                        horizontalArrangement = Arrangement.Center,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Icon(Icons.Rounded.CheckCircle, null, tint = colors.onlineGreen, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text(
                                            text = if (event.checkedInCount > 1) "Checked in · ${event.checkedInCount} here" else "Checked in",
                                            color = colors.onlineGreen,
                                            fontWeight = FontWeight.SemiBold,
                                            fontSize = 13.5.sp,
                                        )
                                    }
                                }
                            } else {
                                Button(
                                    onClick = onScanCheckin,
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(999.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                                ) {
                                    Icon(Icons.Rounded.QrCodeScanner, null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Check In", fontWeight = FontWeight.SemiBold, maxLines = 1)
                                }
                            }
                        }
                    }
                    val canInviteExternal = event.canInvite && event.parentGroupId.isNullOrBlank()
                    if (canInviteExternal || event.isEventChatMember) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            if (canInviteExternal) {
                                OutlinedButton(
                                    onClick = onInvite,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(999.dp),
                                    border = BorderStroke(1.dp, colors.brandPrimary.copy(alpha = 0.45f)),
                                    colors = ButtonDefaults.outlinedButtonColors(
                                        containerColor = colors.brandTint,
                                        contentColor = colors.brandPrimary,
                                    ),
                                ) {
                                    Icon(Icons.Rounded.PersonAdd, null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Invite", fontWeight = FontWeight.SemiBold, maxLines = 1)
                                }
                            }
                            if (event.isEventChatMember) {
                                OutlinedButton(
                                    onClick = onOpenEventChat,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(999.dp),
                                ) {
                                    Icon(Icons.Outlined.ChatBubbleOutline, null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Event Chat", fontWeight = FontWeight.SemiBold, maxLines = 1)
                                }
                            }
                        }
                    }
                    OutlinedButton(
                        onClick = {
                            val calIntent = Intent(Intent.ACTION_INSERT).apply {
                                data = CalendarContract.Events.CONTENT_URI
                                putExtra(CalendarContract.Events.TITLE, event.title)
                                if (event.description.isNotBlank()) {
                                    putExtra(CalendarContract.Events.DESCRIPTION, event.description)
                                }
                                if (event.startsUnixS > 0L) {
                                    putExtra(CalendarContract.EXTRA_EVENT_BEGIN_TIME, event.startsUnixS * 1000L)
                                    putExtra(
                                        CalendarContract.EXTRA_EVENT_END_TIME,
                                        ((event.endsUnixS ?: (event.startsUnixS + 7_200L)) * 1000L),
                                    )
                                }
                                if (showAddress) {
                                    putExtra(CalendarContract.Events.EVENT_LOCATION, cleanVenue)
                                }
                            }
                            try {
                                context.startActivity(calIntent)
                            } catch (_: ActivityNotFoundException) {
                                val shared = shareEventIcsFallback(
                                    context = context,
                                    event = event,
                                    unlockedLocation = if (showAddress) cleanVenue else null,
                                )
                                if (!shared) {
                                    onShowToast("No calendar app found")
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(999.dp),
                    ) {
                        Icon(Icons.Outlined.CalendarToday, null, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Add to Calendar", fontWeight = FontWeight.SemiBold, maxLines = 1)
                    }
                    if (!event.isEventChatMember) {
                        Text(
                            text = "RSVP Going or Maybe to join Event Chat",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.inkTertiary,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AttendeeGroupSection(
    title: String,
    attendees: List<EventAttendee>,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = colors.inkSecondary)
        attendees.forEach { att ->
            val formattedHandle = att.handle.trim().let { h ->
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
                    .clickable {
                        onOpenUserProfile(
                            att.peerId.takeIf { it.isNotBlank() },
                            att.handle.takeIf { it.isNotBlank() },
                            att.displayName.takeIf { it.isNotBlank() },
                            att.avatarDataUrl,
                            att.rootId.takeIf { it.isNotBlank() },
                        )
                    }
                    .padding(vertical = 3.dp, horizontal = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                FriendAvatar(
                    name = att.displayName.ifBlank { att.handle },
                    colorHex = att.avatarColorLong,
                    size = 30.dp,
                    showOnlineDot = att.isOnline,
                    avatarData = att.avatarDataUrl,
                    dotBorderColor = colors.subtle,
                )
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = att.displayName.ifBlank { att.handle },
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.inkPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        if (att.checkedIn) {
                            Surface(shape = RoundedCornerShape(999.dp), color = colors.onlineGreen.copy(alpha = 0.14f)) {
                                Text("✓ Checked in", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = colors.onlineGreen, modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp))
                            }
                        }
                        if (att.isHost) {
                            Surface(shape = RoundedCornerShape(999.dp), color = colors.brandTint) {
                                Text("Host", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = colors.brandPrimary, modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp))
                            }
                        } else if (att.canInvite) {
                            Surface(shape = RoundedCornerShape(999.dp), color = colors.brandTint) {
                                Text("Can invite", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = colors.brandPrimary, modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp))
                            }
                        }
                    }
                    if (formattedHandle.isNotBlank()) {
                        HandleWithTag(
                            handle = formattedHandle,
                            shortTag = att.shortTag,
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.inkSecondary,
                        )
                    }
                }
                if (att.status.equals("invited", ignoreCase = true)) {
                    val isDelivered = att.inviteDelivered || att.deliveryStatus == "received"
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = if (isDelivered) colors.onlineGreen.copy(alpha = 0.14f) else colors.canvas,
                        border = if (isDelivered) null else BorderStroke(1.dp, colors.hairline),
                    ) {
                        Text(
                            text = if (isDelivered) "✓✓ Delivered" else "✓ Sent",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = if (isDelivered) colors.onlineGreen else colors.inkTertiary,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                        )
                    }
                }
            }
        }
    }
}

@SuppressLint("NewApi")
private fun defaultEventDateTime(zoneId: ZoneId = ZoneId.systemDefault()): Pair<LocalDate, LocalTime> =
    LocalDate.now(zoneId).plusDays(1) to LocalTime.of(19, 0)

@SuppressLint("NewApi")
private fun initialEventDateTime(startsUnixS: Long, zoneId: ZoneId = ZoneId.systemDefault()): Pair<LocalDate, LocalTime> {
    if (startsUnixS <= 0L) return defaultEventDateTime(zoneId)
    val zdt = Instant.ofEpochSecond(startsUnixS).atZone(zoneId)
    return zdt.toLocalDate() to LocalTime.of(zdt.hour, zdt.minute)
}

@SuppressLint("NewApi")
private fun buildEventStartPayload(
    date: LocalDate,
    time: LocalTime,
    is24Hour: Boolean,
    zoneId: ZoneId = ZoneId.systemDefault(),
): Pair<Long, String> {
    val startsUnixS = ZonedDateTime.of(date, time, zoneId).toEpochSecond()
    val formattedLabel = formatLocalEventTime(startsUnixS, "", is24Hour, zoneId)
    return startsUnixS to formattedLabel
}

@SuppressLint("NewApi")
internal fun localDateToUtcMidnightMillis(date: LocalDate): Long =
    date.atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli()

internal fun smartRelativeDeadlineOffsetSeconds(
    startsUnixS: Long,
    nowUnixS: Long = System.currentTimeMillis() / 1000L,
): Long? {
    val validPresets = RELATIVE_DEADLINE_PRESETS.filter { startsUnixS - it.first > nowUnixS }
    if (validPresets.isEmpty()) return null
    val remaining = (startsUnixS - nowUnixS).coerceAtLeast(1L)
    val target = if (remaining > 48L * 3600L) 24L * 3600L else (remaining / 2L).coerceAtLeast(3600L)
    return validPresets.minBy { kotlin.math.abs(it.first - target) }.first
}

internal data class EventTimingValidation(
    val startError: String? = null,
    val deadlineError: String? = null,
) {
    val isValid: Boolean get() = startError == null && deadlineError == null
}

internal const val ERROR_EVENT_START_IN_PAST = "Event start time cannot be in the past"
internal const val ERROR_RSVP_DEADLINE_IN_PAST = "RSVP deadline cannot be in the past"
internal const val ERROR_RSVP_DEADLINE_AFTER_START = "RSVP deadline must be before the event starts"

internal fun validateEventTiming(
    startsUnixS: Long,
    deadlineMode: String,
    relativeOffsetS: Long,
    absDeadlineUnixS: Long?,
    nowUnixS: Long,
    originalStartsUnixS: Long? = null,
    originalDeadlineMode: String? = null,
    originalRelativeOffsetS: Long? = null,
    originalAbsDeadlineUnixS: Long? = null,
): EventTimingValidation {
    val startChanged = originalStartsUnixS == null || startsUnixS / 60L != originalStartsUnixS / 60L
    val startError = if (startChanged && startsUnixS <= nowUnixS) ERROR_EVENT_START_IN_PAST else null

    val normalizedMode = deadlineMode.ifBlank { "none" }
    val deadlineChanged = originalDeadlineMode == null ||
        normalizedMode != originalDeadlineMode.ifBlank { "none" } ||
        (normalizedMode == "relative" && relativeOffsetS != originalRelativeOffsetS) ||
        (
            normalizedMode == "absolute" &&
                ((absDeadlineUnixS ?: 0L) / 60L) != ((originalAbsDeadlineUnixS ?: 0L) / 60L)
            )

    val deadlineError = if (startChanged || deadlineChanged) {
        when (normalizedMode) {
            "relative" -> {
                val dlUnixS = startsUnixS - relativeOffsetS
                when {
                    relativeOffsetS <= 0L || dlUnixS >= startsUnixS -> ERROR_RSVP_DEADLINE_AFTER_START
                    dlUnixS <= nowUnixS -> ERROR_RSVP_DEADLINE_IN_PAST
                    else -> null
                }
            }
            "absolute" -> {
                val dlUnixS = absDeadlineUnixS ?: 0L
                when {
                    dlUnixS <= 0L || dlUnixS >= startsUnixS -> ERROR_RSVP_DEADLINE_AFTER_START
                    dlUnixS <= nowUnixS -> ERROR_RSVP_DEADLINE_IN_PAST
                    else -> null
                }
            }
            else -> null
        }
    } else {
        null
    }

    return EventTimingValidation(startError = startError, deadlineError = deadlineError)
}

private fun formatOffsetLabel(offsetS: Long): String = when {
    offsetS % 86400L == 0L -> "${offsetS / 86400L}d before"
    offsetS % 3600L == 0L -> "${offsetS / 3600L}h before"
    else -> "${(offsetS / 60L).coerceAtLeast(1L)}m before"
}

private val RELATIVE_DEADLINE_PRESETS: List<Pair<Long, String>> = listOf(
    1L * 3600L to "1h before",
    6L * 3600L to "6h before",
    12L * 3600L to "12h before",
    24L * 3600L to "24h before",
    48L * 3600L to "48h before",
)

@SuppressLint("NewApi")
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RsvpDeadlineEditor(
    deadlineMode: String,
    relativeOffsetS: Long,
    absoluteDate: LocalDate,
    absoluteTime: LocalTime,
    is24Hour: Boolean,
    startsUnixS: Long,
    nowUnixS: Long,
    minDateMillis: Long? = null,
    maxDateMillis: Long? = null,
    errorText: String? = null,
    initiallyExpanded: Boolean = true,
    onModeChange: (String) -> Unit,
    onRelativeOffsetChange: (Long) -> Unit,
    onAbsoluteDateChange: (LocalDate) -> Unit,
    onAbsoluteTimeChange: (LocalTime) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    var expanded by remember { mutableStateOf(initiallyExpanded) }
    val summary = remember(deadlineMode, relativeOffsetS, absoluteDate, absoluteTime, is24Hour) {
        when (deadlineMode) {
            "none" -> "None"
            "relative" -> formatOffsetLabel(relativeOffsetS)
            "absolute" -> {
                val unixS = ZonedDateTime.of(absoluteDate, absoluteTime, ZoneId.systemDefault()).toEpochSecond()
                formatLocalEventTime(unixS, "Custom", is24Hour)
            }
            else -> "None"
        }
    }
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = colors.subtle,
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .border(1.dp, colors.hairline, RoundedCornerShape(14.dp)),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded }
                    .padding(horizontal = 12.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Outlined.Schedule, null, tint = colors.brandPrimary, modifier = Modifier.size(18.dp))
                    Text("RSVP deadline", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, color = colors.inkPrimary)
                }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(summary, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = colors.brandPrimary, maxLines = 1)
                    Icon(
                        imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = if (expanded) "Collapse RSVP deadline" else "Expand RSVP deadline",
                        tint = colors.inkSecondary,
                        modifier = Modifier.size(20.dp),
                    )
                }
            }
            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(start = 12.dp, end = 12.dp, bottom = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    HorizontalDivider(thickness = 1.dp, color = colors.hairline)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("relative" to "Relative to start", "absolute" to "Specific date & time", "none" to "No deadline").forEach { (mode, label) ->
                            FilterChip(
                                selected = deadlineMode == mode,
                                onClick = { onModeChange(mode) },
                                label = { Text(label, maxLines = 1) },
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
                    when (deadlineMode) {
                        "relative" -> {
                            val options = remember(relativeOffsetS) {
                                if (relativeOffsetS > 0L && RELATIVE_DEADLINE_PRESETS.none { it.first == relativeOffsetS }) {
                                    (RELATIVE_DEADLINE_PRESETS + (relativeOffsetS to formatOffsetLabel(relativeOffsetS))).sortedBy { it.first }
                                } else RELATIVE_DEADLINE_PRESETS
                            }
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                options.forEach { (offsetS, label) ->
                                    val presetAllowed = startsUnixS - offsetS > nowUnixS
                                    FilterChip(
                                        selected = relativeOffsetS == offsetS,
                                        enabled = presetAllowed,
                                        onClick = { onRelativeOffsetChange(offsetS) },
                                        label = { Text(label, fontSize = 12.sp) },
                                        shape = RoundedCornerShape(999.dp),
                                        colors = FilterChipDefaults.filterChipColors(
                                            selectedContainerColor = colors.brandPrimary,
                                            selectedLabelColor = Color.White,
                                            containerColor = colors.elevated,
                                            labelColor = colors.inkSecondary,
                                        ),
                                    )
                                }
                            }
                        }
                        "absolute" -> {
                            EventWhenPickerField(
                                label = "Deadline Date & Time",
                                selectedDate = absoluteDate,
                                selectedTime = absoluteTime,
                                is24Hour = is24Hour,
                                minDateMillis = minDateMillis,
                                maxDateMillis = maxDateMillis,
                                onDateSelected = onAbsoluteDateChange,
                                onTimeSelected = onAbsoluteTimeChange,
                            )
                        }
                    }
                }
            }
            if (!errorText.isNullOrBlank()) {
                Text(
                    text = errorText,
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.likeRose,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                )
            }
        }
    }
}

@SuppressLint("NewApi")
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun EventWhenPickerField(
    selectedDate: LocalDate,
    selectedTime: LocalTime,
    is24Hour: Boolean,
    onDateSelected: (LocalDate) -> Unit,
    onTimeSelected: (LocalTime) -> Unit,
    label: String = "When",
    minDateMillis: Long? = null,
    maxDateMillis: Long? = null,
    errorText: String? = null,
) {
    val colors = LocalMyceliumColors.current
    var showDatePicker by remember { mutableStateOf(false) }
    var showTimePicker by remember { mutableStateOf(false) }

    val dateLabel = remember(selectedDate) {
        val pattern = if (selectedDate.year == LocalDate.now().year) "EEE, MMM d" else "MMM d, yyyy"
        DateTimeFormatter.ofPattern(pattern, Locale.getDefault()).format(selectedDate)
    }
    val timeLabel = remember(selectedTime, is24Hour) {
        DateTimeFormatter.ofPattern(if (is24Hour) "HH:mm" else "h:mm a", Locale.getDefault()).format(selectedTime)
    }

    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = colors.inkSecondary)
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = colors.subtle,
                modifier = Modifier
                    .weight(1.25f)
                    .border(1.dp, colors.hairline, RoundedCornerShape(14.dp))
                    .clip(RoundedCornerShape(14.dp))
                    .clickable { showDatePicker = true },
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Icon(Icons.Outlined.Event, contentDescription = "Select date", tint = colors.brandPrimary, modifier = Modifier.size(18.dp))
                    Text(dateLabel, color = colors.inkPrimary, fontSize = 13.5.sp, maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                }
            }
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = colors.subtle,
                modifier = Modifier
                    .weight(0.85f)
                    .border(1.dp, colors.hairline, RoundedCornerShape(14.dp))
                    .clip(RoundedCornerShape(14.dp))
                    .clickable { showTimePicker = true },
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Icon(Icons.Outlined.Schedule, contentDescription = "Select time", tint = colors.brandPrimary, modifier = Modifier.size(18.dp))
                    Text(timeLabel, color = colors.inkPrimary, fontSize = 13.5.sp, maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                }
            }
        }
        if (!errorText.isNullOrBlank()) {
            Text(
                text = errorText,
                style = MaterialTheme.typography.labelSmall,
                color = colors.likeRose,
            )
        }
    }

    if (showDatePicker) {
        val initialUtcMillis = remember(selectedDate) {
            localDateToUtcMidnightMillis(selectedDate)
        }
        val selectableDates = remember(minDateMillis, maxDateMillis) {
            object : SelectableDates {
                override fun isSelectableDate(utcTimeMillis: Long): Boolean {
                    if (minDateMillis != null && utcTimeMillis < minDateMillis) return false
                    if (maxDateMillis != null && utcTimeMillis > maxDateMillis) return false
                    return true
                }

                override fun isSelectableYear(year: Int): Boolean {
                    val minYear = minDateMillis?.let { Instant.ofEpochMilli(it).atZone(ZoneOffset.UTC).year }
                    val maxYear = maxDateMillis?.let { Instant.ofEpochMilli(it).atZone(ZoneOffset.UTC).year }
                    if (minYear != null && year < minYear) return false
                    if (maxYear != null && year > maxYear) return false
                    return true
                }
            }
        }
        val datePickerState = rememberDatePickerState(
            initialSelectedDateMillis = initialUtcMillis,
            selectableDates = selectableDates,
        )
        DatePickerDialog(
            onDismissRequest = { showDatePicker = false },
            confirmButton = {
                TextButton(onClick = {
                    datePickerState.selectedDateMillis?.let { utcMillis ->
                        onDateSelected(Instant.ofEpochMilli(utcMillis).atZone(ZoneOffset.UTC).toLocalDate())
                    }
                    showDatePicker = false
                }) {
                    Text("OK", color = colors.brandPrimary, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDatePicker = false }) {
                    Text("Cancel", color = colors.inkSecondary)
                }
            },
        ) {
            DatePicker(state = datePickerState)
        }
    }

    if (showTimePicker) {
        val timePickerState = rememberTimePickerState(
            initialHour = selectedTime.hour,
            initialMinute = selectedTime.minute,
            is24Hour = is24Hour,
        )
        AlertDialog(
            onDismissRequest = { showTimePicker = false },
            containerColor = colors.elevated,
            title = { Text("Select Time", color = colors.inkPrimary) },
            text = {
                Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    TimePicker(state = timePickerState)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    onTimeSelected(LocalTime.of(timePickerState.hour, timePickerState.minute))
                    showTimePicker = false
                }) {
                    Text("OK", color = colors.brandPrimary, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showTimePicker = false }) {
                    Text("Cancel", color = colors.inkSecondary)
                }
            },
        )
    }
}

@Composable
private fun InviteePickerSection(
    friends: List<FriendProfile>,
    selectedMap: Map<String, Boolean>,
    allowDelegationToggle: Boolean,
    onToggleSelect: (FriendProfile) -> Unit,
    onToggleCanInvite: (FriendProfile, Boolean) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = if (selectedMap.isEmpty()) "Invite Friends (optional)" else "Invite Friends (${selectedMap.size} selected)",
            style = MaterialTheme.typography.labelMedium,
            color = colors.inkSecondary,
        )
        if (friends.isEmpty()) {
            Text("No available friends to invite.", style = MaterialTheme.typography.bodySmall, color = colors.inkTertiary)
        } else {
            Column(
                modifier = Modifier.fillMaxWidth().heightIn(max = 220.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                friends.forEach { friend ->
                    val isSelected = friend.id in selectedMap
                    val canInvite = selectedMap[friend.id] == true
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = if (isSelected) colors.brandTint else colors.subtle,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .border(1.dp, if (isSelected) colors.brandPrimary else colors.hairline, RoundedCornerShape(14.dp))
                            .clickable { onToggleSelect(friend) },
                    ) {
                        Column(modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                FriendAvatar(friend.displayName, friend.avatarColorHex, size = 34.dp, avatarData = friend.avatarDataUrl)
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(friend.displayName, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    HandleWithTag(
                                        handle = friend.handle,
                                        shortTag = friend.shortTag,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = colors.inkSecondary,
                                    )
                                }
                                Checkbox(
                                    checked = isSelected,
                                    onCheckedChange = { onToggleSelect(friend) },
                                    colors = CheckboxDefaults.colors(checkedColor = colors.brandPrimary, uncheckedColor = colors.inkSecondary, checkmarkColor = Color.White),
                                )
                            }
                            if (isSelected && allowDelegationToggle) {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(start = 44.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text("Can invite others", style = MaterialTheme.typography.labelSmall, color = colors.inkSecondary)
                                    Switch(
                                        checked = canInvite,
                                        onCheckedChange = { onToggleCanInvite(friend, it) },
                                        colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = colors.brandPrimary),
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

@SuppressLint("NewApi")
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun CreateEventBottomSheet(
    friends: List<FriendProfile>,
    groups: List<GroupSummary> = emptyList(),
    localBoardOptedIn: Boolean = true,
    initialParentGroupId: String? = null,
    mentionCandidates: List<MentionCandidate>,
    onDismiss: () -> Unit,
    onCreate: (
        title: String,
        startsUnixS: Long,
        startsLabel: String,
        description: String,
        venue: String,
        invitees: List<Pair<FriendProfile, Boolean>>,
        rsvpDeadlineMode: String,
        rsvpDeadlineOffsetS: Long,
        rsvpDeadlineUnixS: Long?,
        parentGroupId: String?,
        isLocal: Boolean,
        checkinEnabled: Boolean,
    ) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val is24Hour = remember(context) { DateFormat.is24HourFormat(context) }
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val zoneId = remember { ZoneId.systemDefault() }
    val todayUtcMillis = remember(zoneId) { localDateToUtcMidnightMillis(LocalDate.now(zoneId)) }
    val initialDateTime = remember { defaultEventDateTime(zoneId) }
    val initialStartsUnix = remember { ZonedDateTime.of(initialDateTime.first, initialDateTime.second, zoneId).toEpochSecond() }
    var nowUnixS by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    val initialSmartOffset = remember { smartRelativeDeadlineOffsetSeconds(initialStartsUnix, nowUnixS) }
    var title by remember { mutableStateOf("") }
    var selectedDate by remember { mutableStateOf(initialDateTime.first) }
    var selectedTime by remember { mutableStateOf(initialDateTime.second) }
    var description by remember { mutableStateOf("") }
    var venue by remember { mutableStateOf("") }
    var selectedInvitees by remember { mutableStateOf<Map<String, Boolean>>(emptyMap()) }
    var selectedGroupId by remember(initialParentGroupId) { mutableStateOf(initialParentGroupId) }
    var isLocalEvent by remember { mutableStateOf(false) }
    var checkinEnabled by remember { mutableStateOf(false) }
    var deadlineMode by remember { mutableStateOf(if (initialSmartOffset != null) "relative" else "none") }
    var relativeOffsetS by remember { mutableLongStateOf(initialSmartOffset ?: 3600L) }
    var absDeadlineDate by remember { mutableStateOf(initialDateTime.first) }
    var absDeadlineTime by remember { mutableStateOf(LocalTime.of(12, 0)) }
    val startsUnixS = remember(selectedDate, selectedTime, zoneId) {
        ZonedDateTime.of(selectedDate, selectedTime, zoneId).toEpochSecond()
    }
    val absDeadlineUnixS = remember(deadlineMode, absDeadlineDate, absDeadlineTime, zoneId) {
        if (deadlineMode == "absolute") {
            ZonedDateTime.of(absDeadlineDate, absDeadlineTime, zoneId).toEpochSecond()
        } else {
            null
        }
    }
    val timingValidation = remember(startsUnixS, deadlineMode, relativeOffsetS, absDeadlineUnixS, nowUnixS) {
        validateEventTiming(
            startsUnixS = startsUnixS,
            deadlineMode = deadlineMode,
            relativeOffsetS = relativeOffsetS,
            absDeadlineUnixS = absDeadlineUnixS,
            nowUnixS = nowUnixS,
        )
    }

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState, containerColor = colors.elevated, contentColor = colors.inkPrimary) {
        SyncModalSheetSystemBars()
        Column(modifier = Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(bottom = 28.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Create Event", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary)
            OutlinedTextField(title, { title = it }, Modifier.fillMaxWidth().keepAboveKeyboard(16.dp), label = { Text("Event title") }, placeholder = { Text("Taco Night & Board Games") }, singleLine = true, shape = RoundedCornerShape(14.dp))
            EventWhenPickerField(
                selectedDate = selectedDate,
                selectedTime = selectedTime,
                is24Hour = is24Hour,
                minDateMillis = todayUtcMillis,
                errorText = timingValidation.startError,
                onDateSelected = {
                    selectedDate = it
                    nowUnixS = System.currentTimeMillis() / 1000L
                },
                onTimeSelected = {
                    selectedTime = it
                    nowUnixS = System.currentTimeMillis() / 1000L
                },
            )
            OutlinedTextField(venue, { venue = it }, Modifier.fillMaxWidth().keepAboveKeyboard(16.dp), label = { Text("Address") }, placeholder = { Text("123 Cedar St, Apt 2A") }, singleLine = true, shape = RoundedCornerShape(14.dp))
            OutlinedTextField(description, { description = it }, Modifier.fillMaxWidth().keepAboveKeyboard(16.dp), label = { Text("Details") }, placeholder = { Text("What should friends know?") }, maxLines = 4, shape = RoundedCornerShape(14.dp))
            MentionAutocompleteBar(
                draft = description,
                candidates = mentionCandidates,
                onSelectMention = { description = it },
                modifier = Modifier.clip(RoundedCornerShape(12.dp)),
            )
            RsvpDeadlineEditor(
                deadlineMode = deadlineMode,
                relativeOffsetS = relativeOffsetS,
                absoluteDate = absDeadlineDate,
                absoluteTime = absDeadlineTime,
                is24Hour = is24Hour,
                startsUnixS = startsUnixS,
                nowUnixS = nowUnixS,
                minDateMillis = todayUtcMillis,
                maxDateMillis = localDateToUtcMidnightMillis(selectedDate),
                errorText = timingValidation.deadlineError,
                initiallyExpanded = false,
                onModeChange = {
                    deadlineMode = it
                    nowUnixS = System.currentTimeMillis() / 1000L
                },
                onRelativeOffsetChange = {
                    relativeOffsetS = it
                    nowUnixS = System.currentTimeMillis() / 1000L
                },
                onAbsoluteDateChange = {
                    absDeadlineDate = it
                    nowUnixS = System.currentTimeMillis() / 1000L
                },
                onAbsoluteTimeChange = {
                    absDeadlineTime = it
                    nowUnixS = System.currentTimeMillis() / 1000L
                },
            )
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = colors.subtle,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .border(1.dp, colors.hairline, RoundedCornerShape(14.dp))
                    .clickable { checkinEnabled = !checkinEnabled },
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(Icons.Rounded.QrCode2, null, tint = colors.brandPrimary, modifier = Modifier.size(20.dp))
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("Enable venue QR check-in", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = colors.inkPrimary)
                        Text("Let guests scan a QR code at the door to check in.", style = MaterialTheme.typography.bodySmall, color = colors.inkSecondary)
                    }
                    Switch(
                        checked = checkinEnabled,
                        onCheckedChange = { checkinEnabled = it },
                        colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = colors.brandPrimary),
                    )
                }
            }
            if (groups.isNotEmpty() || localBoardOptedIn) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Audience", style = MaterialTheme.typography.labelMedium, color = colors.inkSecondary)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilterChip(
                            selected = selectedGroupId == null && !isLocalEvent,
                            onClick = { selectedGroupId = null; isLocalEvent = false },
                            label = { Text("Friends", maxLines = 1) },
                            shape = RoundedCornerShape(999.dp),
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = colors.brandTint,
                                selectedLabelColor = colors.brandPrimary,
                                containerColor = colors.subtle,
                                labelColor = colors.inkSecondary,
                            ),
                        )
                        groups.forEach { grp ->
                            FilterChip(
                                selected = selectedGroupId == grp.id && !isLocalEvent,
                                onClick = { selectedGroupId = grp.id; isLocalEvent = false },
                                leadingIcon = { Icon(Icons.Outlined.Group, null, modifier = Modifier.size(15.dp)) },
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
                                selected = isLocalEvent,
                                onClick = { isLocalEvent = true; selectedGroupId = null },
                                leadingIcon = { Icon(Icons.Rounded.LocationOn, null, modifier = Modifier.size(15.dp)) },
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
            }
            if (selectedGroupId == null && !isLocalEvent) {
                InviteePickerSection(
                    friends = friends,
                    selectedMap = selectedInvitees,
                    allowDelegationToggle = true,
                    onToggleSelect = { f ->
                        selectedInvitees = if (f.id in selectedInvitees) selectedInvitees - f.id else selectedInvitees + (f.id to false)
                    },
                    onToggleCanInvite = { f, canInv ->
                        selectedInvitees = selectedInvitees + (f.id to canInv)
                    },
                )
            }
            Button(
                onClick = {
                    val liveNow = System.currentTimeMillis() / 1000L
                    val (builtStartsUnixS, formattedLabel) = buildEventStartPayload(selectedDate, selectedTime, is24Hour, zoneId)
                    val builtAbsUnixS = if (deadlineMode == "absolute") {
                        ZonedDateTime.of(absDeadlineDate, absDeadlineTime, zoneId).toEpochSecond()
                    } else null
                    val liveCheck = validateEventTiming(
                        startsUnixS = builtStartsUnixS,
                        deadlineMode = deadlineMode,
                        relativeOffsetS = relativeOffsetS,
                        absDeadlineUnixS = builtAbsUnixS,
                        nowUnixS = liveNow,
                    )
                    if (!liveCheck.isValid) {
                        nowUnixS = liveNow
                        return@Button
                    }
                    val inviteeList = if (selectedGroupId == null && !isLocalEvent) {
                        friends.mapNotNull { f -> selectedInvitees[f.id]?.let { canInv -> f to canInv } }
                    } else emptyList()
                    val effOffset = if (deadlineMode == "relative") relativeOffsetS else 0L
                    onCreate(title, builtStartsUnixS, formattedLabel, description, venue, inviteeList, deadlineMode, effOffset, builtAbsUnixS, selectedGroupId, isLocalEvent, checkinEnabled)
                },
                enabled = title.isNotBlank() && venue.isNotBlank() && timingValidation.isValid,
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
            ) { Text("Publish Event", fontWeight = FontWeight.SemiBold) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun InviteToEventBottomSheet(
    event: GatheringEvent,
    friends: List<FriendProfile>,
    onDismiss: () -> Unit,
    onInvite: (List<Pair<FriendProfile, Boolean>>) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val alreadyAuthorized = remember(event) {
        buildSet {
            if (event.hostPeerId.isNotBlank()) add(event.hostPeerId)
            if (event.hostRootId.isNotBlank()) add(event.hostRootId)
            for (a in event.attendees) {
                if (a.peerId.isNotBlank()) add(a.peerId)
                if (a.rootId.isNotBlank()) add(a.rootId)
            }
        }
    }
    val eligibleFriends = remember(friends, alreadyAuthorized) {
        friends.filter { f -> f.id !in alreadyAuthorized && (f.rootId.isBlank() || f.rootId !in alreadyAuthorized) }
    }
    var selectedInvitees by remember(event.eventId) { mutableStateOf<Map<String, Boolean>>(emptyMap()) }

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState, containerColor = colors.elevated, contentColor = colors.inkPrimary) {
        SyncModalSheetSystemBars()
        Column(modifier = Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(bottom = 28.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Invite to ${event.title}", style = MaterialTheme.typography.titleLarge, color = colors.inkPrimary, maxLines = 2, overflow = TextOverflow.Ellipsis)
            InviteePickerSection(
                friends = eligibleFriends,
                selectedMap = selectedInvitees,
                allowDelegationToggle = event.isHost,
                onToggleSelect = { f ->
                    selectedInvitees = if (f.id in selectedInvitees) selectedInvitees - f.id else selectedInvitees + (f.id to false)
                },
                onToggleCanInvite = { f, canInv ->
                    if (event.isHost) selectedInvitees = selectedInvitees + (f.id to canInv)
                },
            )
            Button(
                onClick = {
                    val list = eligibleFriends.mapNotNull { f -> selectedInvitees[f.id]?.let { canInv -> f to (event.isHost && canInv) } }
                    onInvite(list)
                },
                enabled = selectedInvitees.isNotEmpty(),
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
            ) {
                Icon(Icons.Rounded.PersonAdd, null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(if (selectedInvitees.size == 1) "Send Invite" else "Send Invites", fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@SuppressLint("NewApi")
@Composable
private fun EditEventDialog(
    event: GatheringEvent,
    mentionCandidates: List<MentionCandidate>,
    onDismiss: () -> Unit,
    onSave: (
        title: String,
        description: String,
        startsUnixS: Long,
        startsLabel: String,
        location: String,
        rsvpDeadlineMode: String,
        rsvpDeadlineOffsetS: Long,
        rsvpDeadlineUnixS: Long?,
        checkinEnabled: Boolean,
    ) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val is24Hour = remember(context) { DateFormat.is24HourFormat(context) }
    val zoneId = remember { ZoneId.systemDefault() }
    val todayUtcMillis = remember(zoneId) { localDateToUtcMidnightMillis(LocalDate.now(zoneId)) }
    val initialDateTime = remember(event.eventId, event.startsUnixS, zoneId) { initialEventDateTime(event.startsUnixS, zoneId) }
    val originalStartsUnixS = remember(event.eventId, initialDateTime, zoneId) {
        ZonedDateTime.of(initialDateTime.first, initialDateTime.second, zoneId).toEpochSecond()
    }
    var nowUnixS by remember(event.eventId) { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    val originalDeadlineMode = remember(event.eventId) { event.rsvpDeadlineMode.ifBlank { "none" } }
    val initialSmartOffset = remember(event.eventId, event.startsUnixS) {
        smartRelativeDeadlineOffsetSeconds(event.startsUnixS, nowUnixS) ?: 3600L
    }
    val originalRelativeOffsetS = remember(event.eventId) {
        if (event.rsvpDeadlineOffsetS > 0L) event.rsvpDeadlineOffsetS else initialSmartOffset
    }
    val initialAbs = remember(event.eventId, event.rsvpDeadlineUnixS, zoneId) {
        val ts = event.rsvpDeadlineUnixS?.takeIf { it > 0L } ?: (event.startsUnixS - 3600L).coerceAtLeast(0L)
        initialEventDateTime(ts, zoneId)
    }
    val originalAbsDeadlineUnixS = remember(event.eventId, initialAbs, zoneId) {
        ZonedDateTime.of(initialAbs.first, initialAbs.second, zoneId).toEpochSecond()
    }

    var title by remember(event.eventId) { mutableStateOf(event.title) }
    var selectedDate by remember(event.eventId) { mutableStateOf(initialDateTime.first) }
    var selectedTime by remember(event.eventId) { mutableStateOf(initialDateTime.second) }
    var location by remember(event.eventId) { mutableStateOf(event.revealedVenue?.removePrefix("📍")?.trim().orEmpty()) }
    var description by remember(event.eventId) { mutableStateOf(event.description) }
    var deadlineMode by remember(event.eventId) { mutableStateOf(originalDeadlineMode) }
    var relativeOffsetS by remember(event.eventId) { mutableLongStateOf(originalRelativeOffsetS) }
    var absDeadlineDate by remember(event.eventId) { mutableStateOf(initialAbs.first) }
    var absDeadlineTime by remember(event.eventId) { mutableStateOf(initialAbs.second) }
    var checkinEnabled by remember(event.eventId) { mutableStateOf(event.checkinEnabled) }

    val startsUnixS = remember(selectedDate, selectedTime, zoneId) {
        ZonedDateTime.of(selectedDate, selectedTime, zoneId).toEpochSecond()
    }
    val absDeadlineUnixS = remember(deadlineMode, absDeadlineDate, absDeadlineTime, zoneId) {
        if (deadlineMode == "absolute") {
            ZonedDateTime.of(absDeadlineDate, absDeadlineTime, zoneId).toEpochSecond()
        } else {
            null
        }
    }
    val timingValidation = remember(
        startsUnixS,
        deadlineMode,
        relativeOffsetS,
        absDeadlineUnixS,
        nowUnixS,
        originalStartsUnixS,
        originalDeadlineMode,
        originalRelativeOffsetS,
        originalAbsDeadlineUnixS,
    ) {
        validateEventTiming(
            startsUnixS = startsUnixS,
            deadlineMode = deadlineMode,
            relativeOffsetS = relativeOffsetS,
            absDeadlineUnixS = absDeadlineUnixS,
            nowUnixS = nowUnixS,
            originalStartsUnixS = originalStartsUnixS,
            originalDeadlineMode = originalDeadlineMode,
            originalRelativeOffsetS = originalRelativeOffsetS,
            originalAbsDeadlineUnixS = originalAbsDeadlineUnixS,
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(decorFitsSystemWindows = false),
        modifier = Modifier.statusBarsPadding().navigationBarsPadding().imePadding(),
        containerColor = colors.elevated,
        title = { Text("Edit Event", color = colors.inkPrimary) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedTextField(title, { title = it }, Modifier.fillMaxWidth().keepAboveKeyboard(16.dp), label = { Text("Event title") }, singleLine = true, shape = RoundedCornerShape(14.dp))
                EventWhenPickerField(
                    selectedDate = selectedDate,
                    selectedTime = selectedTime,
                    is24Hour = is24Hour,
                    minDateMillis = todayUtcMillis,
                    errorText = timingValidation.startError,
                    onDateSelected = {
                        selectedDate = it
                        nowUnixS = System.currentTimeMillis() / 1000L
                    },
                    onTimeSelected = {
                        selectedTime = it
                        nowUnixS = System.currentTimeMillis() / 1000L
                    },
                )
                OutlinedTextField(location, { location = it }, Modifier.fillMaxWidth().keepAboveKeyboard(16.dp), label = { Text("Address") }, singleLine = true, shape = RoundedCornerShape(14.dp))
                OutlinedTextField(description, { description = it }, Modifier.fillMaxWidth().keepAboveKeyboard(16.dp), label = { Text("Details") }, minLines = 2, maxLines = 4, shape = RoundedCornerShape(14.dp))
                MentionAutocompleteBar(
                    draft = description,
                    candidates = mentionCandidates,
                    onSelectMention = { description = it },
                    modifier = Modifier.clip(RoundedCornerShape(10.dp)),
                )
                RsvpDeadlineEditor(
                    deadlineMode = deadlineMode,
                    relativeOffsetS = relativeOffsetS,
                    absoluteDate = absDeadlineDate,
                    absoluteTime = absDeadlineTime,
                    is24Hour = is24Hour,
                    startsUnixS = startsUnixS,
                    nowUnixS = nowUnixS,
                    minDateMillis = todayUtcMillis,
                    maxDateMillis = localDateToUtcMidnightMillis(selectedDate),
                    errorText = timingValidation.deadlineError,
                    onModeChange = {
                        deadlineMode = it
                        nowUnixS = System.currentTimeMillis() / 1000L
                    },
                    onRelativeOffsetChange = {
                        relativeOffsetS = it
                        nowUnixS = System.currentTimeMillis() / 1000L
                    },
                    onAbsoluteDateChange = {
                        absDeadlineDate = it
                        nowUnixS = System.currentTimeMillis() / 1000L
                    },
                    onAbsoluteTimeChange = {
                        absDeadlineTime = it
                        nowUnixS = System.currentTimeMillis() / 1000L
                    },
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .clickable { checkinEnabled = !checkinEnabled }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("Enable venue QR check-in", style = MaterialTheme.typography.bodyMedium, color = colors.inkPrimary)
                    Switch(
                        checked = checkinEnabled,
                        onCheckedChange = { checkinEnabled = it },
                        colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = colors.brandPrimary),
                    )
                }
            }
        },
        confirmButton = {
            val saveEnabled = title.isNotBlank() && timingValidation.isValid
            TextButton(
                onClick = {
                    val liveNow = System.currentTimeMillis() / 1000L
                    val (builtStartsUnixS, formattedLabel) = buildEventStartPayload(selectedDate, selectedTime, is24Hour, zoneId)
                    val builtAbsUnixS = if (deadlineMode == "absolute") {
                        ZonedDateTime.of(absDeadlineDate, absDeadlineTime, zoneId).toEpochSecond()
                    } else null
                    val liveCheck = validateEventTiming(
                        startsUnixS = builtStartsUnixS,
                        deadlineMode = deadlineMode,
                        relativeOffsetS = relativeOffsetS,
                        absDeadlineUnixS = builtAbsUnixS,
                        nowUnixS = liveNow,
                        originalStartsUnixS = originalStartsUnixS,
                        originalDeadlineMode = originalDeadlineMode,
                        originalRelativeOffsetS = originalRelativeOffsetS,
                        originalAbsDeadlineUnixS = originalAbsDeadlineUnixS,
                    )
                    if (!liveCheck.isValid) {
                        nowUnixS = liveNow
                        return@TextButton
                    }
                    val effOffset = if (deadlineMode == "relative") relativeOffsetS else 0L
                    onSave(title.trim(), description.trim(), builtStartsUnixS, formattedLabel, location.trim(), deadlineMode, effOffset, builtAbsUnixS, checkinEnabled)
                },
                enabled = saveEnabled,
            ) {
                Text("Save", color = if (saveEnabled) colors.brandPrimary else colors.inkTertiary, fontWeight = FontWeight.Bold)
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
private fun EventCheckinQrDialog(
    event: GatheringEvent,
    onFetchCheckinQr: (eventId: String, onResult: (uri: String?, matrix: QrMatrixData?, error: String?) -> Unit) -> Unit,
    onShowToast: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    var loading by remember(event.eventId) { mutableStateOf(true) }
    var qrMatrix by remember(event.eventId) { mutableStateOf<QrMatrixData?>(null) }
    var errorMsg by remember(event.eventId) { mutableStateOf<String?>(null) }

    LaunchedEffect(event.eventId) {
        loading = true
        errorMsg = null
        onFetchCheckinQr(event.eventId) { _, matrix, err ->
            loading = false
            qrMatrix = matrix
            errorMsg = err ?: if (matrix == null) "Couldn't load check-in QR code." else null
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.elevated,
        title = { Text("Venue Check-In QR", color = colors.inkPrimary) },
        text = {
            KeepScreenAwakeBrightQrEffect(active = !loading && qrMatrix != null)
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = event.title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.inkPrimary,
                    textAlign = TextAlign.Center,
                )
                Text(
                    text = "Display or print this code at your venue so guests can check in.",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.inkSecondary,
                    textAlign = TextAlign.Center,
                )
                when {
                    loading -> {
                        Box(modifier = Modifier.size(220.dp), contentAlignment = Alignment.Center) {
                            CircularProgressIndicator(color = colors.brandPrimary, modifier = Modifier.size(32.dp))
                        }
                    }
                    qrMatrix != null -> {
                        Box(
                            modifier = Modifier
                                .size(232.dp)
                                .clip(RoundedCornerShape(20.dp))
                                .background(Color.White)
                                .border(1.dp, colors.hairline, RoundedCornerShape(20.dp))
                                .padding(14.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            QrMatrixCanvas(matrix = qrMatrix!!, modifier = Modifier.size(204.dp))
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = {
                                    val mat = qrMatrix ?: return@OutlinedButton
                                    val ok = printCheckinQr(context, event.title, mat)
                                    if (!ok) onShowToast("Printing isn't available on this device.")
                                },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(999.dp),
                            ) {
                                Icon(Icons.Rounded.Print, null, modifier = Modifier.size(17.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Print QR", fontWeight = FontWeight.SemiBold, maxLines = 1)
                            }
                            OutlinedButton(
                                onClick = {
                                    val mat = qrMatrix ?: return@OutlinedButton
                                    val ok = shareCheckinQrBitmap(context, event.title, mat)
                                    if (!ok) onShowToast("Couldn't share QR code.")
                                },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(999.dp),
                            ) {
                                Icon(Icons.Rounded.Share, null, modifier = Modifier.size(17.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Share", fontWeight = FontWeight.SemiBold, maxLines = 1)
                            }
                        }
                    }
                    else -> {
                        Text(
                            text = errorMsg ?: "Couldn't load check-in QR code.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.likeRose,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Done", color = colors.brandPrimary, fontWeight = FontWeight.Bold)
            }
        },
    )
}

@Composable
private fun EventCheckinScannerDialog(
    event: GatheringEvent,
    onSubmitCode: (code: String, onResult: (ok: Boolean, message: String) -> Unit) -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    var hasCamPerm by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED,
        )
    }
    var pasteCode by remember { mutableStateOf("") }
    var submitting by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    val camPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        hasCamPerm = granted
    }

    LaunchedEffect(Unit) {
        if (!hasCamPerm) {
            camPermLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    fun submit(raw: String) {
        val clean = raw.trim()
        if (clean.isEmpty() || submitting) return
        submitting = true
        errorMsg = null
        onSubmitCode(clean) { ok, msg ->
            submitting = false
            if (ok) onDismiss() else errorMsg = msg
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(decorFitsSystemWindows = false),
        modifier = Modifier.statusBarsPadding().navigationBarsPadding().imePadding(),
        containerColor = colors.elevated,
        title = { Text("Check In", color = colors.inkPrimary) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "Scan the venue QR code for ${event.title}.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.inkSecondary,
                )
                if (hasCamPerm) {
                    CameraQrScannerView(
                        onQrDetected = { raw -> submit(raw) },
                        modifier = Modifier.fillMaxWidth().height(230.dp),
                    )
                } else {
                    OutlinedButton(
                        onClick = { camPermLauncher.launch(Manifest.permission.CAMERA) },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(999.dp),
                    ) {
                        Icon(Icons.Rounded.QrCodeScanner, null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Allow Camera to Scan QR", fontWeight = FontWeight.SemiBold)
                    }
                }
                OutlinedTextField(
                    value = pasteCode,
                    onValueChange = { pasteCode = it; errorMsg = null },
                    modifier = Modifier.fillMaxWidth().keepAboveKeyboard(16.dp),
                    label = { Text("Or paste check-in code") },
                    singleLine = true,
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
                if (!errorMsg.isNullOrBlank()) {
                    Text(errorMsg!!, style = MaterialTheme.typography.bodySmall, color = colors.likeRose)
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = { submit(pasteCode) },
                enabled = pasteCode.isNotBlank() && !submitting,
            ) {
                if (submitting) {
                    CircularProgressIndicator(color = colors.brandPrimary, strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                } else {
                    Text("Check In", color = if (pasteCode.isNotBlank()) colors.brandPrimary else colors.inkTertiary, fontWeight = FontWeight.Bold)
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = colors.inkSecondary)
            }
        },
    )
}

internal fun renderCheckinQrBitmap(
    eventTitle: String,
    matrix: QrMatrixData,
    qrSizePx: Int = 960,
): Bitmap {
    val headerH = 180
    val footerH = 110
    val width = qrSizePx
    val height = headerH + qrSizePx + footerH
    val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
    val canvas = AndroidCanvas(bmp)
    canvas.drawColor(android.graphics.Color.WHITE)

    val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = android.graphics.Color.BLACK
        textSize = 46f
        isFakeBoldText = true
        textAlign = Paint.Align.CENTER
    }
    val subPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = android.graphics.Color.DKGRAY
        textSize = 30f
        textAlign = Paint.Align.CENTER
    }
    val cleanTitle = eventTitle.trim().take(42).ifBlank { "Event Check-In" }
    canvas.drawText(cleanTitle, width / 2f, 92f, titlePaint)
    canvas.drawText("Venue Check-In", width / 2f, 144f, subPaint)

    val quiet = matrix.quietZone.coerceAtLeast(4)
    val total = matrix.size + quiet * 2
    val cell = qrSizePx.toFloat() / total.toFloat()
    val darkPaint = Paint().apply {
        color = android.graphics.Color.BLACK
        style = Paint.Style.FILL
    }
    for (r in 0 until matrix.size) {
        for (c in 0 until matrix.size) {
            if (matrix.isDark(r, c)) {
                val left = (c + quiet) * cell
                val top = headerH + (r + quiet) * cell
                canvas.drawRect(left, top, left + cell + 0.5f, top + cell + 0.5f, darkPaint)
            }
        }
    }
    canvas.drawText("Scan with Mycelium to check in", width / 2f, height - 44f, subPaint)
    return bmp
}

private fun printCheckinQr(context: Context, eventTitle: String, matrix: QrMatrixData): Boolean = runCatching {
    val pm = context.getSystemService(PrintManager::class.java) ?: return false
    val bitmap = renderCheckinQrBitmap(eventTitle, matrix)
    val jobName = "Mycelium Check-In - ${eventTitle.trim().take(32)}"
    val adapter = object : PrintDocumentAdapter() {
        private var printAttrs: PrintAttributes? = null

        override fun onLayout(
            oldAttributes: PrintAttributes?,
            newAttributes: PrintAttributes,
            cancellationSignal: CancellationSignal?,
            callback: LayoutResultCallback,
            extras: Bundle?,
        ) {
            if (cancellationSignal?.isCanceled == true) {
                callback.onLayoutCancelled()
                return
            }
            printAttrs = newAttributes
            val info = PrintDocumentInfo.Builder("mycelium-checkin-qr.pdf")
                .setContentType(PrintDocumentInfo.CONTENT_TYPE_DOCUMENT)
                .setPageCount(1)
                .build()
            callback.onLayoutFinished(info, true)
        }

        override fun onWrite(
            pages: Array<out PageRange>,
            destination: ParcelFileDescriptor,
            cancellationSignal: CancellationSignal?,
            callback: WriteResultCallback,
        ) {
            val attrs = printAttrs ?: PrintAttributes.Builder().build()
            val pdf = PrintedPdfDocument(context, attrs)
            try {
                val page = pdf.startPage(0)
                val pageCanvas = page.canvas
                val content = page.info.contentRect
                val scale = minOf(
                    content.width().toFloat() / bitmap.width.toFloat(),
                    content.height().toFloat() / bitmap.height.toFloat(),
                )
                val drawW = (bitmap.width * scale).toInt()
                val drawH = (bitmap.height * scale).toInt()
                val left = content.left + (content.width() - drawW) / 2
                val top = content.top + (content.height() - drawH) / 2
                val dst = Rect(left, top, left + drawW, top + drawH)
                pageCanvas.drawBitmap(bitmap, null, dst, Paint(Paint.FILTER_BITMAP_FLAG))
                pdf.finishPage(page)
                FileOutputStream(destination.fileDescriptor).use { out ->
                    pdf.writeTo(out)
                }
                callback.onWriteFinished(arrayOf(PageRange.ALL_PAGES))
            } catch (t: Throwable) {
                callback.onWriteFailed(t.message ?: "Print failed")
            } finally {
                pdf.close()
            }
        }
    }
    pm.print(jobName, adapter, null)
    true
}.getOrDefault(false)

private fun shareCheckinQrBitmap(context: Context, eventTitle: String, matrix: QrMatrixData): Boolean = runCatching {
    val bitmap = renderCheckinQrBitmap(eventTitle, matrix)
    val shareDir = File(context.cacheDir, "shared_media").apply { mkdirs() }
    val outFile = File(shareDir, "mycelium-checkin-qr.png")
    FileOutputStream(outFile).use { out ->
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
    }
    val uri = FileProvider.getUriForFile(
        context,
        "${context.packageName}.fileprovider",
        outFile,
    )
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "image/png"
        putExtra(Intent.EXTRA_STREAM, uri)
        putExtra(Intent.EXTRA_SUBJECT, "Check-In QR: $eventTitle")
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    context.startActivity(Intent.createChooser(intent, "Share Check-In QR"))
    true
}.getOrDefault(false)

internal fun buildSafeEventShareText(
    event: GatheringEvent,
    formattedTimeLabel: String,
    includeUnlockedVenue: Boolean = false,
): String {
    val hostName = event.hostDisplayName.ifBlank { event.hostHandle }.trim()
    val lines = mutableListOf<String>()
    lines.add(event.title.trim().ifBlank { "Mycelium Event" })
    if (formattedTimeLabel.isNotBlank()) {
        lines.add("When: ${formattedTimeLabel.trim()}")
    }
    if (hostName.isNotBlank()) {
        lines.add("Hosted by $hostName")
    }
    val canReveal = includeUnlockedVenue && (event.myRsvp == "going" || event.isHost)
    val cleanVenue = if (canReveal) {
        event.revealedVenue?.removePrefix("📍")?.trim()?.takeIf { it.isNotEmpty() }
    } else {
        null
    }
    if (cleanVenue != null) {
        lines.add("Where: $cleanVenue")
    }
    if (event.description.isNotBlank()) {
        lines.add("")
        lines.add(event.description.trim())
    }
    return lines.joinToString("\n")
}

private fun shareEventExternally(
    context: Context,
    event: GatheringEvent,
    formattedTimeLabel: String,
) {
    if (event.isDeleted) return
    val body = buildSafeEventShareText(
        event = event,
        formattedTimeLabel = formattedTimeLabel,
        includeUnlockedVenue = false,
    )
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, event.title)
        putExtra(Intent.EXTRA_TEXT, body)
    }
    runCatching {
        context.startActivity(
            Intent.createChooser(intent, "Share Event").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    }
}

private fun icsEscapeText(raw: String): String =
    raw
        .replace("\\", "\\\\")
        .replace(";", "\\;")
        .replace(",", "\\,")
        .replace("\r\n", "\\n")
        .replace("\n", "\\n")
        .replace("\r", "\\n")

@SuppressLint("NewApi")
private fun formatUtcIcsTimestamp(unixSeconds: Long): String {
    val safeS = if (unixSeconds > 0L) unixSeconds else (System.currentTimeMillis() / 1000L)
    val formatter = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'", Locale.US)
        .withZone(ZoneOffset.UTC)
    return formatter.format(Instant.ofEpochSecond(safeS))
}

internal fun buildEventIcsContent(
    event: GatheringEvent,
    unlockedLocation: String?,
    dtStampUtcUnixS: Long = System.currentTimeMillis() / 1000L,
): String {
    val startS = if (event.startsUnixS > 0L) event.startsUnixS else dtStampUtcUnixS
    val endS = (event.endsUnixS ?: (startS + 7_200L)).coerceAtLeast(startS + 60L)
    val safeUidBase = event.eventId.trim().replace(Regex("[^A-Za-z0-9._-]"), "_").ifBlank { "event" }
    val canIncludeVenue = (event.myRsvp == "going" || event.isHost) && !unlockedLocation.isNullOrBlank()
    return buildString {
        append("BEGIN:VCALENDAR\r\n")
        append("VERSION:2.0\r\n")
        append("PRODID:-//Mycelium//Events//EN\r\n")
        append("CALSCALE:GREGORIAN\r\n")
        append("METHOD:PUBLISH\r\n")
        append("BEGIN:VEVENT\r\n")
        append("UID:").append(safeUidBase).append("@mycelium.local\r\n")
        append("DTSTAMP:").append(formatUtcIcsTimestamp(dtStampUtcUnixS)).append("\r\n")
        append("DTSTART:").append(formatUtcIcsTimestamp(startS)).append("\r\n")
        append("DTEND:").append(formatUtcIcsTimestamp(endS)).append("\r\n")
        append("SUMMARY:").append(icsEscapeText(event.title.ifBlank { "Mycelium Event" })).append("\r\n")
        if (event.description.isNotBlank()) {
            append("DESCRIPTION:").append(icsEscapeText(event.description)).append("\r\n")
        }
        if (canIncludeVenue) {
            append("LOCATION:").append(icsEscapeText(unlockedLocation!!.trim())).append("\r\n")
        }
        append("END:VEVENT\r\n")
        append("END:VCALENDAR\r\n")
    }
}

private fun shareEventIcsFallback(
    context: Context,
    event: GatheringEvent,
    unlockedLocation: String?,
): Boolean = runCatching {
    val icsDir = File(context.cacheDir, "ics").apply { mkdirs() }
    val safeName = event.eventId.trim().replace(Regex("[^A-Za-z0-9._-]"), "_").take(48).ifBlank { "event" }
    val icsFile = File(icsDir, "$safeName.ics")
    val icsContent = buildEventIcsContent(event, unlockedLocation)
    icsFile.writeText(icsContent, Charsets.UTF_8)
    val uri = FileProvider.getUriForFile(
        context,
        "${context.packageName}.fileprovider",
        icsFile,
    )
    val shareIntent = Intent(Intent.ACTION_SEND).apply {
        type = "text/calendar"
        putExtra(Intent.EXTRA_STREAM, uri)
        putExtra(Intent.EXTRA_SUBJECT, event.title)
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    context.startActivity(Intent.createChooser(shareIntent, "Add to Calendar"))
    true
}.getOrDefault(false)

internal fun matchesEventScope(
    ev: GatheringEvent,
    effectiveScope: String,
    localBoardOptedIn: Boolean,
    friendIds: Set<String>,
): Boolean {
    if (ev.isLocal && !localBoardOptedIn) return false
    return when (effectiveScope) {
        "local" -> ev.isLocal
        "friends" -> !ev.isLocal && (
            ev.isHost ||
                !ev.parentGroupId.isNullOrBlank() ||
                ev.hostRootId in friendIds ||
                ev.hostPeerId in friendIds
            )
        else -> !ev.isLocal
    }
}

/**
 * Resolves the required Events scope tab (`"following"`, `"friends"`, or `"local"`) before scrolling
 * to [targetEvent], preserving `"friends"` if [targetEvent] is already visible in `"friends"`,
 * switching to `"following"` for non-friend followed events, and switching to `"local"` for local events.
 */
internal fun resolveEventScopeForFocus(
    targetEvent: GatheringEvent,
    currentEffectiveScope: String,
    localBoardOptedIn: Boolean,
    friendIds: Set<String>,
): String? {
    if (targetEvent.isLocal) {
        return if (localBoardOptedIn) "local" else null
    }
    if (matchesEventScope(targetEvent, currentEffectiveScope, localBoardOptedIn, friendIds)) {
        return currentEffectiveScope
    }
    return "following"
}


package com.mycelium.app.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.text.format.DateFormat
import androidx.core.content.ContextCompat
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.outlined.ChatBubbleOutline
import androidx.compose.material.icons.outlined.Event
import androidx.compose.material.icons.outlined.Group
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Person
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.ChatBubble
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Event
import androidx.compose.material.icons.rounded.Group
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.FrameRateCategory
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.preferredFrameRate
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mycelium.app.model.ChatMessage
import com.mycelium.app.model.ConversationSummary
import com.mycelium.app.model.FeedFilter
import com.mycelium.app.model.FeedPost
import com.mycelium.app.model.FriendIntroduction
import com.mycelium.app.model.FriendProfile
import com.mycelium.app.model.GatheringEvent
import com.mycelium.app.model.LOCAL_PROFILE_ID
import com.mycelium.app.model.MyceliumTab
import com.mycelium.app.model.MyceliumUiState
import com.mycelium.app.model.PendingFriendInvite
import com.mycelium.app.model.PendingGroupInduction
import com.mycelium.app.model.SearchSnapshot
import com.mycelium.app.notifications.MyceliumNotificationPrefs
import com.mycelium.app.ui.navigation.NavBackStack
import com.mycelium.app.ui.navigation.NavRoute
import com.mycelium.app.ui.components.AddContextNoteSheet
import com.mycelium.app.ui.components.AddFriendQrDialog
import com.mycelium.app.ui.components.BlockTarget
import com.mycelium.app.ui.components.CommunityReviewSheet
import com.mycelium.app.ui.components.ConfirmBlockAccountDialog
import com.mycelium.app.ui.components.CrisisSupport988Dialog
import com.mycelium.app.ui.components.FriendAvatar
import com.mycelium.app.ui.components.HandleWithTag
import com.mycelium.app.ui.components.LocalMeshClockOffsetMs
import com.mycelium.app.ui.components.MyceliumBrandMark
import com.mycelium.app.ui.components.NewPostBottomSheet
import com.mycelium.app.ui.components.PostPhotoLightboxDialog
import com.mycelium.app.ui.components.PostThreadLoadingSheet
import com.mycelium.app.ui.components.PostThreadSheet
import com.mycelium.app.ui.components.ReportBottomSheet
import com.mycelium.app.ui.components.ReportTarget
import com.mycelium.app.ui.components.RepostOptionsSheet
import com.mycelium.app.ui.components.SharePostBottomSheet
import com.mycelium.app.ui.components.buildMentionCandidates
import com.mycelium.app.ui.components.formatLocalEventTime
import com.mycelium.app.ui.screens.CreateEventBottomSheet
import com.mycelium.app.ui.screens.EditProfileBottomSheet
import com.mycelium.app.ui.screens.EventsScreen
import com.mycelium.app.ui.screens.FriendsScreen
import com.mycelium.app.ui.screens.HomeScreen
import com.mycelium.app.ui.screens.IntroduceFriendsSheet
import com.mycelium.app.ui.screens.MessagesScreen
import com.mycelium.app.ui.screens.OnboardingScreen
import com.mycelium.app.ui.screens.ProfileScreen
import com.mycelium.app.ui.screens.RecoveryCodeDialog
import com.mycelium.app.ui.screens.SettingsBottomSheet
import com.mycelium.app.ui.theme.LocalMyceliumColors
import com.mycelium.app.ui.theme.MyceliumTheme
import com.mycelium.app.ui.util.shareMyceliumApk
import com.mycelium.app.viewmodel.MyceliumViewModel
import com.mycelium.app.viewmodel.computePendingFriendsBadgeCount
import com.mycelium.app.viewmodel.computeUnreadMessagesBadgeCount
import com.mycelium.app.viewmodel.filterUnpairedNearbyBleFriends

@Composable
fun MyceliumApp(viewModel: MyceliumViewModel) {
    val state by viewModel.uiState.collectAsState()
    val draftConv by viewModel.draftConversation.collectAsState()
    val effectiveDark = state.appearanceMode.isDark(isSystemInDarkTheme())

    CompositionLocalProvider(LocalMeshClockOffsetMs provides state.meshClockOffsetMs) {
        MyceliumTheme(darkTheme = effectiveDark) {
            val colors = LocalMyceliumColors.current
            if (state.isCheckingOnboarding) {
                Box(modifier = Modifier.fillMaxSize().background(colors.canvas), contentAlignment = Alignment.Center) {
                    MyceliumBrandMark(size = 44.dp, tint = colors.brandPrimary)
                }
                return@MyceliumTheme
            }
            if (!state.isOnboarded) {
                OnboardingScreen(
                    onComplete = viewModel::completeOnboarding,
                    onSignInWithRecoveryKey = viewModel::restoreProfileBackup,
                    onImportAccountBackup = viewModel::importAccountBackup,
                    isCreatingProfile = state.isCreatingProfile,
                    pendingRecoveryCode = state.pendingOnboardingRecoveryCode,
                    onConfirmRecoverySaved = viewModel::confirmOnboardingRecoverySaved,
                    isRestoring = state.isRestoring,
                    restoreErrorMessage = state.restoreErrorMessage,
                    onClearRestoreError = viewModel::clearRestoreError,
                )
                return@MyceliumTheme
            }

            val context = LocalContext.current
            var requestedStartupPerms by rememberSaveable { mutableStateOf(false) }
            val startupPermLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.RequestMultiplePermissions()
            ) { _ -> }
            LaunchedEffect(Unit) {
                if (!requestedStartupPerms) {
                    requestedStartupPerms = true
                    val needed = buildList {
                        add(Manifest.permission.CAMERA)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                            add(Manifest.permission.BLUETOOTH_SCAN)
                            add(Manifest.permission.BLUETOOTH_ADVERTISE)
                            add(Manifest.permission.BLUETOOTH_CONNECT)
                        } else {
                            add(Manifest.permission.ACCESS_FINE_LOCATION)
                        }
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            add(Manifest.permission.NEARBY_WIFI_DEVICES)
                        }
                        if (Build.VERSION.SDK_INT >= 37) {
                            add(Manifest.permission.ACCESS_LOCAL_NETWORK)
                        }
                    }.filter { perm ->
                        ContextCompat.checkSelfPermission(context, perm) != PackageManager.PERMISSION_GRANTED
                    }
                    if (needed.isNotEmpty()) {
                        startupPermLauncher.launch(needed.toTypedArray())
                    }
                }
            }
            val snackbarHostState = remember { SnackbarHostState() }
            var showNewPostSheet by remember { mutableStateOf(false) }
            var newPostGroupId by remember { mutableStateOf<String?>(null) }
            var createGroupEventGroupId by remember { mutableStateOf<String?>(null) }
            var quotingPost by remember { mutableStateOf<FeedPost?>(null) }
            var repostTargetPost by remember { mutableStateOf<FeedPost?>(null) }
            var shareTargetPost by remember { mutableStateOf<FeedPost?>(null) }
            var lightboxMediaUrl by remember { mutableStateOf<String?>(null) }
            var showSettingsSheet by remember { mutableStateOf(false) }
            var showEditProfileSheet by remember { mutableStateOf(false) }
            var showIntroduceSheet by remember { mutableStateOf(false) }
            var introduceInitialFriendId by remember { mutableStateOf<String?>(null) }
            var contextNoteTargetPost by remember { mutableStateOf<FeedPost?>(null) }
            var reportTarget by remember { mutableStateOf<ReportTarget?>(null) }
            var blockTarget by remember { mutableStateOf<BlockTarget?>(null) }

            val requestMutePostAuthor: (FeedPost) -> Unit = { post ->
                viewModel.toggleMuteAccount(
                    rootId = post.effectiveAuthorRootId,
                    handle = post.effectiveAuthorHandle,
                    peerId = post.effectiveAuthorPeerId,
                )
            }
            val requestBlockPostAuthor: (FeedPost) -> Unit = { post ->
                if (post.isLocal && post.isPseudonymous && post.effectiveAuthorRootId.isBlank()) {
                    viewModel.blockAndPurgeLocalActor(postId = post.id, principalId = post.pseudonymPrincipalId)
                } else {
                    blockTarget = BlockTarget(
                        rootId = post.effectiveAuthorRootId.ifBlank { post.effectiveAuthorPeerId },
                        handle = post.effectiveAuthorHandle,
                        peerId = post.effectiveAuthorPeerId,
                        displayName = post.effectiveAuthorName,
                    )
                }
            }
            val requestReportPost: (FeedPost) -> Unit = { post ->
                reportTarget = ReportTarget(
                    targetKind = "post",
                    entityId = post.canonicalPostId(),
                    actorRootId = post.effectiveAuthorRootId.ifBlank { post.pseudonymPrincipalId ?: post.effectiveAuthorPeerId },
                    actorHandle = post.effectiveAuthorHandle,
                    actorDisplayName = post.effectiveAuthorName,
                    channelId = post.groupId?.let { "grp:$it" }.orEmpty(),
                    postForContextNote = post,
                )
            }
            val requestBlockProfile: (FriendProfile) -> Unit = { prof ->
                blockTarget = BlockTarget(
                    rootId = prof.rootId.ifBlank { prof.id },
                    handle = prof.handle,
                    peerId = prof.id,
                    displayName = prof.displayName,
                )
            }
            val requestReportProfile: (FriendProfile) -> Unit = { prof ->
                reportTarget = ReportTarget(
                    targetKind = "account",
                    entityId = prof.rootId.ifBlank { prof.id },
                    actorRootId = prof.rootId.ifBlank { prof.id },
                    actorHandle = prof.handle,
                    actorDisplayName = prof.displayName,
                )
            }
            val mentionCandidates = remember(
                state.profiles,
                state.localPeerId,
                state.localRootId,
                state.localHandle,
                state.localShortTag,
                state.localDisplayName,
                state.localAvatarBase64,
                state.localAvatarColorHex,
            ) {
                buildMentionCandidates(
                    profiles = state.profiles,
                    localPeerId = state.localPeerId,
                    localHandle = state.localHandle,
                    localDisplayName = state.localDisplayName,
                    localAvatarDataUrl = state.localAvatarBase64,
                    localAvatarColorHex = state.localAvatarColorHex,
                    localRootId = state.localRootId,
                    localShortTag = state.localShortTag,
                )
            }

            val notifPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { _ -> }
            LaunchedEffect(state.isOnboarded) {
                if (state.isOnboarded && Build.VERSION.SDK_INT >= 33 && !MyceliumNotificationPrefs.hasPostNotificationPermission(context)) {
                    notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
            LaunchedEffect(state.toastMessage) {
                state.toastMessage?.let { snackbarHostState.showSnackbar(it); viewModel.clearToast() }
            }
            LaunchedEffect(state.modalDismissEpoch) {
                if (state.modalDismissEpoch > 0L) {
                    showNewPostSheet = false
                    newPostGroupId = null
                    createGroupEventGroupId = null
                    quotingPost = null
                    repostTargetPost = null
                    shareTargetPost = null
                    lightboxMediaUrl = null
                    showSettingsSheet = false
                    showEditProfileSheet = false
                    showIntroduceSheet = false
                    introduceInitialFriendId = null
                    contextNoteTargetPost = null
                    reportTarget = null
                    blockTarget = null
                    viewModel.closeCommunityReviewSheet()
                    viewModel.dismissCrisisSupport()
                    viewModel.closeQrDialog()
                    viewModel.dismissRecoveryCodeDialog()
                    viewModel.dismissClipboardInvite()
                }
            }

            val currentRoute = state.navStack.current
            val currentBackLabel = state.navStack.backLabel()
            BackHandler(enabled = state.navStack.canPop) { viewModel.navigateBack() }

            val isExpandedWidth = LocalWindowInfo.current.containerDpSize.width >= 600.dp
            val rootFrameRateMod = if (!state.qrDialogOpen) {
                Modifier.preferredFrameRate(FrameRateCategory.High)
            } else {
                Modifier
            }
            val effectiveVisibleRoute = if (currentRoute is NavRoute.PostThread) {
                state.navStack.entries.dropLast(1).lastOrNull() ?: currentRoute
            } else {
                currentRoute
            }
            val isLeafDetailRoute = effectiveVisibleRoute is NavRoute.ChatThread ||
                effectiveVisibleRoute is NavRoute.UserProfile ||
                effectiveVisibleRoute is NavRoute.EventFocus
            val unreadMessagesBadgeCount = remember(state.conversations) {
                computeUnreadMessagesBadgeCount(state.conversations)
            }
            val pendingFriendsBadgeCount = remember(
                state.pendingFriendInvites,
                state.introductions,
                state.pendingGroupInductions,
            ) {
                computePendingFriendsBadgeCount(
                    pendingFriendInvites = state.pendingFriendInvites,
                    introductions = state.introductions,
                    pendingGroupInductions = state.pendingGroupInductions,
                )
            }
            Box(modifier = Modifier.fillMaxSize().background(colors.canvas).then(rootFrameRateMod)) {
                @OptIn(ExperimentalLayoutApi::class)
                val isImeVisible = WindowInsets.isImeVisible
                val inActiveChat = currentRoute is NavRoute.ChatThread
                val activeTab = state.navStack.activeTab

                Scaffold(
                    containerColor = colors.canvas,
                    snackbarHost = { SnackbarHost(snackbarHostState) },
                    topBar = {
                        if (!isLeafDetailRoute) {
                            MyceliumTopBar(
                                state = state,
                                activeTab = activeTab,
                                onResetActiveTab = { viewModel.selectTab(activeTab) },
                                onToggleSearch = viewModel::toggleSearch,
                                onExitSearch = viewModel::navigateBack,
                                onSearchQueryChange = viewModel::updateSearchQuery,
                                onOpenQr = { viewModel.openQrDialog(initialTab = 0) },
                                onOpenSettings = { showSettingsSheet = true },
                                onAcceptClipboardInvite = viewModel::acceptClipboardInvite,
                                onDismissClipboardInvite = viewModel::dismissClipboardInvite,
                            )
                        }
                    },
                    bottomBar = {
                        if (!isExpandedWidth && !inActiveChat && !isImeVisible) {
                            MyceliumBottomBar(
                                selectedTab = activeTab,
                                unreadMessagesCount = unreadMessagesBadgeCount,
                                pendingFriendsCount = pendingFriendsBadgeCount,
                                onSelectTab = viewModel::selectTab,
                            )
                        }
                    },
                    floatingActionButton = {
                        if (currentRoute is NavRoute.Tab && currentRoute.tab == MyceliumTab.HOME) {
                            FloatingActionButton(onClick = { newPostGroupId = null; quotingPost = null; showNewPostSheet = true }, shape = CircleShape, containerColor = colors.brandPrimary, contentColor = Color.White) {
                                Icon(Icons.Rounded.Add, "New post")
                            }
                        }
                    },
                ) { innerPadding ->
                    Row(
                        modifier = Modifier
                            .fillMaxSize()
                            .then(if (isLeafDetailRoute) Modifier.statusBarsPadding() else Modifier)
                            .padding(innerPadding)
                            .consumeWindowInsets(innerPadding),
                    ) {
                        if (isExpandedWidth) {
                            MyceliumNavRail(
                                selectedTab = activeTab,
                                unreadMessagesCount = unreadMessagesBadgeCount,
                                pendingFriendsCount = pendingFriendsBadgeCount,
                                onSelectTab = viewModel::selectTab,
                            )
                            VerticalDivider(thickness = 1.dp, color = colors.hairline)
                        }
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxHeight()
                                .imePadding()
                                .consumeWindowInsets(WindowInsets.ime),
                        ) {
                            val renderProfileFor: @Composable (String, Boolean, String) -> Unit = { profileId, showBack, backLabel ->
                                ProfileScreen(
                                    localDisplayName = state.localDisplayName,
                                    localHandle = state.localHandle,
                                    localShortTag = state.localShortTag,
                                    localBio = state.localBio,
                                    localAvatarBase64 = state.localAvatarBase64,
                                    localBannerBase64 = state.localBannerBase64,
                                    localWallNotes = state.localWallNotes,
                                    posts = state.posts,
                                    profiles = state.profiles,
                                    selectedProfileId = profileId,
                                    localPeerId = state.localPeerId,
                                    localAvatarColorHex = state.localAvatarColorHex,
                                    mutedHandles = state.mutedHandles,
                                    mutedRootIds = state.mutedRootIds,
                                    introductions = state.introductions,
                                    mentionCandidates = mentionCandidates,
                                    canIntroduce = state.profiles.count { it.isFriend } >= 2,
                                    showBackButton = showBack,
                                    backLabel = backLabel,
                                    modalDismissEpoch = state.modalDismissEpoch,
                                    onNavigateBack = viewModel::navigateBack,
                                    onMessageFriend = viewModel::openMessageWithFriend,
                                    onIntroduceFriend = { friend ->
                                        introduceInitialFriendId = friend.id
                                        showIntroduceSheet = true
                                    },
                                    onAcceptIntroduction = viewModel::acceptIntroduction,
                                    onOpenUserProfile = viewModel::openUserProfile,
                                    onUploadAvatar = viewModel::uploadAvatarImage,
                                    onUploadBanner = viewModel::uploadBannerImage,
                                    onOpenEditProfile = { showEditProfileSheet = true },
                                    onOpenQr = { viewModel.openQrDialog(initialTab = 0) },
                                    onShareInvite = { viewModel.shareMyInviteLink(context) },
                                    onOpenSettings = { showSettingsSheet = true },
                                    onWriteWallNote = viewModel::writeWallNote,
                                    onOpenThread = viewModel::openPostThread,
                                    onOpenThreadId = viewModel::openPostThreadById,
                                    onToggleLike = viewModel::toggleLike,
                                    onOpenRepost = { repostTargetPost = it },
                                    onOpenShare = { shareTargetPost = it },
                                    onOpenMedia = { lightboxMediaUrl = it },
                                    onUnfollow = viewModel::unfollowProfile,
                                    onFollow = viewModel::followProfile,
                                    onRemoveFriend = viewModel::removeFriend,
                                    onFollowPublicAuthor = viewModel::followPublicAuthor,
                                    onUnfollowPublicAuthor = viewModel::unfollowPublicAuthor,
                                    onToggleMuteHandle = viewModel::toggleMuteHandle,
                                    onEditWallPost = viewModel::editWallPost,
                                    onDeleteWallPost = viewModel::deleteWallPost,
                                    onEditPost = viewModel::editFeedPost,
                                    onDeletePost = viewModel::deleteFeedPost,
                                    onBlockAccount = requestBlockProfile,
                                    onReportAccount = requestReportProfile,
                                    onAddContextNote = { contextNoteTargetPost = it },
                                    onRateContextNote = viewModel::rateContextNote,
                                    onToggleMutePostAuthor = requestMutePostAuthor,
                                    onBlockPostAuthor = requestBlockPostAuthor,
                                    onBlockLocalNeighbor = { post ->
                                        viewModel.blockAndPurgeLocalActor(
                                            postId = post.id,
                                            principalId = post.pseudonymPrincipalId,
                                        )
                                    },
                                    onReportPost = requestReportPost,
                                )
                            }

                            val renderMessagesFor: @Composable (String?, ConversationSummary?, String) -> Unit = { threadId, threadDraft, backLabel ->
                                MessagesScreen(
                                    conversations = state.conversations,
                                    archivedConversations = state.archivedConversations,
                                    draftConversation = threadDraft,
                                    activeThreadId = threadId,
                                    messages = state.chatMessages,
                                    profiles = state.profiles,
                                    events = state.events,
                                    mutedHandles = state.mutedHandles,
                                    mutedRootIds = state.mutedRootIds,
                                    replyingTo = state.replyingToMessage,
                                    failedChatDraftsByChannel = state.failedChatDraftsByChannel,
                                    onConsumeFailedDraft = viewModel::consumeFailedChatDraft,
                                    mentionCandidates = mentionCandidates,
                                    emojiPreferences = state.emojiPreferences,
                                    emojiCatalog = state.emojiCatalog,
                                    onEnsureEmojiCatalogLoaded = viewModel::ensureEmojiCatalogLoaded,
                                    onQueryEmojiCatalog = viewModel::queryEmojiCatalog,
                                    onOpenThread = viewModel::openConversationThread,
                                    onCloseThread = viewModel::navigateBack,
                                    onTogglePin = viewModel::togglePinConversation,
                                    onToggleArchive = viewModel::toggleArchiveConversation,
                                    onDeleteConversation = viewModel::deleteConversation,
                                    onCreateConversation = viewModel::startOrSelectConversation,
                                    onSetReplyTo = viewModel::setReplyingTo,
                                    onSendMessage = viewModel::sendChatMessage,
                                    onEditMessage = viewModel::editChatMessage,
                                    onDeleteMessage = viewModel::deleteChatMessage,
                                    onReactMessage = viewModel::reactToChatMessage,
                                    onOpenQr = { viewModel.openQrDialog(initialTab = 0) },
                                    onOpenEvent = viewModel::openEventFromChat,
                                    onOpenSharedPost = viewModel::openPostThreadById,
                                    onOpenUserProfile = viewModel::openUserProfile,
                                    onOpenMedia = { lightboxMediaUrl = it },
                                    onToggleMutePartner = { conv ->
                                        viewModel.toggleMuteAccount(
                                            rootId = conv.partnerRootId.orEmpty(),
                                            handle = conv.partnerHandle.orEmpty(),
                                            peerId = conv.partnerPeerId.orEmpty(),
                                        )
                                    },
                                    onBlockPartner = { conv ->
                                        blockTarget = BlockTarget(
                                            rootId = conv.partnerRootId ?: conv.partnerPeerId.orEmpty(),
                                            handle = conv.partnerHandle.orEmpty(),
                                            peerId = conv.partnerPeerId.orEmpty(),
                                            displayName = conv.title,
                                        )
                                    },
                                    onReportPartner = { conv ->
                                        val partnerRoot = conv.partnerRootId?.takeIf { it.isNotBlank() } ?: conv.partnerPeerId.orEmpty()
                                        reportTarget = ReportTarget(
                                            targetKind = "account",
                                            entityId = partnerRoot.ifBlank { conv.id },
                                            actorRootId = partnerRoot,
                                            actorHandle = conv.partnerHandle.orEmpty(),
                                            actorDisplayName = conv.title,
                                            channelId = conv.id,
                                        )
                                    },
                                    onReportMessage = { msg ->
                                        reportTarget = ReportTarget(
                                            targetKind = "message",
                                            entityId = msg.id,
                                            actorRootId = msg.senderRootId.ifBlank { msg.senderPeerId },
                                            actorHandle = msg.senderHandle,
                                            actorDisplayName = msg.senderDisplayName,
                                            channelId = msg.channel,
                                        )
                                    },
                                    onVisibleMessagesChanged = viewModel::onVisibleMessagesChanged,
                                    backLabel = backLabel,
                                    modalDismissEpoch = state.modalDismissEpoch,
                                )
                            }

                            val renderTabContent: @Composable (MyceliumTab, String?, Boolean, String) -> Unit = { tab, focusedEventId, showEventBack, eventBackLabel ->
                                when (tab) {
                                    MyceliumTab.HOME -> HomeScreen(
                                        feedFilter = state.feedFilter,
                                        posts = state.posts,
                                        expandedMutedIds = state.expandedMutedPostIds,
                                        mutedHandles = state.mutedHandles,
                                        mutedRootIds = state.mutedRootIds,
                                        localBoardOptedIn = state.localBoardOptedIn,
                                        mentionCandidates = mentionCandidates,
                                        onSelectFilter = viewModel::selectFeedFilter,
                                        onOpenQr = { viewModel.openQrDialog(initialTab = 0) },
                                        onOpenNewPost = { newPostGroupId = null; quotingPost = null; showNewPostSheet = true },
                                        onToggleLike = viewModel::toggleLike,
                                        onOpenRepost = { repostTargetPost = it },
                                        onOpenThread = viewModel::openPostThread,
                                        onOpenThreadId = viewModel::openPostThreadById,
                                        onSharePost = { shareTargetPost = it },
                                        onOpenAuthorProfile = viewModel::openAuthorProfile,
                                        onOpenUserProfile = viewModel::openUserProfile,
                                        onOpenMedia = { lightboxMediaUrl = it },
                                        onToggleRevealMuted = viewModel::toggleRevealMutedPost,
                                        onEditPost = viewModel::editFeedPost,
                                        onDeletePost = viewModel::deleteFeedPost,
                                        onBlockLocalNeighbor = { post ->
                                            viewModel.blockAndPurgeLocalActor(
                                                postId = post.id,
                                                principalId = post.pseudonymPrincipalId,
                                            )
                                        },
                                        onAddContextNote = { contextNoteTargetPost = it },
                                        onRateContextNote = viewModel::rateContextNote,
                                        onToggleMutePostAuthor = requestMutePostAuthor,
                                        onBlockPostAuthor = requestBlockPostAuthor,
                                        onReportPost = requestReportPost,
                                        modalDismissEpoch = state.modalDismissEpoch,
                                    )
                                    MyceliumTab.MESSAGES -> renderMessagesFor(null, draftConv, "Back")
                                    MyceliumTab.FRIENDS -> FriendsScreen(
                                        profiles = state.profiles,
                                        groups = state.groups,
                                        posts = state.posts,
                                        localRootId = state.localRootId,
                                        mutedHandles = state.mutedHandles,
                                        mutedRootIds = state.mutedRootIds,
                                        introductions = state.introductions,
                                        pendingFriendInvites = state.pendingFriendInvites,
                                        pendingGroupInductions = state.pendingGroupInductions,
                                        onOpenQr = { viewModel.openQrDialog(initialTab = 0) },
                                        onOpenIntroduce = {
                                            introduceInitialFriendId = null
                                            showIntroduceSheet = true
                                        },
                                        onAcceptFriendInvite = viewModel::acceptFriendInvite,
                                        onDeclineFriendInvite = viewModel::declineFriendInvite,
                                        onAcceptIntroduction = viewModel::acceptIntroduction,
                                        onRejectIntroduction = viewModel::rejectIntroduction,
                                        onOpenIntroductionProfile = viewModel::openIntroductionProfile,
                                        onMessageIntroducedPeer = viewModel::messageIntroducedPeer,
                                        onOpenUserProfile = viewModel::openUserProfile,
                                        onOpenProfile = viewModel::openFriendProfile,
                                        onMessageFriend = viewModel::openMessageWithFriend,
                                        onFollow = viewModel::followProfile,
                                        onUnfollow = viewModel::unfollowProfile,
                                        onToggleMuteHandle = viewModel::toggleMuteHandle,
                                        onRemoveFriend = viewModel::removeFriend,
                                        onFollowPublicAuthor = viewModel::followPublicAuthor,
                                        onUnfollowPublicAuthor = viewModel::unfollowPublicAuthor,
                                        onBlockAccount = requestBlockProfile,
                                        onReportAccount = requestReportProfile,
                                        onCreateGroup = viewModel::createGroup,
                                        onOpenGroupChat = viewModel::openGroupChat,
                                        onCreateGroupPost = { grp ->
                                            quotingPost = null
                                            newPostGroupId = grp.id
                                            showNewPostSheet = true
                                        },
                                        onCreateGroupEvent = { grp ->
                                            createGroupEventGroupId = grp.id
                                        },
                                        onInductGroupMember = viewModel::inductGroupMember,
                                        onUpdateGroupMemberRole = viewModel::updateGroupMemberRole,
                                        onAcceptGroupInduction = viewModel::acceptGroupInduction,
                                        onDeclineGroupInduction = viewModel::declineGroupInduction,
                                        onRemoveGroupMember = viewModel::removeGroupMember,
                                        onLeaveGroup = viewModel::leaveGroup,
                                        onOpenPostThread = viewModel::openPostThread,
                                        expandIntroductionsEpoch = state.expandIntroductionsEpoch,
                                        openGroupsEpoch = state.openGroupsEpoch,
                                        resetFriendsSubTabEpoch = state.resetFriendsSubTabEpoch,
                                        modalDismissEpoch = state.modalDismissEpoch,
                                    )
                                    MyceliumTab.EVENTS -> EventsScreen(
                                        events = state.events,
                                        profiles = state.profiles,
                                        groups = state.groups,
                                        localBoardOptedIn = state.localBoardOptedIn,
                                        focusedEventId = focusedEventId,
                                        mentionCandidates = mentionCandidates,
                                        onClearFocusedEvent = viewModel::clearFocusedEvent,
                                        onRsvp = viewModel::rsvpToEvent,
                                        onCreateEvent = viewModel::createEvent,
                                        onEditEvent = viewModel::editGathering,
                                        onDeleteEvent = viewModel::deleteGathering,
                                        onInviteToEvent = viewModel::inviteToEvent,
                                        onFetchEventCheckinQr = viewModel::fetchEventCheckinQr,
                                        onScanEventCheckinCode = viewModel::scanEventCheckinCode,
                                        onOpenEventChat = viewModel::openEventChat,
                                        onOpenUserProfile = viewModel::openUserProfile,
                                        onShowToast = viewModel::showToast,
                                        showBackButton = showEventBack,
                                        backLabel = eventBackLabel,
                                        onBack = viewModel::navigateBack,
                                        modalDismissEpoch = state.modalDismissEpoch,
                                    )
                                    MyceliumTab.PROFILE -> renderProfileFor(LOCAL_PROFILE_ID, false, "Back")
                                }
                            }

                            when (currentRoute) {
                                is NavRoute.Tab -> renderTabContent(currentRoute.tab, null, false, "Back")
                                is NavRoute.ChatThread -> renderMessagesFor(currentRoute.conversationId, currentRoute.draftConversation ?: draftConv, currentBackLabel)
                                is NavRoute.UserProfile -> renderProfileFor(currentRoute.peerId, true, currentBackLabel)
                                is NavRoute.EventFocus -> renderTabContent(
                                    MyceliumTab.EVENTS,
                                    state.focusedEventId ?: currentRoute.eventId,
                                    true,
                                    currentBackLabel,
                                )
                                is NavRoute.Search -> UniversalSearchOverlay(
                                    query = state.searchQuery.trim(),
                                    results = state.searchResults,
                                    onOpenPostLink = viewModel::handleIncomingPostLink,
                                    onSelectFriend = { viewModel.openFriendFromSearch(it.id) },
                                    onSelectConversation = { viewModel.openConversationFromSearch(it.id) },
                                    onSelectMessage = { viewModel.openConversationFromSearch(it.channel) },
                                    onSelectEvent = { viewModel.openEventsFromSearch(it.eventId) },
                                    onSelectPost = { viewModel.openPostThread(it) },
                                    onOpenUserProfile = viewModel::openUserProfile,
                                )
                                is NavRoute.PostThread -> {
                                    // Keep the underlying route visible behind the full-screen PostThreadSheet dialog.
                                    val behindRoute = state.navStack.entries.dropLast(1).lastOrNull()
                                    val behindBackLabel = NavBackStack.backLabel(state.navStack.entries.dropLast(2).lastOrNull())
                                    when (behindRoute) {
                                        is NavRoute.UserProfile -> renderProfileFor(behindRoute.peerId, true, behindBackLabel)
                                        is NavRoute.Search -> UniversalSearchOverlay(
                                            query = state.searchQuery.trim(),
                                            results = state.searchResults,
                                            onOpenPostLink = viewModel::handleIncomingPostLink,
                                            onSelectFriend = { viewModel.openFriendFromSearch(it.id) },
                                            onSelectConversation = { viewModel.openConversationFromSearch(it.id) },
                                            onSelectMessage = { viewModel.openConversationFromSearch(it.channel) },
                                            onSelectEvent = { viewModel.openEventsFromSearch(it.eventId) },
                                            onSelectPost = { viewModel.openPostThread(it) },
                                            onOpenUserProfile = viewModel::openUserProfile,
                                        )
                                        is NavRoute.EventFocus -> renderTabContent(
                                            MyceliumTab.EVENTS,
                                            state.focusedEventId ?: behindRoute.eventId,
                                            true,
                                            behindBackLabel,
                                        )
                                        is NavRoute.ChatThread -> renderMessagesFor(behindRoute.conversationId, behindRoute.draftConversation ?: draftConv, behindBackLabel)
                                        is NavRoute.Tab -> renderTabContent(behindRoute.tab, null, false, "Back")
                                        else -> renderTabContent(activeTab, null, false, "Back")
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (showNewPostSheet) {
                NewPostBottomSheet(
                    quotingPost = quotingPost,
                    mentionCandidates = mentionCandidates,
                    groups = state.groups,
                    localBoardOptedIn = state.localBoardOptedIn,
                    localDefaultPseudonymous = state.localDefaultPseudonymous,
                    initialTargetGroupId = newPostGroupId,
                    initialIsLocal = state.feedFilter == FeedFilter.LOCAL && state.localBoardOptedIn && newPostGroupId == null && quotingPost == null,
                    onDismiss = { showNewPostSheet = false; quotingPost = null; newPostGroupId = null },
                    onPublish = viewModel::publishPost,
                )
            }
            createGroupEventGroupId?.let { grpId ->
                CreateEventBottomSheet(
                    friends = state.profiles.filter { it.isFriend },
                    groups = state.groups,
                    localBoardOptedIn = state.localBoardOptedIn,
                    initialParentGroupId = grpId,
                    mentionCandidates = mentionCandidates,
                    onDismiss = { createGroupEventGroupId = null },
                    onCreate = { title, unixS, label, desc, venue, invitees, dlMode, dlOffsetS, dlUnixS, parentGroupId, isLocal, checkinEnabled ->
                        viewModel.createEvent(title, unixS, label, desc, venue, invitees, dlMode, dlOffsetS, dlUnixS, parentGroupId, isLocal, checkinEnabled)
                        createGroupEventGroupId = null
                    },
                )
            }
            if (currentRoute is NavRoute.PostThread) {
                val matchingTree = state.activeThreadTree
                    ?.takeIf { (it.focalPostId == currentRoute.postId || it.focal?.id == currentRoute.postId) && it.focal != null }
                if (matchingTree != null) {
                    PostThreadSheet(
                        thread = matchingTree,
                        mutedHandles = state.mutedHandles,
                        mutedRootIds = state.mutedRootIds,
                        mentionCandidates = mentionCandidates,
                        backLabel = currentBackLabel,
                        onDismiss = viewModel::navigateBack,
                        onFocusNode = viewModel::openPostThread,
                        onOpenAuthorProfile = viewModel::openAuthorProfile,
                        onOpenUserProfile = viewModel::openUserProfile,
                        onOpenQuotedPost = viewModel::openPostThreadById,
                        onOpenMedia = { lightboxMediaUrl = it },
                        onToggleLike = viewModel::toggleLike,
                        onOpenRepostSheet = { repostTargetPost = it },
                        onOpenShareSheet = { shareTargetPost = it },
                        onPublishComment = viewModel::publishComment,
                        onEditPost = viewModel::editFeedPost,
                        onDeletePost = viewModel::deleteFeedPost,
                        onBlockLocalNeighbor = { post ->
                            viewModel.blockAndPurgeLocalActor(
                                postId = post.id,
                                principalId = post.pseudonymPrincipalId,
                            )
                        },
                        onAddContextNote = { contextNoteTargetPost = it },
                        onRateContextNote = viewModel::rateContextNote,
                        onToggleMutePostAuthor = requestMutePostAuthor,
                        onBlockPostAuthor = requestBlockPostAuthor,
                        onReportPost = requestReportPost,
                    )
                } else {
                    PostThreadLoadingSheet(
                        backLabel = currentBackLabel,
                        onDismiss = viewModel::navigateBack,
                    )
                }
            }
            repostTargetPost?.let { target ->
                RepostOptionsSheet(
                    post = target,
                    onDismiss = { repostTargetPost = null },
                    onRepost = viewModel::repostPost,
                    onUnrepost = viewModel::unrepostPost,
                    onQuote = { quotingPost = it; showNewPostSheet = true },
                )
            }
            shareTargetPost?.let { target ->
                SharePostBottomSheet(
                    post = target,
                    conversations = state.conversations,
                    mutedHandles = state.mutedHandles,
                    mutedRootIds = state.mutedRootIds,
                    onDismiss = { shareTargetPost = null },
                    onSendToConversation = { conv, note -> viewModel.sharePostToConversation(target, conv, note) },
                    onCopyLink = { viewModel.copyPostDeepLink(context, it) },
                    onShareExternally = { viewModel.sharePostExternally(context, it) },
                    onToggleMuteHandle = viewModel::toggleMuteHandle,
                )
            }
            lightboxMediaUrl?.takeIf { it.isNotBlank() }?.let { PostPhotoLightboxDialog(it) { lightboxMediaUrl = null } }
            if (state.qrDialogOpen) {
                val unpairedNearbyBleFriends = remember(state.nearbyBleFriends, state.profiles) {
                    filterUnpairedNearbyBleFriends(state.nearbyBleFriends, state.profiles)
                }
                DisposableEffect(Unit) {
                    onDispose { viewModel.setBleHighPowerDiscovery(false) }
                }
                AddFriendQrDialog(
                    inviteUri = state.qrInviteUri,
                    shareUrl = state.qrShareUrl,
                    qrMatrix = state.qrMatrix,
                    nearbyBleFriends = unpairedNearbyBleFriends,
                    connectBannerMessage = state.connectBannerMessage,
                    connectedCelebration = state.connectedCelebration,
                    isConnecting = state.isConnecting,
                    initialTab = state.qrDialogInitialTab,
                    airShareState = state.airShare,
                    airShareQrMatrix = state.airShareQrMatrix,
                    airShareQrEncodeFailed = state.airShareQrEncodeFailed,
                    airShareStatusMessage = state.airShareStatusMessage,
                    prefilledAirShareReceiverUri = state.prefilledAirShareReceiverUri,
                    pendingAirShareSendUris = state.pendingAirShareSendUris,
                    pendingAirShareSendText = state.pendingAirShareSendText,
                    isTogglingAirShareReceive = state.isTogglingAirShareReceive,
                    busyAirShareOfferIds = state.busyAirShareOfferIds,
                    isSendingAirShareOffer = state.isSendingAirShareOffer,
                    onDismiss = viewModel::closeQrDialog,
                    onConnectInvite = viewModel::connectInviteLink,
                    onSayHello = viewModel::sayHelloToConnectedFriend,
                    onShareInvite = { viewModel.shareMyInviteLink(context) },
                    onRotateInviteCode = viewModel::rotateInviteTicket,
                    onBlePermissionsGranted = viewModel::onBlePermissionsGranted,
                    onStartAirShareReceive = viewModel::startAirShareReceive,
                    onStopAirShareReceive = viewModel::stopAirShareReceive,
                    onRefreshAirShareStatus = viewModel::refreshAirShareStatus,
                    onCreateAirShareOffer = viewModel::createAirShareOffer,
                    onAcceptAirShareOffer = viewModel::acceptAirShareOffer,
                    onDeclineAirShareOffer = viewModel::declineAirShareOffer,
                    onSaveAirShareItem = viewModel::saveAirShareItemToDownloads,
                    onShareAirShareItem = viewModel::shareAirShareItem,
                    onCopyAirShareItemText = viewModel::copyAirShareItemText,
                )
            }
            if (showSettingsSheet) {
                SettingsBottomSheet(
                    appearanceMode = state.appearanceMode,
                    privacySettings = state.privacySettings,
                    emojiPreferences = state.emojiPreferences,
                    localBoardOptedIn = state.localBoardOptedIn,
                    localDefaultPseudonymous = state.localDefaultPseudonymous,
                    mutedHandles = state.mutedHandles,
                    mutedRootIds = state.mutedRootIds,
                    blockedRootIds = state.blockedRootIds,
                    blockedAccounts = state.blockedAccounts,
                    profiles = state.profiles,
                    posts = state.posts,
                    reviewOptedIn = state.reviewOptedIn,
                    pendingReviewCount = state.pendingReviewCount,
                    myReachRestrictionTier = state.myReachRestrictionTier,
                    myRestrictionExpiresAtMs = state.myRestrictionExpiresAtMs,
                    homeRelayAddr = state.homeRelayAddr,
                    apkUpdate = state.apkUpdate,
                    linkedDevices = state.linkedDevices,
                    onDismiss = { showSettingsSheet = false },
                    onViewRecoveryCode = { showSettingsSheet = false; viewModel.openRecoveryCodeViewer() },
                    onShareInvite = {
                        showSettingsSheet = false
                        viewModel.shareMyInviteLink(context)
                    },
                    onSignInWithRecoveryKey = { code, label, relay, cb ->
                        viewModel.restoreProfileBackup(code, label, relay, cb)
                    },
                    isRestoringAccount = state.isRestoring,
                    restoreErrorMessage = state.restoreErrorMessage,
                    onClearRestoreError = viewModel::clearRestoreError,
                    onExportAccountBackup = viewModel::exportAccountBackup,
                    onImportAccountBackup = { pass, bytes, cb ->
                        viewModel.importAccountBackup(pass, bytes, "", cb)
                    },
                    onShowToast = viewModel::showToast,
                    onEditProfile = { showSettingsSheet = false; showEditProfileSheet = true },
                    onSelectAppearanceMode = viewModel::setAppearanceMode,
                    onUpdatePrivacySettings = viewModel::updatePrivacySettings,
                    onUpdateEmojiPreferences = viewModel::updateEmojiPreferences,
                    onUpdateLocalBoardPrefs = viewModel::updateLocalBoardPrefs,
                    onToggleMuteHandle = viewModel::toggleMuteHandle,
                    onUnmuteAccount = { entry ->
                        viewModel.toggleMuteAccount(
                            rootId = entry.rootId,
                            handle = entry.handle,
                            peerId = entry.peerId,
                            explicitlyMute = false,
                        )
                    },
                    onUnblockAccount = viewModel::unblockAccount,
                    onSetReviewOptIn = viewModel::setReviewOptIn,
                    onOpenCommunityReview = viewModel::openCommunityReviewSheet,
                    onSaveHomeRelay = viewModel::saveHomeRelay,
                    onTriggerAppUpdate = viewModel::triggerVerifiedAppUpdate,
                    onShareApk = { showSettingsSheet = false; shareMyceliumApk(context) },
                    onRevokeDevice = viewModel::revokeLinkedDevice,
                    onOpenUserProfile = viewModel::openUserProfile,
                )
            }
            contextNoteTargetPost?.let { targetPost ->
                AddContextNoteSheet(
                    post = targetPost,
                    onDismiss = { contextNoteTargetPost = null },
                    onPublish = viewModel::addContextNote,
                )
            }
            reportTarget?.let { target ->
                ReportBottomSheet(
                    target = target,
                    onDismiss = { reportTarget = null },
                    onSwitchToContextNote = { post -> contextNoteTargetPost = post },
                    onSubmitReport = { rep, categoryKey ->
                        viewModel.submitContentReport(
                            targetKind = rep.targetKind,
                            entityId = rep.entityId,
                            actorRootId = rep.actorRootId,
                            channelId = rep.channelId,
                            category = categoryKey,
                        )
                    },
                )
            }
            blockTarget?.let { target ->
                ConfirmBlockAccountDialog(
                    target = target,
                    onDismiss = { blockTarget = null },
                    onConfirm = { blk ->
                        viewModel.blockAccount(
                            rootId = blk.rootId,
                            handle = blk.handle,
                            peerId = blk.peerId,
                            displayName = blk.displayName,
                        )
                    },
                )
            }
            if (state.crisisSupportVisible) {
                CrisisSupport988Dialog(onDismiss = viewModel::dismissCrisisSupport)
            }
            if (state.communityReviewSheetOpen) {
                CommunityReviewSheet(
                    inbox = state.tribunalInbox,
                    reviewOptedIn = state.reviewOptedIn,
                    isLoading = state.isLoadingTribunalInbox,
                    busyCaseIds = state.busyTribunalCaseIds,
                    onRefresh = viewModel::refreshTribunalInbox,
                    onCommitPhase1 = viewModel::commitTribunalPhase1,
                    onCommitPhase2 = viewModel::commitTribunalPhase2,
                    onDismiss = viewModel::closeCommunityReviewSheet,
                )
            }
            if (showEditProfileSheet) {
                EditProfileBottomSheet(state.localDisplayName, state.localBio, { showEditProfileSheet = false }) { name, bio ->
                    viewModel.updateLocalProfile(name, bio); showEditProfileSheet = false
                }
            }
            if (showIntroduceSheet) {
                IntroduceFriendsSheet(
                    friends = state.profiles,
                    initialFriendAId = introduceInitialFriendId,
                    onDismiss = {
                        showIntroduceSheet = false
                        introduceInitialFriendId = null
                    },
                    onSubmit = viewModel::introduceFriends,
                )
            }
            state.recoveryCodeDialogCode?.let { RecoveryCodeDialog(it, viewModel::dismissRecoveryCodeDialog, viewModel::notifyRecoveryCodeCopied) }
        }
    }
}

@Composable
private fun UniversalSearchOverlay(
    query: String,
    results: SearchSnapshot,
    onOpenPostLink: (String) -> Unit,
    onSelectFriend: (FriendProfile) -> Unit,
    onSelectConversation: (ConversationSummary) -> Unit,
    onSelectMessage: (ChatMessage) -> Unit,
    onSelectEvent: (GatheringEvent) -> Unit,
    onSelectPost: (FeedPost) -> Unit,
    onOpenUserProfile: (peerId: String?, handle: String?, displayName: String?, avatarDataUrl: String?, rootId: String?) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    val context = LocalContext.current
    val is24Hour = remember(context) { DateFormat.is24HourFormat(context) }
    val isPostLink = query.startsWith("myc://post/v1/")
    LazyColumn(modifier = Modifier.fillMaxSize().background(colors.canvas).clickable(enabled = false) {}, contentPadding = PaddingValues(16.dp, 12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (query.isEmpty()) {
            item(key = "search-prompt") {
                Column(modifier = Modifier.fillMaxWidth().padding(16.dp, 48.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Search, null, tint = colors.inkTertiary, modifier = Modifier.size(34.dp))
                    Text("Search friends, messages, events, or posts", style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, textAlign = TextAlign.Center)
                }
            }
            return@LazyColumn
        }
        if (isPostLink) {
            item(key = "open-link") {
                SearchResultCard({ onOpenPostLink(query) }) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(38.dp)) {
                            Box(contentAlignment = Alignment.Center) { Icon(Icons.Rounded.AutoAwesome, null, tint = colors.brandPrimary, modifier = Modifier.size(18.dp)) }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Open Shared Post", style = MaterialTheme.typography.titleMedium, color = colors.brandPrimary)
                            Text(query, style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
        }
        if (results.isEmpty && !isPostLink) {
            item(key = "empty") {
                Column(modifier = Modifier.fillMaxWidth().padding(16.dp, 48.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Search, null, tint = colors.inkTertiary, modifier = Modifier.size(34.dp))
                    Text("No results for \"$query\"", style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, textAlign = TextAlign.Center)
                }
            }
            return@LazyColumn
        }
        if (results.friends.isNotEmpty()) {
            item(key = "hdr-f") { SearchHeader("Friends") }
            items(results.friends, key = { "f-${it.id}" }) { f ->
                SearchResultCard({ onSelectFriend(f) }) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        FriendAvatar(f.displayName, f.avatarColorHex, size = 38.dp, avatarData = f.avatarDataUrl)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(f.displayName, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            HandleWithTag(
                                handle = f.handle,
                                shortTag = f.shortTag,
                                style = MaterialTheme.typography.bodyMedium,
                                color = colors.inkSecondary,
                            )
                        }
                    }
                }
            }
        }
        if (results.conversations.isNotEmpty()) {
            item(key = "hdr-c") { SearchHeader("Conversations") }
            items(results.conversations, key = { "c-${it.id}" }) { c ->
                SearchResultCard({ onSelectConversation(c) }) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(36.dp)) {
                            Box(contentAlignment = Alignment.Center) { Icon(if (c.eventId != null) Icons.Outlined.Event else Icons.Outlined.ChatBubbleOutline, null, tint = colors.brandPrimary, modifier = Modifier.size(18.dp)) }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(c.title, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            if (c.kind == "dm" && !c.partnerHandle.isNullOrBlank()) {
                                HandleWithTag(
                                    handle = c.partnerHandle,
                                    shortTag = c.shortTag,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = colors.inkSecondary,
                                )
                            } else if (c.participantHandles.isNotEmpty()) {
                                Text(c.participantHandles.joinToString(" · "), style = MaterialTheme.typography.bodyMedium, color = colors.inkSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        }
                    }
                }
            }
        }
        if (results.messages.isNotEmpty()) {
            item(key = "hdr-m") { SearchHeader("Messages") }
            items(results.messages, key = { "m-${it.id}" }) { m ->
                SearchResultCard({ onSelectMessage(m) }) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                            modifier = Modifier.clip(RoundedCornerShape(4.dp)).clickable {
                                onOpenUserProfile(
                                    m.senderPeerId.takeIf { it.isNotBlank() },
                                    m.senderHandle.takeIf { it.isNotBlank() },
                                    m.senderDisplayName.takeIf { it.isNotBlank() },
                                    m.senderAvatarDataUrl,
                                    m.senderRootId.takeIf { it.isNotBlank() },
                                )
                            },
                        ) {
                            Text(
                                text = "${m.senderDisplayName} ·",
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.brandPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false),
                            )
                            HandleWithTag(
                                handle = m.senderHandle,
                                shortTag = m.shortTag,
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.brandPrimary,
                                tagColor = colors.brandPrimary.copy(alpha = 0.65f),
                            )
                        }
                        Text(if (m.isDeleted) "Message deleted" else m.body.ifBlank { m.mediaFilename ?: "Attachment" }, style = MaterialTheme.typography.bodyMedium, color = colors.inkPrimary, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        }
        if (results.events.isNotEmpty()) {
            item(key = "hdr-e") { SearchHeader("Events") }
            items(results.events, key = { "e-${it.eventId}" }) { e ->
                SearchResultCard({ onSelectEvent(e) }) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Surface(shape = CircleShape, color = colors.brandTint, modifier = Modifier.size(36.dp)) {
                            Box(contentAlignment = Alignment.Center) { Icon(Icons.Outlined.Event, null, tint = colors.brandPrimary, modifier = Modifier.size(18.dp)) }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(e.title, style = MaterialTheme.typography.titleMedium, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    text = "${formatLocalEventTime(e.startsUnixS, e.startsLabel, is24Hour)} · Hosted by",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = colors.inkSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false),
                                )
                                Text(
                                    text = e.hostDisplayName.ifBlank { e.hostHandle },
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = colors.brandPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.clip(RoundedCornerShape(4.dp)).clickable {
                                        onOpenUserProfile(
                                            e.hostPeerId.takeIf { it.isNotBlank() },
                                            e.hostHandle.takeIf { it.isNotBlank() },
                                            e.hostDisplayName.takeIf { it.isNotBlank() },
                                            null,
                                            e.hostRootId.takeIf { it.isNotBlank() },
                                        )
                                    },
                                )
                            }
                        }
                    }
                }
            }
        }
        if (results.posts.isNotEmpty()) {
            item(key = "hdr-p") { SearchHeader("Posts") }
            items(results.posts, key = { "p-${it.id}" }) { p ->
                val openPostAuthor: () -> Unit = {
                    onOpenUserProfile(
                        p.effectiveAuthorPeerId.takeIf { it.isNotBlank() },
                        p.effectiveAuthorHandle.takeIf { it.isNotBlank() },
                        p.effectiveAuthorName.takeIf { it.isNotBlank() },
                        p.effectiveAuthorAvatarUrl,
                        p.rootId.takeIf { it.isNotBlank() },
                    )
                }
                SearchResultCard({ onSelectPost(p) }) {
                    Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Box(modifier = Modifier.clickable(onClick = openPostAuthor)) {
                            FriendAvatar(p.effectiveAuthorName, p.avatarColorHex, size = 34.dp, avatarData = p.effectiveAuthorAvatarUrl)
                        }
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                                modifier = Modifier.clip(RoundedCornerShape(4.dp)).clickable(onClick = openPostAuthor),
                            ) {
                                Text(
                                    text = "${p.effectiveAuthorName} ·",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = colors.brandPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false),
                                )
                                HandleWithTag(
                                    handle = p.effectiveAuthorHandle,
                                    shortTag = p.effectiveShortTag,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = colors.brandPrimary,
                                    tagColor = colors.brandPrimary.copy(alpha = 0.65f),
                                )
                            }
                            Text(if (p.isDeleted) "Post deleted" else p.effectiveBody.ifBlank { "Shared a photo" }, style = MaterialTheme.typography.bodyMedium, color = colors.inkPrimary, maxLines = 3, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SearchHeader(title: String) {
    Text(title, style = MaterialTheme.typography.labelLarge, color = LocalMyceliumColors.current.inkSecondary, modifier = Modifier.padding(top = 4.dp, bottom = 2.dp))
}

@Composable
private fun SearchResultCard(onClick: () -> Unit, content: @Composable () -> Unit) {
    val colors = LocalMyceliumColors.current
    Surface(shape = RoundedCornerShape(16.dp), color = colors.subtle, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).border(1.dp, colors.hairline, RoundedCornerShape(16.dp)).clickable(onClick = onClick)) {
        Box(modifier = Modifier.padding(14.dp, 12.dp)) { content() }
    }
}

internal fun contextualRootTabTitle(tab: MyceliumTab): String = when (tab) {
    MyceliumTab.HOME -> "Mycelium"
    MyceliumTab.MESSAGES -> "Messages"
    MyceliumTab.FRIENDS -> "Friends"
    MyceliumTab.EVENTS -> "Upcoming Events"
    MyceliumTab.PROFILE -> "Profile"
}

@Composable
private fun MyceliumTopBar(
    state: MyceliumUiState,
    activeTab: MyceliumTab,
    onResetActiveTab: () -> Unit,
    onToggleSearch: () -> Unit,
    onExitSearch: () -> Unit,
    onSearchQueryChange: (String) -> Unit,
    onOpenQr: () -> Unit,
    onOpenSettings: () -> Unit,
    onAcceptClipboardInvite: () -> Unit = {},
    onDismissClipboardInvite: () -> Unit = {},
) {
    val colors = LocalMyceliumColors.current
    val topTitle = contextualRootTabTitle(activeTab)
    Column(modifier = Modifier.fillMaxWidth().background(colors.canvas).statusBarsPadding()) {
        Row(modifier = Modifier.fillMaxWidth().padding(16.dp, 10.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .clickable(onClick = onResetActiveTab)
                    .padding(end = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                MyceliumBrandMark(size = 26.dp, tint = colors.brandPrimary)
                Text(topTitle, fontSize = 20.sp, fontWeight = FontWeight.Bold, color = colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onToggleSearch) { Icon(if (state.searchActive) Icons.Rounded.Close else Icons.Rounded.Search, if (state.searchActive) "Close search" else "Search", tint = colors.inkPrimary) }
                IconButton(onClick = onOpenQr) { Icon(Icons.Rounded.QrCode2, "Add friend with QR", tint = colors.inkPrimary) }
                IconButton(onClick = onOpenSettings) {
                    Box {
                        Icon(Icons.Rounded.Settings, "Settings", tint = colors.inkPrimary)
                        if (state.apkUpdate.readyToInstall) Box(modifier = Modifier.align(Alignment.TopEnd).size(8.dp).clip(CircleShape).background(colors.brandPrimary))
                    }
                }
            }
        }
        AnimatedVisibility(visible = !state.clipboardInviteUri.isNullOrBlank() && !state.searchActive) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = colors.brandTint,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 16.dp, end = 16.dp, bottom = 10.dp)
                    .border(1.dp, colors.brandPrimary.copy(alpha = 0.30f), RoundedCornerShape(14.dp)),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 12.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(Icons.Rounded.Link, null, tint = colors.brandPrimary, modifier = Modifier.size(18.dp))
                    Text(
                        text = "Invite link ready — Connect",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.inkPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable(onClick = onAcceptClipboardInvite)
                            .padding(vertical = 4.dp),
                    )
                    Button(
                        onClick = onAcceptClipboardInvite,
                        shape = RoundedCornerShape(999.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.brandPrimary, contentColor = Color.White),
                    ) {
                        Text("Connect", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                    }
                    IconButton(
                        onClick = onDismissClipboardInvite,
                        modifier = Modifier.size(28.dp),
                    ) {
                        Icon(Icons.Rounded.Close, contentDescription = "Dismiss invite banner", tint = colors.inkSecondary, modifier = Modifier.size(16.dp))
                    }
                }
            }
        }
        AnimatedVisibility(visible = state.searchActive) {
            val searchFocusRequester = remember { FocusRequester() }
            LaunchedEffect(Unit) {
                searchFocusRequester.requestFocus()
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 6.dp, end = 16.dp, bottom = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                IconButton(onClick = onExitSearch) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescription = "Exit search",
                        tint = colors.inkPrimary,
                    )
                }
                OutlinedTextField(
                    value = state.searchQuery,
                    onValueChange = onSearchQueryChange,
                    modifier = Modifier
                        .weight(1f)
                        .focusRequester(searchFocusRequester),
                    placeholder = { Text("Search...", color = colors.inkTertiary) },
                    trailingIcon = if (state.searchQuery.isNotEmpty()) {
                        {
                            IconButton(onClick = { onSearchQueryChange("") }) {
                                Icon(Icons.Rounded.Close, contentDescription = "Clear search", tint = colors.inkSecondary)
                            }
                        }
                    } else null,
                    singleLine = true,
                    shape = RoundedCornerShape(999.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.brandPrimary,
                        unfocusedBorderColor = colors.hairline,
                        focusedContainerColor = colors.subtle,
                        unfocusedContainerColor = colors.subtle,
                        focusedTextColor = colors.inkPrimary,
                        unfocusedTextColor = colors.inkPrimary,
                    ),
                )
            }
        }
        HorizontalDivider(thickness = 1.dp, color = colors.hairline)
    }
}

@Composable
private fun TabBadgedIcon(
    icon: ImageVector,
    label: String,
    badgeCount: Int,
) {
    val colors = LocalMyceliumColors.current
    if (badgeCount > 0) {
        val badgeText = if (badgeCount > 99) "99+" else badgeCount.toString()
        BadgedBox(
            badge = {
                Badge(
                    containerColor = colors.brandPrimary,
                    contentColor = Color.White,
                ) {
                    Text(badgeText, fontWeight = FontWeight.Bold)
                }
            },
        ) {
            Icon(icon, contentDescription = label)
        }
    } else {
        Icon(icon, contentDescription = label)
    }
}

@Composable
private fun MyceliumBottomBar(
    selectedTab: MyceliumTab,
    unreadMessagesCount: Int = 0,
    pendingFriendsCount: Int = 0,
    onSelectTab: (MyceliumTab) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    Column {
        HorizontalDivider(thickness = 1.dp, color = colors.hairline)
        NavigationBar(containerColor = colors.canvas, contentColor = colors.inkPrimary, tonalElevation = 0.dp) {
            MyceliumTab.entries.forEach { tab ->
                val sel = tab == selectedTab
                val (sIcon, uIcon) = tabIcons(tab)
                val badgeCount = when (tab) {
                    MyceliumTab.MESSAGES -> unreadMessagesCount
                    MyceliumTab.FRIENDS -> pendingFriendsCount
                    else -> 0
                }
                NavigationBarItem(
                    selected = sel, onClick = { onSelectTab(tab) },
                    icon = { TabBadgedIcon(icon = if (sel) sIcon else uIcon, label = tab.label, badgeCount = badgeCount) },
                    label = { Text(tab.label, style = MaterialTheme.typography.labelSmall, maxLines = 1) },
                    colors = NavigationBarItemDefaults.colors(selectedIconColor = colors.brandPrimary, selectedTextColor = colors.brandPrimary, indicatorColor = colors.brandTint, unselectedIconColor = colors.inkSecondary, unselectedTextColor = colors.inkSecondary),
                )
            }
        }
    }
}

@Composable
private fun MyceliumNavRail(
    selectedTab: MyceliumTab,
    unreadMessagesCount: Int = 0,
    pendingFriendsCount: Int = 0,
    onSelectTab: (MyceliumTab) -> Unit,
) {
    val colors = LocalMyceliumColors.current
    NavigationRail(containerColor = colors.canvas, contentColor = colors.inkPrimary) {
        Spacer(Modifier.size(8.dp))
        MyceliumTab.entries.forEach { tab ->
            val sel = tab == selectedTab
            val (sIcon, uIcon) = tabIcons(tab)
            val badgeCount = when (tab) {
                MyceliumTab.MESSAGES -> unreadMessagesCount
                MyceliumTab.FRIENDS -> pendingFriendsCount
                else -> 0
            }
            NavigationRailItem(
                selected = sel, onClick = { onSelectTab(tab) },
                icon = { TabBadgedIcon(icon = if (sel) sIcon else uIcon, label = tab.label, badgeCount = badgeCount) },
                label = { Text(tab.label) },
                colors = NavigationRailItemDefaults.colors(selectedIconColor = colors.brandPrimary, selectedTextColor = colors.brandPrimary, indicatorColor = colors.brandTint, unselectedIconColor = colors.inkSecondary, unselectedTextColor = colors.inkSecondary),
            )
        }
    }
}

private fun tabIcons(tab: MyceliumTab): Pair<ImageVector, ImageVector> = when (tab) {
    MyceliumTab.HOME -> Icons.Rounded.Home to Icons.Outlined.Home
    MyceliumTab.MESSAGES -> Icons.Rounded.ChatBubble to Icons.Outlined.ChatBubbleOutline
    MyceliumTab.FRIENDS -> Icons.Rounded.Group to Icons.Outlined.Group
    MyceliumTab.EVENTS -> Icons.Rounded.Event to Icons.Outlined.Event
    MyceliumTab.PROFILE -> Icons.Rounded.Person to Icons.Outlined.Person
}

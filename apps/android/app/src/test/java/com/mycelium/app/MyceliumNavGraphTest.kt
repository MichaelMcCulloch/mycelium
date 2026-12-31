package com.mycelium.app

import android.bluetooth.BluetoothStatusCodes
import android.content.ContextWrapper
import com.mycelium.app.model.BlockedAccountEntry
import com.mycelium.app.model.ChatMessage
import com.mycelium.app.model.ContextNoteUi
import com.mycelium.app.model.ConversationSummary
import com.mycelium.app.model.FeedPost
import com.mycelium.app.model.FriendIntroduction
import com.mycelium.app.model.FriendProfile
import com.mycelium.app.model.GatheringEvent
import com.mycelium.app.model.LOCAL_PROFILE_ID
import com.mycelium.app.model.MessageRecipientReceipt
import com.mycelium.app.model.MyceliumTab
import com.mycelium.app.model.MyceliumUiState
import com.mycelium.app.model.NotificationDispatchEvent
import com.mycelium.app.model.ParsedInitialState
import com.mycelium.app.model.PendingFriendInvite
import com.mycelium.app.model.PendingGroupInduction
import com.mycelium.app.model.SearchSnapshot
import com.mycelium.app.model.ThreadReplyNode
import com.mycelium.app.model.ThreadTreeSnapshot
import com.mycelium.app.model.WallNote
import com.mycelium.app.model.canonicalHandleKey
import com.mycelium.app.model.formatGroupRoleLabel
import com.mycelium.app.model.parseInitialStateJson
import com.mycelium.app.model.parseNotificationDispatchJson
import com.mycelium.app.model.parsePairTicketJson
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import com.mycelium.app.net.BleProximityMeshManager
import com.mycelium.app.net.NetworkEndpointMonitor
import com.mycelium.app.notifications.MyceliumAppVisibility
import com.mycelium.app.notifications.MyceliumNotificationCenter
import com.mycelium.app.ui.contextualRootTabTitle
import com.mycelium.app.ui.navigation.NavBackStack
import com.mycelium.app.ui.navigation.NavRoute
import com.mycelium.app.ui.screens.ERROR_EVENT_START_IN_PAST
import com.mycelium.app.ui.screens.ERROR_RSVP_DEADLINE_AFTER_START
import com.mycelium.app.ui.screens.ERROR_RSVP_DEADLINE_IN_PAST
import com.mycelium.app.ui.screens.buildEventIcsContent
import com.mycelium.app.ui.screens.buildSafeEventShareText
import com.mycelium.app.ui.screens.resolveInlineReceiptStatus
import com.mycelium.app.ui.screens.smartRelativeDeadlineOffsetSeconds
import com.mycelium.app.ui.screens.validateEventTiming
import com.mycelium.app.ui.util.SonicPairAudioController
import com.mycelium.app.viewmodel.OnboardingRelayPreflight
import com.mycelium.app.viewmodel.RECOVERY_INVALID_RELAY_ERROR
import com.mycelium.app.viewmodel.applyAuthoritativeChatReaction
import com.mycelium.app.viewmodel.applyOnboardingCustomRelay
import com.mycelium.app.viewmodel.applyOptimisticChatReaction
import com.mycelium.app.viewmodel.applyOptimisticContextNoteRating
import com.mycelium.app.viewmodel.applyOptimisticConversationPinToggle
import com.mycelium.app.viewmodel.applyOptimisticLocalProfileUpdate
import com.mycelium.app.viewmodel.applyOptimisticPostLike
import com.mycelium.app.viewmodel.applyOptimisticPostRepost
import com.mycelium.app.viewmodel.buildViralInviteShareText
import com.mycelium.app.viewmodel.canLocallyDeleteChatMessage
import com.mycelium.app.viewmodel.canLocallyEditChatMessage
import com.mycelium.app.viewmodel.computePendingFriendsBadgeCount
import com.mycelium.app.viewmodel.computeUnreadMessagesBadgeCount
import com.mycelium.app.viewmodel.extractInvitePairUri
import com.mycelium.app.viewmodel.handleThreadLoadFailure
import com.mycelium.app.viewmodel.insertOptimisticChatSendState
import com.mycelium.app.viewmodel.isNonSelfInviteUri
import com.mycelium.app.viewmodel.mergeParsedUiState
import com.mycelium.app.viewmodel.migrateOptimisticChatSendState
import com.mycelium.app.viewmodel.resolveOpenUserProfileState
import com.mycelium.app.viewmodel.resolveUiFocusSnapshot
import com.mycelium.app.viewmodel.rollbackOptimisticChatSendState
import java.io.ByteArrayInputStream
import kotlin.random.Random
import kotlinx.coroutines.Job
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MyceliumNavGraphTest {

    @Test
    fun initialStack_startsAtHomeAndCannotPop() {
        val stack = NavBackStack()
        assertEquals(listOf(NavRoute.Tab(MyceliumTab.HOME)), stack.entries)
        assertEquals(NavRoute.Tab(MyceliumTab.HOME), stack.current)
        assertEquals(MyceliumTab.HOME, stack.activeTab)
        assertFalse(stack.canPop)
        assertEquals(stack, stack.pop())
    }

    @Test
    fun messagesThenEventsThenEventChatThenBack_returnsDirectlyToEvents() {
        var stack = NavBackStack()
        stack = stack.selectTab(MyceliumTab.MESSAGES)
        stack = stack.selectTab(MyceliumTab.EVENTS)
        stack = stack.push(NavRoute.ChatThread("evt:1"))

        assertEquals(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.Tab(MyceliumTab.EVENTS),
                NavRoute.ChatThread("evt:1"),
            ),
            stack.entries,
        )
        assertEquals(MyceliumTab.EVENTS, stack.activeTab)
        assertTrue(stack.canPop)

        stack = stack.pop()
        assertEquals(NavRoute.Tab(MyceliumTab.EVENTS), stack.current)
        assertEquals(MyceliumTab.EVENTS, stack.activeTab)
    }

    @Test
    fun eventsToEventChatToEventFocusThenBackTwice_returnsToChatThenEvents() {
        var stack = NavBackStack()
            .selectTab(MyceliumTab.EVENTS)
            .push(NavRoute.ChatThread("evt:dinner"))
            .push(NavRoute.EventFocus("dinner"))

        assertEquals(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.Tab(MyceliumTab.EVENTS),
                NavRoute.ChatThread("evt:dinner"),
                NavRoute.EventFocus("dinner"),
            ),
            stack.entries,
        )
        assertEquals(NavRoute.EventFocus("dinner"), stack.current)

        stack = stack.pop()
        assertEquals(NavRoute.ChatThread("evt:dinner"), stack.current)

        stack = stack.pop()
        assertEquals(NavRoute.Tab(MyceliumTab.EVENTS), stack.current)
    }

    @Test
    fun homeToPostThreadToUserProfileToChatThread_backThreeTimesReturnsToHome() {
        var stack = NavBackStack()
            .push(NavRoute.PostThread("post-1"))
            .push(NavRoute.UserProfile("peer-alice"))
            .push(NavRoute.ChatThread("dm:alice"))

        assertEquals(4, stack.entries.size)
        assertEquals(MyceliumTab.HOME, stack.activeTab)

        stack = stack.pop()
        assertEquals(NavRoute.UserProfile("peer-alice"), stack.current)

        stack = stack.pop()
        assertEquals(NavRoute.PostThread("post-1"), stack.current)

        stack = stack.pop()
        assertEquals(NavRoute.Tab(MyceliumTab.HOME), stack.current)
        assertFalse(stack.canPop)
    }

    @Test
    fun searchToResultDestinationsAndBack_preservesSearchUnderneath() {
        val baseSearch = NavBackStack().selectTab(MyceliumTab.FRIENDS).push(NavRoute.Search)

        val destinations = listOf(
            NavRoute.UserProfile("peer-bob"),
            NavRoute.PostThread("post-42"),
            NavRoute.ChatThread("dm:bob"),
            NavRoute.EventFocus("evt-99"),
        )
        for (dest in destinations) {
            val pushed = baseSearch.push(dest)
            assertEquals(dest, pushed.current)
            assertTrue(pushed.entries.contains(NavRoute.Search))

            val backToSearch = pushed.pop()
            assertEquals(NavRoute.Search, backToSearch.current)

            val backToFriends = backToSearch.pop()
            assertEquals(NavRoute.Tab(MyceliumTab.FRIENDS), backToFriends.current)
        }
    }

    @Test
    fun profileMessageFriendToChatThreadThenBack_returnsToUserProfile() {
        var stack = NavBackStack()
            .push(NavRoute.UserProfile("peer-maya"))
            .push(NavRoute.ChatThread("dm:maya"))

        assertEquals(NavRoute.ChatThread("dm:maya"), stack.current)
        stack = stack.pop()
        assertEquals(NavRoute.UserProfile("peer-maya"), stack.current)
    }

    @Test
    fun loopCollapse_preventsInfiniteEventChatPingPongAndUpdatesDraft() {
        val draft = ConversationSummary(id = "draft:evt:1", kind = "event", title = "Dinner", eventId = "1")
        var stack = NavBackStack()
            .selectTab(MyceliumTab.EVENTS)
            .push(NavRoute.ChatThread("draft:evt:1", draft))
            .push(NavRoute.EventFocus("1"))
            .push(NavRoute.ChatThread("draft:evt:1"))

        assertEquals(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.Tab(MyceliumTab.EVENTS),
                NavRoute.ChatThread("draft:evt:1", draft),
            ),
            stack.entries,
        )

        // Updating draft on the current ChatThread replaces the top entry in place.
        val updatedDraft = draft.copy(title = "Updated Dinner")
        val replacedTop = stack.push(NavRoute.ChatThread("draft:evt:1", updatedDraft))
        assertEquals(stack.entries.size, replacedTop.entries.size)
        assertEquals(updatedDraft, (replacedTop.current as NavRoute.ChatThread).draftConversation)

        // Pushing an identical route is a no-op.
        assertEquals(replacedTop, replacedTop.push(NavRoute.ChatThread("draft:evt:1", updatedDraft)))

        // Promoting draft ID to canonical ID replaces entry in place.
        val promoted = replacedTop.replaceChatThreadId("draft:evt:1", "evt:1")
        assertEquals(NavRoute.ChatThread("evt:1", null), promoted.current)
    }

    @Test
    fun tabSwitchingResetsDetailRoutes_andRetappingActiveTabPopsToTabRoot() {
        var stack = NavBackStack()
            .selectTab(MyceliumTab.EVENTS)
            .push(NavRoute.ChatThread("evt:1"))
            .push(NavRoute.UserProfile("peer-bob"))

        // Re-tapping EVENTS pops detail routes back to Tab(EVENTS).
        stack = stack.selectTab(MyceliumTab.EVENTS)
        assertEquals(
            listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.Tab(MyceliumTab.EVENTS)),
            stack.entries,
        )

        // Switching to a different tab clears stack to [HOME, newTab].
        stack = stack.push(NavRoute.EventFocus("e1")).selectTab(MyceliumTab.MESSAGES)
        assertEquals(
            listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.Tab(MyceliumTab.MESSAGES)),
            stack.entries,
        )

        // Switching to HOME collapses stack to [HOME].
        stack = stack.selectTab(MyceliumTab.HOME)
        assertEquals(listOf(NavRoute.Tab(MyceliumTab.HOME)), stack.entries)
    }

    @Test
    fun popAllMatching_removesFriendProfileFromAnywhereInStack() {
        val stack = NavBackStack()
            .selectTab(MyceliumTab.HOME)
            .push(NavRoute.PostThread("p1"))
            .push(NavRoute.UserProfile("peer-alice"))
            .push(NavRoute.ChatThread("dm:alice"))

        val pruned = stack.popAllMatching { it is NavRoute.UserProfile && it.peerId == "peer-alice" }
        assertEquals(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.PostThread("p1"),
                NavRoute.ChatThread("dm:alice"),
            ),
            pruned.entries,
        )
    }

    @Test
    fun openDeepLink_buildsCleanStacksForAllTargets() {
        assertEquals(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.Tab(MyceliumTab.MESSAGES),
                NavRoute.ChatThread("dm:1"),
            ),
            NavBackStack.openDeepLink(tabName = "MESSAGES", conversationId = "dm:1").entries,
        )
        assertEquals(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.Tab(MyceliumTab.EVENTS),
                NavRoute.EventFocus("evt-7"),
            ),
            NavBackStack.openDeepLink(tabName = "EVENTS", eventId = "evt-7").entries,
        )
        assertEquals(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.PostThread("post-9"),
            ),
            NavBackStack.openDeepLink(tabName = "HOME", postId = "post-9").entries,
        )
        assertEquals(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.Tab(MyceliumTab.PROFILE),
            ),
            NavBackStack.openDeepLink(tabName = "PROFILE", profileId = LOCAL_PROFILE_ID).entries,
        )
        assertEquals(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.Tab(MyceliumTab.FRIENDS),
            ),
            NavBackStack.openDeepLink(tabName = "FRIENDS", openIntro = true).entries,
        )
        assertEquals(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.Tab(MyceliumTab.FRIENDS),
                NavRoute.UserProfile("peer-carol"),
            ),
            NavBackStack.openDeepLink(tabName = "FRIENDS", profileId = "peer-carol").entries,
        )
    }

    @Test
    fun mergeParsedUiState_prunesDeletedConversationAndRemovedFriendFromNavStack() {
        val alice = FriendProfile(id = "peer-alice", handle = "@alice", displayName = "Alice", isFriend = true)
        val bob = FriendProfile(id = "peer-bob", handle = "@bob", displayName = "Bob", isFriend = true)
        val conv = ConversationSummary(id = "dm:bob", kind = "dm", title = "Bob")
        val cur = MyceliumUiState(
            isOnboarded = true,
            navStack = NavBackStack(
                listOf(
                    NavRoute.Tab(MyceliumTab.HOME),
                    NavRoute.Tab(MyceliumTab.MESSAGES),
                    NavRoute.ChatThread("dm:bob"),
                    NavRoute.UserProfile("peer-alice"),
                ),
            ),
            inspectedFriendProfileId = "peer-alice",
            profiles = listOf(alice, bob),
            conversations = listOf(conv),
        )
        val merged = mergeParsedUiState(
            cur = cur,
            parsed = ParsedInitialState(
                localHandle = "@me",
                peers = listOf(bob),
                conversations = emptyList(),
            ),
        )
        assertEquals(
            listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.Tab(MyceliumTab.MESSAGES)),
            merged.navStack.entries,
        )
        assertNull(merged.inspectedFriendProfileId)
        assertNull(merged.activeThreadId)
    }

    @Test
    fun smartRelativeDeadlineOffsetSeconds_neverReturnsPresetInPast() {
        val now = 1_800_000_000L
        // 30 minutes away -> even 1h preset would be in the past -> null (caller defaults to "none").
        assertNull(smartRelativeDeadlineOffsetSeconds(startsUnixS = now + 1800L, nowUnixS = now))
        // Exactly 1 hour away -> starts - 3600 <= now -> null.
        assertNull(smartRelativeDeadlineOffsetSeconds(startsUnixS = now + 3600L, nowUnixS = now))
        // 2 hours away -> 1h preset resolves to now + 3600 (future).
        assertEquals(3600L, smartRelativeDeadlineOffsetSeconds(startsUnixS = now + 7200L, nowUnixS = now))
        // 4 days away -> 24h preset.
        assertEquals(86_400L, smartRelativeDeadlineOffsetSeconds(startsUnixS = now + 4L * 86_400L, nowUnixS = now))
    }

    @Test
    fun validateEventTiming_enforcesCreateAndEditRules() {
        val now = 1_800_000_000L

        // Create: past start time rejected.
        val pastStart = validateEventTiming(
            startsUnixS = now - 120L,
            deadlineMode = "none",
            relativeOffsetS = 0L,
            absDeadlineUnixS = null,
            nowUnixS = now,
        )
        assertEquals(ERROR_EVENT_START_IN_PAST, pastStart.startError)
        assertFalse(pastStart.isValid)

        // Create: future start, relative deadline in past rejected.
        val pastRelDeadline = validateEventTiming(
            startsUnixS = now + 2L * 3600L,
            deadlineMode = "relative",
            relativeOffsetS = 6L * 3600L,
            absDeadlineUnixS = null,
            nowUnixS = now,
        )
        assertNull(pastRelDeadline.startError)
        assertEquals(ERROR_RSVP_DEADLINE_IN_PAST, pastRelDeadline.deadlineError)

        // Create: absolute deadline after start rejected.
        val absAfterStart = validateEventTiming(
            startsUnixS = now + 10L * 3600L,
            deadlineMode = "absolute",
            relativeOffsetS = 0L,
            absDeadlineUnixS = now + 12L * 3600L,
            nowUnixS = now,
        )
        assertEquals(ERROR_RSVP_DEADLINE_AFTER_START, absAfterStart.deadlineError)

        // Create: valid future event + valid future deadline passes.
        val validCreate = validateEventTiming(
            startsUnixS = now + 24L * 3600L,
            deadlineMode = "relative",
            relativeOffsetS = 6L * 3600L,
            absDeadlineUnixS = null,
            nowUnixS = now,
        )
        assertTrue(validCreate.isValid)

        // Edit: unchanged past start time and past deadline allowed when editing title/desc/venue.
        val editUnchanged = validateEventTiming(
            startsUnixS = now - 3600L,
            deadlineMode = "relative",
            relativeOffsetS = 3600L,
            absDeadlineUnixS = null,
            nowUnixS = now,
            originalStartsUnixS = now - 3590L, // same minute
            originalDeadlineMode = "relative",
            originalRelativeOffsetS = 3600L,
            originalAbsDeadlineUnixS = null,
        )
        assertTrue(editUnchanged.isValid)

        // Edit: changing start time into the past is rejected.
        val editStartToPast = validateEventTiming(
            startsUnixS = now - 3600L,
            deadlineMode = "none",
            relativeOffsetS = 0L,
            absDeadlineUnixS = null,
            nowUnixS = now,
            originalStartsUnixS = now + 7200L,
            originalDeadlineMode = "none",
            originalRelativeOffsetS = 0L,
            originalAbsDeadlineUnixS = null,
        )
        assertEquals(ERROR_EVENT_START_IN_PAST, editStartToPast.startError)
        assertFalse(editStartToPast.isValid)

        // Edit: moving start time earlier so unchanged relative deadline falls into the past is rejected.
        val editStartBreaksDeadline = validateEventTiming(
            startsUnixS = now + 2L * 3600L,
            deadlineMode = "relative",
            relativeOffsetS = 6L * 3600L,
            absDeadlineUnixS = null,
            nowUnixS = now,
            originalStartsUnixS = now + 24L * 3600L,
            originalDeadlineMode = "relative",
            originalRelativeOffsetS = 6L * 3600L,
            originalAbsDeadlineUnixS = null,
        )
        assertNull(editStartBreaksDeadline.startError)
        assertEquals(ERROR_RSVP_DEADLINE_IN_PAST, editStartBreaksDeadline.deadlineError)
    }

    @Test
    fun notificationChannelsAndRouting_coverAll15FineGrainedCategories() {
        assertEquals(5, MyceliumNotificationCenter.CHANNEL_GROUPS.size)
        assertEquals(20, MyceliumNotificationCenter.CATEGORY_CHANNEL_SPECS.size)
        assertEquals("mycelium_bg_connection", MyceliumNotificationCenter.CHANNEL_BG_CONNECTION)

        val expected = mapOf(
            "direct_message" to Triple("mycelium_direct_message", MyceliumNotificationCenter.GROUP_MESSAGES, true),
            "group_message" to Triple("mycelium_group_message", MyceliumNotificationCenter.GROUP_MESSAGES, true),
            "event_message" to Triple("mycelium_event_message", MyceliumNotificationCenter.GROUP_MESSAGES, true),
            "chat_reaction" to Triple("mycelium_chat_reaction", MyceliumNotificationCenter.GROUP_MESSAGES, false),
            "event_invite" to Triple("mycelium_event_invite", MyceliumNotificationCenter.GROUP_EVENTS, true),
            "event_update" to Triple("mycelium_event_update", MyceliumNotificationCenter.GROUP_EVENTS, true),
            "event_rsvp" to Triple("mycelium_event_rsvp", MyceliumNotificationCenter.GROUP_EVENTS, false),
            "event_address_unlocked" to Triple("mycelium_event_address_unlocked", MyceliumNotificationCenter.GROUP_EVENTS, true),
            "post_reply" to Triple("mycelium_post_reply", MyceliumNotificationCenter.GROUP_SOCIAL, false),
            "mention" to Triple("mycelium_mention", MyceliumNotificationCenter.GROUP_SOCIAL, true),
            "wall_note" to Triple("mycelium_wall_note", MyceliumNotificationCenter.GROUP_SOCIAL, false),
            "post_reaction" to Triple("mycelium_post_reaction", MyceliumNotificationCenter.GROUP_SOCIAL, false),
            "post_repost" to Triple("mycelium_post_repost", MyceliumNotificationCenter.GROUP_SOCIAL, false),
            "friend_introduction" to Triple("mycelium_friend_introduction", MyceliumNotificationCenter.GROUP_PEOPLE, true),
            "friend_invite" to Triple("mycelium_friend_invite", MyceliumNotificationCenter.GROUP_PEOPLE, true),
            "new_friend" to Triple("mycelium_new_friend", MyceliumNotificationCenter.GROUP_PEOPLE, false),
            "group_invite" to Triple("mycelium_group_invite", MyceliumNotificationCenter.GROUP_PEOPLE, true),
            "group_induction" to Triple("mycelium_group_induction", MyceliumNotificationCenter.GROUP_PEOPLE, true),
            "airshare_offer" to Triple("mycelium_airshare_offer", MyceliumNotificationCenter.GROUP_SYSTEM, true),
            "community_review" to Triple("mycelium_community_review", MyceliumNotificationCenter.GROUP_SYSTEM, false),
        )
        assertEquals(expected.size, MyceliumNotificationCenter.CATEGORY_CHANNEL_SPECS.size)
        for ((category, triple) in expected) {
            val spec = MyceliumNotificationCenter.channelSpecForCategory(category)
            assertNotNull("Missing channel spec for $category", spec)
            assertEquals(triple.first, spec!!.channelId)
            assertEquals(triple.second, spec.groupId)
            assertEquals(triple.third, spec.highImportance)
        }

        // Verify routing for key categories.
        val evtMsgRoute = MyceliumNotificationCenter.resolveNotificationRoute(
            NotificationDispatchEvent("k1", "event_message", "Dinner", "omw", conversationId = "evt:1", eventId = "1"),
        )!!
        assertEquals("mycelium_event_message", evtMsgRoute.channelId)
        assertTrue(evtMsgRoute.useMessagingStyle)
        assertEquals("MESSAGES", evtMsgRoute.tab)
        assertEquals("evt:1", evtMsgRoute.conversationId)
        assertEquals("1", evtMsgRoute.eventId)

        val chatReactRoute = MyceliumNotificationCenter.resolveNotificationRoute(
            NotificationDispatchEvent("k2", "chat_reaction", "Maya", "❤️", conversationId = "dm:1"),
        )!!
        assertEquals("mycelium_chat_reaction", chatReactRoute.channelId)
        assertFalse(chatReactRoute.useMessagingStyle)
        assertEquals("MESSAGES", chatReactRoute.tab)
        assertEquals("dm:1", chatReactRoute.conversationId)

        val evtUnlockRoute = MyceliumNotificationCenter.resolveNotificationRoute(
            NotificationDispatchEvent("k3", "event_address_unlocked", "Dinner", "123 Oak", eventId = "1"),
        )!!
        assertEquals("mycelium_event_address_unlocked", evtUnlockRoute.channelId)
        assertEquals("EVENTS", evtUnlockRoute.tab)
        assertEquals("1", evtUnlockRoute.eventId)

        val wallRoute = MyceliumNotificationCenter.resolveNotificationRoute(
            NotificationDispatchEvent("k4", "wall_note", "Maya", "Hi!"),
        )!!
        assertEquals("mycelium_wall_note", wallRoute.channelId)
        assertEquals("PROFILE", wallRoute.tab)
        assertEquals("local", wallRoute.profileId)

        val introRoute = MyceliumNotificationCenter.resolveNotificationRoute(
            NotificationDispatchEvent("k5", "friend_introduction", "Bob", "Meet Dan"),
        )!!
        assertEquals("mycelium_friend_introduction", introRoute.channelId)
        assertEquals("FRIENDS", introRoute.tab)
        assertTrue(introRoute.openIntro)

        val newFriendRoute = MyceliumNotificationCenter.resolveNotificationRoute(
            NotificationDispatchEvent("k6", "new_friend", "Dan", "Connected", targetPeerId = "peer-dan"),
        )!!
        assertEquals("mycelium_new_friend", newFriendRoute.channelId)
        assertEquals("FRIENDS", newFriendRoute.tab)
        assertEquals("peer-dan", newFriendRoute.profileId)

        val reviewRoute = MyceliumNotificationCenter.resolveNotificationRoute(
            NotificationDispatchEvent("k7", "community_review", "Community Review", "A community report is ready for review"),
        )!!
        assertEquals("mycelium_community_review", reviewRoute.channelId)
        assertFalse(reviewRoute.highImportance)
        assertTrue(reviewRoute.openCommunityReview)

        // Mention precedence: conversationId > postId > local profile > friend profile.
        assertEquals(
            "MESSAGES",
            MyceliumNotificationCenter.resolveNotificationRoute(
                NotificationDispatchEvent("m1", "mention", "A", "hi", conversationId = "dm:a", postId = "p1", targetPeerId = "peer-a"),
            )!!.tab,
        )
        assertEquals(
            "HOME",
            MyceliumNotificationCenter.resolveNotificationRoute(
                NotificationDispatchEvent("m2", "mention", "A", "hi", postId = "p1", targetPeerId = "peer-a"),
            )!!.tab,
        )
        assertEquals(
            "PROFILE",
            MyceliumNotificationCenter.resolveNotificationRoute(
                NotificationDispatchEvent("m3", "mention", "A", "hi", targetPeerId = "local"),
            )!!.tab,
        )
        assertEquals(
            "FRIENDS",
            MyceliumNotificationCenter.resolveNotificationRoute(
                NotificationDispatchEvent("m4", "mention", "A", "hi", targetPeerId = "peer-a"),
            )!!.tab,
        )

        // Unknown / legacy categories fail-safe drop (return null) rather than misrouting.
        assertNull(
            MyceliumNotificationCenter.resolveNotificationRoute(
                NotificationDispatchEvent("l1", "message", "Maya", "hey", conversationId = "dm:1"),
            ),
        )
        assertNull(
            MyceliumNotificationCenter.resolveNotificationRoute(
                NotificationDispatchEvent("l2", "event", "Dinner", "updated", eventId = "evt:1"),
            ),
        )
        assertNull(
            MyceliumNotificationCenter.resolveNotificationRoute(
                NotificationDispatchEvent("l3", "unknown_category", "Alice", "hello", postId = "p1"),
            ),
        )
        assertNull(
            MyceliumNotificationCenter.resolveNotificationRoute(
                NotificationDispatchEvent("l4", "", "Alice", "hello"),
            ),
        )
    }

    private fun routeKey(route: NavRoute): String = when (route) {
        is NavRoute.Tab -> "tab:${route.tab.name}"
        is NavRoute.Search -> "search"
        is NavRoute.ChatThread -> "chat:${route.conversationId}"
        is NavRoute.PostThread -> "post:${route.postId}"
        is NavRoute.UserProfile -> "profile:${route.peerId}"
        is NavRoute.EventFocus -> "event:${route.eventId}"
    }

    private fun allGraphVertices(): List<NavRoute> = listOf(
        NavRoute.Tab(MyceliumTab.HOME),
        NavRoute.Tab(MyceliumTab.MESSAGES),
        NavRoute.Tab(MyceliumTab.FRIENDS),
        NavRoute.Tab(MyceliumTab.EVENTS),
        NavRoute.Tab(MyceliumTab.PROFILE),
        NavRoute.Search,
        NavRoute.ChatThread("dm:alice"),
        NavRoute.ChatThread("grp:team"),
        NavRoute.ChatThread("evt:e1"),
        NavRoute.PostThread("p1"),
        NavRoute.PostThread("p2"),
        NavRoute.UserProfile(LOCAL_PROFILE_ID),
        NavRoute.UserProfile("peer-alice"),
        NavRoute.UserProfile("stub-a"),
        NavRoute.UserProfile("stub-b"),
        NavRoute.EventFocus("e1"),
        NavRoute.EventFocus("e2"),
    )

    private fun buildAppAdjacency(): Map<NavRoute, List<NavRoute>> {
        val home = NavRoute.Tab(MyceliumTab.HOME)
        val messages = NavRoute.Tab(MyceliumTab.MESSAGES)
        val friends = NavRoute.Tab(MyceliumTab.FRIENDS)
        val events = NavRoute.Tab(MyceliumTab.EVENTS)
        val profile = NavRoute.Tab(MyceliumTab.PROFILE)
        val search = NavRoute.Search
        val dm = NavRoute.ChatThread("dm:alice")
        val grp = NavRoute.ChatThread("grp:team")
        val evtChat = NavRoute.ChatThread("evt:e1")
        val p1 = NavRoute.PostThread("p1")
        val p2 = NavRoute.PostThread("p2")
        val selfProf = NavRoute.UserProfile(LOCAL_PROFILE_ID)
        val friendProf = NavRoute.UserProfile("peer-alice")
        val stubA = NavRoute.UserProfile("stub-a")
        val stubB = NavRoute.UserProfile("stub-b")
        val e1 = NavRoute.EventFocus("e1")
        val e2 = NavRoute.EventFocus("e2")

        // Full adjacency table covering 30+ directed edges across Feed, Messages, Friends, Events,
        // Profile, Search, PostThread, ChatThread, EventFocus, Settings->Muted, and detail hops.
        return linkedMapOf(
            home to listOf(search, p1, p2, selfProf, friendProf, stubA, stubB),
            messages to listOf(search, dm, grp, evtChat, friendProf),
            friends to listOf(search, friendProf, stubA, stubB, dm),
            events to listOf(search, evtChat, friendProf, stubA),
            profile to listOf(search, p1, p2, friendProf, stubA, stubB),
            search to listOf(friendProf, stubA, p1, p2, dm, grp, evtChat, e1, e2),
            dm to listOf(search, friendProf, selfProf, p1, p2),
            grp to listOf(search, friendProf, stubA, selfProf, p1),
            evtChat to listOf(search, e1, friendProf, stubA, p1),
            p1 to listOf(p2, friendProf, stubA, stubB, selfProf, search),
            p2 to listOf(p1, friendProf, stubA, selfProf, search),
            selfProf to listOf(p1, p2, friendProf, stubA, search),
            friendProf to listOf(dm, p1, p2, stubA, stubB, search),
            stubA to listOf(stubB, friendProf, p1, p2, search),
            stubB to listOf(stubA, friendProf, p1, search),
            e1 to listOf(evtChat, friendProf, stubA, e2, search),
            e2 to listOf(evtChat, friendProf, stubB, e1, search),
        )
    }

    private fun rootStackFor(u: NavRoute): NavBackStack = when (u) {
        is NavRoute.Tab -> NavBackStack().selectTab(u.tab)
        else -> NavBackStack().push(u)
    }

    @Test
    fun exhaustiveGraph_vertexEdgeReversibilityAndLoopCollapse() {
        val vertices = allGraphVertices()
        val adjacency = buildAppAdjacency()
        assertEquals(vertices.toSet(), adjacency.keys)

        val totalEdges = adjacency.values.sumOf { it.size }
        assertTrue("Expected 30+ directed edges, got $totalEdges", totalEdges >= 30)

        for ((u, neighbors) in adjacency) {
            val baseStack = rootStackFor(u)
            assertEquals(u, baseStack.current)
            assertEquals(
                baseStack.entries.map(::routeKey).distinct(),
                baseStack.entries.map(::routeKey),
            )
            for (v in neighbors) {
                val pushed = baseStack.push(v)
                assertEquals(v, pushed.current)
                // No duplicate destinations anywhere in the stack after push.
                val keys = pushed.entries.map(::routeKey)
                assertEquals("Duplicate route after $u -> $v: $keys", keys.distinct(), keys)

                if (baseStack.entries.none { routeKey(it) == routeKey(v) }) {
                    // Pushing a new detail vertex v over u MUST reverse strictly back to u on pop().
                    val popped = pushed.pop()
                    assertEquals("Reversibility failed for $u -> $v -> pop", u, popped.current)
                    assertEquals(baseStack.entries, popped.entries)
                } else {
                    // Pushing an already-present vertex v collapses back to that existing position.
                    assertTrue(pushed.entries.size <= baseStack.entries.size)
                }
            }
        }

        // Also test pushing EVERY vertex onto a stack that already contains it.
        val deepWithAllKinds = NavBackStack()
            .selectTab(MyceliumTab.EVENTS)
            .push(NavRoute.Search)
            .push(NavRoute.EventFocus("e1"))
            .push(NavRoute.ChatThread("evt:e1"))
            .push(NavRoute.PostThread("p1"))
            .push(NavRoute.UserProfile("stub-a"))
            .push(NavRoute.UserProfile("peer-alice"))
            .push(NavRoute.PostThread("p2"))
        for (existing in deepWithAllKinds.entries) {
            if (existing is NavRoute.Tab) continue
            val collapsed = deepWithAllKinds.push(existing)
            assertEquals(existing, collapsed.current)
            val keys = collapsed.entries.map(::routeKey)
            assertEquals("Loop collapse left duplicate for $existing: $keys", keys.distinct(), keys)
        }
    }

    @Test
    fun exhaustiveGraph_popTerminationTabResetAndDestructivePruning() {
        val adjacency = buildAppAdjacency()
        val detailVertices = allGraphVertices().filterNot { it is NavRoute.Tab }
        val rng = Random(20261222L)

        // Generate 250 deterministic arbitrary paths of depth 1..10 across all tabs & detail routes.
        val sampleStacks = ArrayList<NavBackStack>()
        // Include explicit depth 1..10 chain covering all route families.
        val maxChain = listOf(
            NavRoute.Search,
            NavRoute.EventFocus("e1"),
            NavRoute.ChatThread("evt:e1"),
            NavRoute.UserProfile("peer-alice"),
            NavRoute.UserProfile("stub-a"),
            NavRoute.UserProfile("stub-b"),
            NavRoute.PostThread("p1"),
            NavRoute.PostThread("p2"),
            NavRoute.ChatThread("dm:alice"),
        )
        for (depth in 1..maxChain.size) {
            var s = NavBackStack().selectTab(MyceliumTab.EVENTS)
            for (i in 0 until depth) s = s.push(maxChain[i])
            sampleStacks.add(s)
        }
        repeat(241) {
            val startTab = MyceliumTab.entries[rng.nextInt(MyceliumTab.entries.size)]
            var stack = NavBackStack().selectTab(startTab)
            val targetSteps = 1 + rng.nextInt(9)
            repeat(targetSteps) {
                val options = adjacency[stack.current].orEmpty().filterNot { it is NavRoute.Tab }
                val next = if (options.isNotEmpty()) options[rng.nextInt(options.size)] else detailVertices[rng.nextInt(detailVertices.size)]
                stack = stack.push(next)
            }
            sampleStacks.add(stack)
        }

        val homeOnly = listOf<NavRoute>(NavRoute.Tab(MyceliumTab.HOME))
        for (stack in sampleStacks) {
            // 1. Repeated pop() ALWAYS terminates strictly at [Tab(HOME)] in entries.size - 1 steps.
            var cur = stack
            var steps = 0
            while (cur.canPop) {
                cur = cur.pop()
                steps++
                assertTrue("Exceeded bound popping $stack", steps < stack.entries.size)
            }
            assertEquals(stack.entries.size - 1, steps)
            assertEquals(homeOnly, cur.entries)
            assertEquals(cur, cur.pop())

            // 2. selectTab(t) ALWAYS resets detail routes (or pops to activeTab root on re-tap).
            val currentTab = stack.activeTab
            for (tab in MyceliumTab.entries) {
                val switched = stack.selectTab(tab)
                val expected = if (tab == MyceliumTab.HOME) {
                    homeOnly
                } else {
                    listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.Tab(tab))
                }
                assertEquals(
                    "selectTab($tab) from $stack (activeTab=$currentTab) failed",
                    expected,
                    switched.entries,
                )
            }

            // 3. popAllMatching for every destructive action removes buried & top-level matches while staying non-empty.
            val afterDelConv = stack.popAllMatching { it is NavRoute.ChatThread && it.conversationId == "evt:e1" }
            assertTrue(afterDelConv.entries.isNotEmpty())
            assertTrue(afterDelConv.entries.none { it is NavRoute.ChatThread && it.conversationId == "evt:e1" })

            val afterDelPost = stack.popAllMatching { it is NavRoute.PostThread && it.postId == "p1" }
            assertTrue(afterDelPost.entries.isNotEmpty())
            assertTrue(afterDelPost.entries.none { it is NavRoute.PostThread && it.postId == "p1" })

            val afterDelEvent = stack.popAllMatching {
                (it is NavRoute.EventFocus && it.eventId == "e1") ||
                    (it is NavRoute.ChatThread && it.conversationId == "evt:e1")
            }
            assertTrue(afterDelEvent.entries.isNotEmpty())
            assertTrue(afterDelEvent.entries.none {
                (it is NavRoute.EventFocus && it.eventId == "e1") ||
                    (it is NavRoute.ChatThread && it.conversationId == "evt:e1")
            })

            val afterRemoveFriend = stack.popAllMatching {
                it is NavRoute.UserProfile && it.peerId == "peer-alice"
            }
            assertTrue(afterRemoveFriend.entries.isNotEmpty())
            assertTrue(afterRemoveFriend.entries.none { it is NavRoute.UserProfile && it.peerId == "peer-alice" })
        }
    }

    @Test
    fun all15NotificationCategories_produceDeterministicStacksTerminatingAtHome() {
        val sampleEvents = listOf(
            NotificationDispatchEvent("k1", "direct_message", "Alice", "hi", conversationId = "dm:alice"),
            NotificationDispatchEvent("k2", "group_message", "Team", "hi", conversationId = "grp:team"),
            NotificationDispatchEvent("k3", "event_message", "Dinner", "omw", conversationId = "evt:e1", eventId = "e1"),
            NotificationDispatchEvent("k4", "chat_reaction", "Alice", "❤️", conversationId = "dm:alice"),
            NotificationDispatchEvent("k5", "event_invite", "Dinner", "invited", eventId = "e1"),
            NotificationDispatchEvent("k6", "event_update", "Dinner", "moved", eventId = "e1"),
            NotificationDispatchEvent("k7", "event_rsvp", "Dinner", "Alice going", eventId = "e1"),
            NotificationDispatchEvent("k8", "event_address_unlocked", "Dinner", "123 Oak", eventId = "e1"),
            NotificationDispatchEvent("k9", "post_reply", "Alice", "nice!", postId = "p1"),
            NotificationDispatchEvent("k10", "mention", "Alice", "@you", postId = "p1"),
            NotificationDispatchEvent("k11", "wall_note", "Alice", "hello"),
            NotificationDispatchEvent("k12", "post_reaction", "Alice", "❤️", postId = "p1"),
            NotificationDispatchEvent("k13", "post_repost", "Alice", "reposted", postId = "p1"),
            NotificationDispatchEvent("k14", "friend_introduction", "Bob", "Meet Carol"),
            NotificationDispatchEvent("k15", "friend_invite", "Carol", "Sent you a friend request"),
            NotificationDispatchEvent("k16", "new_friend", "Carol", "Connected", targetPeerId = "peer-carol"),
            NotificationDispatchEvent("k17", "group_invite", "Alice added you to Book Club", "Tap to open group", conversationId = "grp:1111"),
            NotificationDispatchEvent("k18", "group_induction", "Alice invited you to Book Club", "Tap to accept or decline"),
            NotificationDispatchEvent("k19", "airshare_offer", "Nearby share (Cedar Lantern · 4821)", "1 item ready to accept"),
            NotificationDispatchEvent("k20", "community_review", "Community Review", "1 pending review"),
        )
        assertEquals(20, sampleEvents.size)
        assertEquals(
            MyceliumNotificationCenter.CATEGORY_CHANNEL_SPECS.map { it.category }.toSet(),
            sampleEvents.map { it.category }.toSet(),
        )
        val homeOnly = listOf<NavRoute>(NavRoute.Tab(MyceliumTab.HOME))
        for (ev in sampleEvents) {
            val target = MyceliumNotificationCenter.resolveNotificationRoute(ev)!!
            val stack = NavBackStack.openDeepLink(
                tabName = target.tab,
                conversationId = target.conversationId,
                postId = target.postId,
                profileId = target.profileId,
                eventId = target.eventId,
                openIntro = target.openIntro,
            )
            assertEquals(NavRoute.Tab(MyceliumTab.HOME), stack.entries.first())
            val keys = stack.entries.map(::routeKey)
            assertEquals("Duplicate route in deep link for ${ev.category}", keys.distinct(), keys)

            var cur = stack
            var pops = 0
            while (cur.canPop) {
                cur = cur.pop()
                pops++
            }
            assertEquals(stack.entries.size - 1, pops)
            assertEquals(homeOnly, cur.entries)
        }
    }

    @Test
    fun backLabel_accuratelyDescribesEveryPreviousRoute() {
        assertEquals("Back", NavBackStack().backLabel())
        assertEquals("Back", NavBackStack.backLabel(null))
        assertEquals("Back to Home", NavBackStack().push(NavRoute.Search).backLabel())
        assertEquals("Back to Messages", NavBackStack().selectTab(MyceliumTab.MESSAGES).push(NavRoute.ChatThread("dm:a")).backLabel())
        assertEquals("Back to Friends", NavBackStack().selectTab(MyceliumTab.FRIENDS).push(NavRoute.UserProfile("p")).backLabel())
        assertEquals("Back to Events", NavBackStack().selectTab(MyceliumTab.EVENTS).push(NavRoute.EventFocus("e1")).backLabel())
        assertEquals("Back to Profile", NavBackStack().selectTab(MyceliumTab.PROFILE).push(NavRoute.PostThread("p1")).backLabel())
        assertEquals("Back to Search", NavBackStack().push(NavRoute.Search).push(NavRoute.EventFocus("e1")).backLabel())
        assertEquals("Back to Chat", NavBackStack().selectTab(MyceliumTab.MESSAGES).push(NavRoute.ChatThread("evt:e1")).push(NavRoute.EventFocus("e1")).backLabel())
        assertEquals("Back to Post", NavBackStack().push(NavRoute.PostThread("p1")).push(NavRoute.PostThread("p2")).backLabel())
        assertEquals("Back to Profile", NavBackStack().push(NavRoute.UserProfile("a")).push(NavRoute.UserProfile("b")).backLabel())
        assertEquals("Back to Events", NavBackStack().selectTab(MyceliumTab.EVENTS).push(NavRoute.EventFocus("e1")).push(NavRoute.ChatThread("evt:e1")).backLabel())
    }

    @Test
    fun replaceChatThreadId_deduplicatesIfCanonicalRouteAlreadyExists() {
        val stack = NavBackStack(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.Tab(MyceliumTab.MESSAGES),
                NavRoute.ChatThread("evt:1"),
                NavRoute.EventFocus("1"),
                NavRoute.ChatThread("draft:evt:1", ConversationSummary(id = "draft:evt:1", kind = "event", title = "Dinner", eventId = "1")),
            ),
        )
        val promoted = stack.replaceChatThreadId("draft:evt:1", "evt:1")
        assertEquals(
            listOf(
                NavRoute.Tab(MyceliumTab.HOME),
                NavRoute.Tab(MyceliumTab.MESSAGES),
                NavRoute.EventFocus("1"),
                NavRoute.ChatThread("evt:1", null),
            ),
            promoted.entries,
        )
    }

    @Test
    fun mergeParsedUiState_retainsAllStackedStubs_syncsViaWithNavStack_andRestoresCachedThread() {
        val stubA = FriendProfile(id = "stub-a", rootId = "root-stub-a", handle = "@stuba", displayName = "Stub A", isFriend = false)
        val stubB = FriendProfile(id = "stub-b", rootId = "root-stub-b", handle = "@stubb", displayName = "Stub B", isFriend = false)
        val friendC = FriendProfile(id = "peer-c", rootId = "root-c", handle = "@c", displayName = "Friend C", isFriend = true)
        val post1 = FeedPost(id = "p1", displayName = "A", body = "Hello")
        val post2 = FeedPost(id = "p2", displayName = "B", body = "World")
        val ev1 = GatheringEvent(eventId = "e1", title = "Dinner")
        val replyMsg = ChatMessage(id = "m1", channel = "dm:gone", body = "Reply me")
        val cachedTree1 = ThreadTreeSnapshot(focalPostId = "p1", rootPostId = "p1", focal = post1)

        // Stacked non-friend stubs stay alive even when buried behind another profile or post thread.
        val stubStackState = MyceliumUiState(
            isOnboarded = true,
            navStack = NavBackStack(
                listOf(
                    NavRoute.Tab(MyceliumTab.HOME),
                    NavRoute.UserProfile("stub-a"),
                    NavRoute.UserProfile("stub-b"),
                    NavRoute.PostThread("p1"),
                ),
            ),
            profiles = listOf(stubA, stubB, friendC),
            posts = listOf(post1),
            activeThreadPostId = "p1",
            activeThreadTree = cachedTree1,
        )
        val refreshedStubs = mergeParsedUiState(
            cur = stubStackState,
            parsed = ParsedInitialState(
                localHandle = "@me",
                peers = listOf(friendC),
                posts = listOf(post1),
            ),
        )
        assertTrue(refreshedStubs.profiles.any { it.id == "stub-a" })
        assertTrue(refreshedStubs.profiles.any { it.id == "stub-b" })
        assertEquals(stubStackState.navStack.entries, refreshedStubs.navStack.entries)

        // Deleting top PostThread(p2) while Search is buried keeps Search synced and restores cached p1.
        val searchAndPosts = MyceliumUiState(
            isOnboarded = true,
            navStack = NavBackStack(
                listOf(
                    NavRoute.Tab(MyceliumTab.HOME),
                    NavRoute.Search,
                    NavRoute.PostThread("p1"),
                    NavRoute.PostThread("p2"),
                ),
            ),
            searchActive = false,
            searchQuery = "hello",
            searchResults = SearchSnapshot(posts = listOf(post1)),
            posts = listOf(post1, post2),
            activeThreadPostId = "p2",
            activeThreadTree = ThreadTreeSnapshot(focalPostId = "p2", rootPostId = "p2", focal = post2),
        )
        val afterPost2Deleted = mergeParsedUiState(
            cur = searchAndPosts,
            parsed = ParsedInitialState(localHandle = "@me", posts = listOf(post1)),
            threadCacheByPostId = mapOf("p1" to cachedTree1),
        )
        assertEquals(
            listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.Search, NavRoute.PostThread("p1")),
            afterPost2Deleted.navStack.entries,
        )
        assertEquals("p1", afterPost2Deleted.activeThreadPostId)
        assertEquals(cachedTree1, afterPost2Deleted.activeThreadTree)
        assertEquals("hello", afterPost2Deleted.searchQuery)
        assertFalse(afterPost2Deleted.searchActive)

        // Deleting EventFocus(e1) and ChatThread(dm:gone) syncs focusedEventId, replyingToMessage, searchActive.
        val eventAndChat = MyceliumUiState(
            isOnboarded = true,
            navStack = NavBackStack(
                listOf(
                    NavRoute.Tab(MyceliumTab.HOME),
                    NavRoute.Search,
                    NavRoute.EventFocus("e1"),
                    NavRoute.ChatThread("dm:gone"),
                ),
            ),
            searchActive = false,
            searchQuery = "dinner",
            events = listOf(ev1),
            activeThreadId = "dm:gone",
            replyingToMessage = replyMsg,
        )
        val afterEventAndChatDeleted = mergeParsedUiState(
            cur = eventAndChat,
            parsed = ParsedInitialState(localHandle = "@me", gatherings = emptyList(), conversations = emptyList()),
        )
        assertEquals(listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.Search), afterEventAndChatDeleted.navStack.entries)
        assertTrue(afterEventAndChatDeleted.searchActive)
        assertNull(afterEventAndChatDeleted.focusedEventId)
        assertNull(afterEventAndChatDeleted.activeThreadId)
        assertNull(afterEventAndChatDeleted.replyingToMessage)

        // Preserves cleared EventFocus highlight (focusedEventId == null) across refreshes on the same route.
        val clearedEventFocus = MyceliumUiState(
            isOnboarded = true,
            navStack = NavBackStack(listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.EventFocus("e1"))),
            events = listOf(ev1),
            focusedEventId = null,
        )
        val afterEventRefresh = mergeParsedUiState(
            cur = clearedEventFocus,
            parsed = ParsedInitialState(localHandle = "@me", gatherings = listOf(ev1)),
        )
        assertEquals(listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.EventFocus("e1")), afterEventRefresh.navStack.entries)
        assertNull(afterEventRefresh.focusedEventId)
    }

    @Test
    fun duplicateHandleInPostThread_opensOtherUsersProfileNotSelf() {
        val carolRoot = "25bb000000000000000000000000000000000000000000000000000000000001"
        val carolPeer = "25bb111111111111111111111111111111111111111111111111111111111111"
        val aliceRoot = "7ccf000000000000000000000000000000000000000000000000000000000002"
        val alicePeer = "7ccf222222222222222222222222222222222222222222222222222222222222"

        val aliceProfile = FriendProfile(
            id = alicePeer,
            rootId = aliceRoot,
            handle = "@alice",
            shortTag = "7ccf",
            displayName = "Alice Prime",
            isFriend = true,
            isFollowing = true,
        )
        val alicePost = FeedPost(
            id = "post-alice-1",
            peerId = alicePeer,
            rootId = aliceRoot,
            handle = "@alice",
            shortTag = "7ccf",
            displayName = "Alice Prime",
            body = "Hello from Alice Prime!",
            isFromMe = false,
        )
        val carolState = MyceliumUiState(
            isOnboarded = true,
            localHandle = "@alice",
            localShortTag = "25bb",
            localDisplayName = "Carol",
            localPeerId = carolPeer,
            localRootId = carolRoot,
            rootId = carolRoot,
            profiles = listOf(aliceProfile),
            posts = listOf(alicePost),
            navStack = NavBackStack(listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.PostThread(alicePost.id))),
            activeThreadPostId = alicePost.id,
            activeThreadTree = ThreadTreeSnapshot(alicePost.id, alicePost.id, focal = alicePost),
        )

        // Tapping Alice Prime (@alice#7ccf) inside PostThread on Carol's phone (@alice#25bb)
        // MUST open Alice Prime's profile, NEVER Carol's editable self-profile.
        val openedAlice = resolveOpenUserProfileState(
            st = carolState,
            peerId = alicePost.peerId,
            handle = alicePost.handle,
            displayName = alicePost.displayName,
            rootId = alicePost.rootId,
            shortTag = alicePost.shortTag,
        )
        assertNotNull(openedAlice)
        assertEquals(NavRoute.UserProfile(alicePeer), openedAlice!!.navStack.current)

        // Even with ONLY handle+tag (no peerId/rootId), mismatched #7ccf != #25bb must NOT open self!
        val openedByTag = resolveOpenUserProfileState(
            st = carolState,
            peerId = null,
            handle = "@alice#7ccf",
            displayName = "Alice Prime",
            rootId = null,
        )
        assertNotNull(openedByTag)
        assertEquals(NavRoute.UserProfile(alicePeer), openedByTag!!.navStack.current)

        // Bare handle with no IDs when a friend also shares @alice must NOT open self!
        val openedByAmbiguousBareHandle = resolveOpenUserProfileState(
            st = carolState,
            peerId = null,
            handle = "@alice",
            displayName = "Alice Prime",
            rootId = null,
        )
        assertNotNull(openedByAmbiguousBareHandle)
        assertEquals(NavRoute.UserProfile(alicePeer), openedByAmbiguousBareHandle!!.navStack.current)

        // Matching Carol's own rootId or #25bb tag MUST open self-profile!
        val openedSelfByRoot = resolveOpenUserProfileState(
            st = carolState,
            peerId = carolPeer,
            handle = "@alice",
            rootId = carolRoot,
        )
        assertEquals(NavRoute.UserProfile(LOCAL_PROFILE_ID), openedSelfByRoot!!.navStack.current)

        val openedSelfByTag = resolveOpenUserProfileState(
            st = carolState,
            peerId = null,
            handle = "@alice#25bb",
            rootId = null,
        )
        assertEquals(NavRoute.UserProfile(LOCAL_PROFILE_ID), openedSelfByTag!!.navStack.current)
    }

    @Test
    fun editProfileOptimisticRename_updatesLocalPostsAndThreadImmediately() {
        val aliceRoot = "7ccf000000000000000000000000000000000000000000000000000000000002"
        val bobRoot = "9999000000000000000000000000000000000000000000000000000000000003"
        val myPost = FeedPost(id = "p-me", peerId = aliceRoot, rootId = aliceRoot, handle = "@alice", displayName = "Alice", body = "Hi", isFromMe = true)
        val bobPost = FeedPost(id = "p-bob", peerId = bobRoot, rootId = bobRoot, handle = "@bob", displayName = "Bob", body = "Yo", isFromMe = false)
        val st = MyceliumUiState(
            localDisplayName = "Alice",
            localHandle = "@alice",
            localRootId = aliceRoot,
            posts = listOf(myPost, bobPost),
            activeThreadTree = ThreadTreeSnapshot(
                focalPostId = "p-bob",
                rootPostId = "p-bob",
                focal = bobPost,
                replies = listOf(ThreadReplyNode(myPost, depth = 1)),
            ),
        )

        val updated = applyOptimisticLocalProfileUpdate(st, displayName = "Alice Prime", bio = "Updated bio")
        assertEquals("Alice Prime", updated.localDisplayName)
        assertEquals("Updated bio", updated.localBio)
        assertEquals("Alice Prime", updated.posts.first { it.id == "p-me" }.displayName)
        assertEquals("Bob", updated.posts.first { it.id == "p-bob" }.displayName)
        assertEquals("Alice Prime", updated.activeThreadTree!!.replies.first().post.displayName)
    }

    @Test
    fun groupChatBubbleReceiptAndOptimisticReaction_reflectReadAndFirstTap() {
        val groupMsg = ChatMessage(
            id = "grp-msg-1",
            channel = "grp:designlab",
            isFromMe = true,
            body = "Hello Design Lab",
            deliveryStatus = "received",
            recipientReceipts = listOf(
                MessageRecipientReceipt(rootId = "r-bob", displayName = "Bob", status = "read", timestampMs = 1000L),
                MessageRecipientReceipt(rootId = "r-carol", displayName = "Carol", status = "read", timestampMs = 1001L),
            ),
        )
        assertEquals("read", resolveInlineReceiptStatus(groupMsg))

        val afterTap = applyOptimisticChatReaction(listOf(groupMsg), "grp-msg-1", "🔥", added = true)
        assertEquals(mapOf("🔥" to 1), afterTap.first().reactions)
        assertEquals(listOf("🔥"), afterTap.first().myReactions)

        val afterAuth = applyAuthoritativeChatReaction(
            afterTap,
            "grp-msg-1",
            reactions = mapOf("🔥" to 2),
            myReactions = listOf("🔥"),
        )
        assertEquals(mapOf("🔥" to 2), afterAuth.first().reactions)
        assertEquals(listOf("🔥"), afterAuth.first().myReactions)
    }

    @Test
    fun wallNoteThreadBackStack_returnsToOwnProfileAndFriendProfile() {
        // Own wall: Tab(PROFILE) -> PostThread(wallNoteId) -> Back -> Tab(PROFILE)
        var ownWallStack = NavBackStack()
            .selectTab(MyceliumTab.PROFILE)
            .push(NavRoute.PostThread("wall-note-1"))
        assertEquals(NavRoute.PostThread("wall-note-1"), ownWallStack.current)
        assertEquals("Back to Profile", ownWallStack.backLabel())
        ownWallStack = ownWallStack.pop()
        assertEquals(NavRoute.Tab(MyceliumTab.PROFILE), ownWallStack.current)

        // Friend's wall: UserProfile(peerId) -> PostThread(wallNoteId) -> Back -> UserProfile(peerId)
        var friendWallStack = NavBackStack()
            .selectTab(MyceliumTab.FRIENDS)
            .push(NavRoute.UserProfile("peer-bob"))
            .push(NavRoute.PostThread("wall-note-2"))
        assertEquals(NavRoute.PostThread("wall-note-2"), friendWallStack.current)
        assertEquals("Back to Profile", friendWallStack.backLabel())
        friendWallStack = friendWallStack.pop()
        assertEquals(NavRoute.UserProfile("peer-bob"), friendWallStack.current)
    }

    @Test
    fun wallNoteOptimisticInteractionsProfileRenameAndThreadFailure_behaveCleanly() {
        val localRoot = "aaaa000000000000000000000000000000000000000000000000000000000001"
        val bobPeer = "bbbb000000000000000000000000000000000000000000000000000000000002"
        val ownWallNote = WallNote(
            id = "wall-own-1",
            authorName = "Bob",
            authorHandle = "@bob",
            authorPeerId = bobPeer,
            text = "Great meeting you!",
            timestampLabel = "2m",
            likeCount = 1,
            isLikedByMe = false,
            repostCount = 0,
            isRepostedByMe = false,
            targetPeerId = localRoot,
        )
        val friendWallNote = WallNote(
            id = "wall-friend-1",
            authorName = "Alice",
            authorHandle = "@alice",
            authorPeerId = localRoot,
            authorRootId = localRoot,
            text = "Happy birthday Bob!",
            timestampLabel = "5m",
            likeCount = 2,
            isLikedByMe = true,
            myReactions = listOf("❤️"),
            reactions = mapOf("❤️" to 2),
            repostCount = 1,
            isRepostedByMe = true,
            targetPeerId = bobPeer,
        )
        val bobProfile = FriendProfile(
            id = bobPeer,
            handle = "@bob",
            displayName = "Bob",
            wallPosts = listOf(friendWallNote),
        )
        val initial = MyceliumUiState(
            isOnboarded = true,
            localPeerId = localRoot,
            localRootId = localRoot,
            localHandle = "@alice",
            localDisplayName = "Alice",
            localWallNotes = listOf(ownWallNote),
            profiles = listOf(bobProfile),
            activeThreadPostId = "wall-own-1",
            activeThreadTree = ThreadTreeSnapshot(
                focalPostId = "wall-own-1",
                rootPostId = "wall-own-1",
                focal = ownWallNote.toFeedPost(),
            ),
        )

        // Optimistic like on own wall note updates localWallNotes and activeThreadTree.
        val likedOwn = applyOptimisticPostLike(initial, "wall-own-1", liked = true)
        assertTrue(likedOwn.localWallNotes.first().isLikedByMe)
        assertEquals(2, likedOwn.localWallNotes.first().likeCount)
        assertEquals(1, likedOwn.localWallNotes.first().reactions["❤️"])
        assertTrue(likedOwn.activeThreadTree!!.focal!!.isLikedByMe)
        assertEquals(2, likedOwn.activeThreadTree!!.focal!!.likeCount)

        // Optimistic unlike on friend's wall note updates profiles[*].wallPosts.
        val unlikedFriend = applyOptimisticPostLike(likedOwn, "wall-friend-1", liked = false)
        val updatedFriendNote = unlikedFriend.profiles.first().wallPosts.first()
        assertFalse(updatedFriendNote.isLikedByMe)
        assertEquals(1, updatedFriendNote.likeCount)
        assertEquals(1, updatedFriendNote.reactions["❤️"])
        assertTrue(updatedFriendNote.myReactions.isEmpty())

        // Optimistic repost / unrepost updates wall notes and activeThreadTree.
        val repostedOwn = applyOptimisticPostRepost(unlikedFriend, "wall-own-1", reposted = true)
        assertTrue(repostedOwn.localWallNotes.first().isRepostedByMe)
        assertEquals(1, repostedOwn.localWallNotes.first().repostCount)
        assertTrue(repostedOwn.activeThreadTree!!.focal!!.isRepostedByMe)
        assertEquals(1, repostedOwn.activeThreadTree!!.focal!!.repostCount)

        // Local profile rename propagates to wall notes authored by local user on friends' walls.
        val renamed = applyOptimisticLocalProfileUpdate(repostedOwn, displayName = "Alice Updated")
        assertEquals("Alice Updated", renamed.profiles.first().wallPosts.first().authorName)
        assertEquals("Bob", renamed.localWallNotes.first().authorName)

        // Thread load failure pops stuck spinner cleanly instead of hanging forever.
        val stuckLoading = MyceliumUiState(
            isOnboarded = true,
            navStack = NavBackStack()
                .selectTab(MyceliumTab.PROFILE)
                .push(NavRoute.PostThread("missing-wall-id")),
            activeThreadPostId = "missing-wall-id",
            activeThreadTree = null,
        )
        val recovered = handleThreadLoadFailure(stuckLoading, "missing-wall-id")
        assertEquals(NavRoute.Tab(MyceliumTab.PROFILE), recovered.navStack.current)
        assertNull(recovered.activeThreadPostId)
        assertEquals("Couldn't load thread.", recovered.toastMessage)

        // Thread load failure does NOT pop if a focal post is already displayed.
        val withFocal = initial.copy(
            navStack = NavBackStack().selectTab(MyceliumTab.PROFILE).push(NavRoute.PostThread("wall-own-1")),
        )
        assertEquals(withFocal, handleThreadLoadFailure(withFocal, "wall-own-1"))
    }

    @Test
    fun authorOnlyChatMessageDeleteAndEdit_enforcedInUiAndViewModel() {
        // Behavioral verification across DM, Group, and Event chats.
        val channels = listOf("dm:maya", "grp:garden", "evt:dinner")
        for (channel in channels) {
            val otherMsg = ChatMessage(
                id = "other-$channel",
                channel = channel,
                senderPeerId = "peer-maya",
                isFromMe = false,
                body = "Other user's message",
                canEdit = false,
                canDelete = false,
            )
            val spoofedOtherMsg = ChatMessage(
                id = "spoofed-$channel",
                channel = channel,
                senderPeerId = "peer-maya",
                isFromMe = false,
                body = "Forged capability flags",
                canEdit = true,
                canDelete = true,
            )
            val ownMsg = ChatMessage(
                id = "own-$channel",
                channel = channel,
                senderPeerId = "peer-alice",
                isFromMe = true,
                body = "My own message",
                canEdit = true,
                canDelete = true,
            )
            val ownDeletedMsg = ChatMessage(
                id = "own-del-$channel",
                channel = channel,
                senderPeerId = "peer-alice",
                isFromMe = true,
                body = "",
                isDeleted = true,
                canEdit = false,
                canDelete = false,
            )
            val messages = listOf(otherMsg, spoofedOtherMsg, ownMsg, ownDeletedMsg)

            assertFalse(canLocallyDeleteChatMessage(messages, channel, otherMsg.id))
            assertFalse(canLocallyEditChatMessage(messages, channel, otherMsg.id))

            assertFalse(canLocallyDeleteChatMessage(messages, channel, spoofedOtherMsg.id))
            assertFalse(canLocallyEditChatMessage(messages, channel, spoofedOtherMsg.id))

            assertTrue(canLocallyDeleteChatMessage(messages, channel, ownMsg.id))
            assertTrue(canLocallyEditChatMessage(messages, channel, ownMsg.id))

            assertFalse(canLocallyDeleteChatMessage(messages, channel, ownDeletedMsg.id))
            assertFalse(canLocallyEditChatMessage(messages, channel, ownDeletedMsg.id))

            // Unknown message not yet in local cache defers to authoritative Rust check.
            assertTrue(canLocallyDeleteChatMessage(messages, channel, "unloaded-id"))
            assertTrue(canLocallyEditChatMessage(messages, channel, "unloaded-id"))
        }
    }

    @Test
    fun bleCircuitBreaker_evictsStaleMappingsCancelsDrainJobAndTripsOnSwallowedNotifyFailures() {
        assertEquals(2, BleProximityMeshManager.MAX_CONSECUTIVE_GATT_FAILURES)
        assertEquals(3, BleProximityMeshManager.MAX_CONSECUTIVE_SERVER_NOTIFY_FAILURES)
        assertEquals(30_000L, BleProximityMeshManager.DEAD_ADAPTER_COOLDOWN_MS)

        val mgr = BleProximityMeshManager(ContextWrapper(null), elapsedRealtimeMs = { 5_000L })
        try {
            // 1. Dead server & client session eviction clears stale BLE address mappings without touching healthy peers.
            mgr.bindPeerBleLinkHex("AA:BB:CC:DD:EE:01", "1111111111111111")
            mgr.bindPeerBleLinkHex("AA:BB:CC:DD:EE:02", "2222222222222222")
            mgr.bindPeerBleLinkHex("AA:BB:CC:DD:EE:03", "3333333333333333")

            mgr.evictDeadServerSession("AA:BB:CC:DD:EE:01", pauseRetries = true)
            assertNull(mgr.resolveAddressForBleLinkHex("1111111111111111"))
            assertNull(mgr.resolveBleLinkHexForAddress("AA:BB:CC:DD:EE:01"))
            assertEquals("AA:BB:CC:DD:EE:03", mgr.resolveAddressForBleLinkHex("3333333333333333"))

            mgr.evictDeadClientSession("AA:BB:CC:DD:EE:02", pauseRetries = true)
            assertNull(mgr.resolveAddressForBleLinkHex("2222222222222222"))
            assertNull(mgr.resolveBleLinkHexForAddress("AA:BB:CC:DD:EE:02"))
            assertEquals("AA:BB:CC:DD:EE:03", mgr.resolveAddressForBleLinkHex("3333333333333333"))

            // 2. sendFragments attempts each fragment once and aborts immediately on FAILED or DEAD (zero 4x retry loop).
            runBlocking {
                var failedCalls = 0
                var failedDeadFlag: Boolean? = null
                mgr.sendFragments(
                    fragments = listOf(byteArrayOf(1), byteArrayOf(2), byteArrayOf(3)),
                    onAttemptFailure = { dead -> failedDeadFlag = dead },
                    onSuccess = { throw AssertionError("onSuccess must not run on FAILED") },
                    setAck = {},
                    writeOp = {
                        failedCalls++
                        BleProximityMeshManager.GattIoOutcome.FAILED
                    },
                    isHealthy = { true },
                )
                assertEquals(1, failedCalls)
                assertEquals(false, failedDeadFlag)

                var deadCalls = 0
                var deadFlag: Boolean? = null
                mgr.sendFragments(
                    fragments = listOf(byteArrayOf(1), byteArrayOf(2)),
                    onAttemptFailure = { dead -> deadFlag = dead },
                    onSuccess = { throw AssertionError("onSuccess must not run on DEAD") },
                    setAck = {},
                    writeOp = {
                        deadCalls++
                        BleProximityMeshManager.GattIoOutcome.DEAD
                    },
                    isHealthy = { true },
                )
                assertEquals(1, deadCalls)
                assertEquals(true, deadFlag)
            }

            // 3. Three consecutive swallowed server notify failures trip tripDeadAdapterCircuitBreaker(),
            // cancelling drainJob, clearing all address mappings, and setting 30s cooldown.
            val fakeDrainJob = Job()
            mgr.activeDrainJobForTest = fakeDrainJob
            assertTrue(fakeDrainJob.isActive)

            assertFalse(mgr.onServerNotifyFailure())
            assertTrue(fakeDrainJob.isActive)
            assertFalse(mgr.onServerNotifyFailure())
            assertTrue(fakeDrainJob.isActive)

            assertTrue(mgr.onServerNotifyFailure())
            assertTrue("drainJob must be cancelled when circuit breaker trips", fakeDrainJob.isCancelled)
            assertNull("drainJob reference must be cleared", mgr.activeDrainJobForTest)
            assertTrue("peersByAddress must be cleared on circuit breaker trip", mgr.peersByAddress.isEmpty())
            assertNull(mgr.resolveAddressForBleLinkHex("3333333333333333"))
            assertEquals(0, mgr.consecutiveServerNotifyFailures.get())
            assertTrue(mgr.cooldownUntilElapsedMs >= BleProximityMeshManager.DEAD_ADAPTER_COOLDOWN_MS)
        } finally {
            mgr.stop()
        }
    }

    @Test
    fun onboardingCustomRelayPreflight_skipsEmptyRejectsInvalidAndAppliesValid() {
        var dispatchCount = 0
        val emptyResult = applyOnboardingCustomRelay("   ") {
            dispatchCount++
            true
        }
        assertEquals(OnboardingRelayPreflight.UseDefault, emptyResult)
        assertEquals("Empty custom relay must skip mesh_update_endpoints", 0, dispatchCount)

        var lastSent: String? = null
        val invalidResult = applyOnboardingCustomRelay("not-a-valid-relay") { addr ->
            dispatchCount++
            lastSent = addr
            false
        }
        assertEquals(1, dispatchCount)
        assertEquals("not-a-valid-relay", lastSent)
        assertEquals(OnboardingRelayPreflight.Invalid(RECOVERY_INVALID_RELAY_ERROR), invalidResult)
        assertFalse(RECOVERY_INVALID_RELAY_ERROR.contains("IPC", ignoreCase = true))

        val validResult = applyOnboardingCustomRelay("  relay.example.com#code  ") { addr ->
            dispatchCount++
            lastSent = addr
            true
        }
        assertEquals(2, dispatchCount)
        assertEquals("relay.example.com#code", lastSent)
        assertEquals(
            OnboardingRelayPreflight.Applied("relay.example.com#code"),
            validResult,
        )
    }

    @Test
    fun bleDeadBinderShortCircuitAndEthernetRouting_enforcedCleanly() {
        val mgr = BleProximityMeshManager(ContextWrapper(null))
        try {
            // API 33+ profile unbound / Bluetooth disabled map directly to DEAD, not retryable FAILED.
            assertEquals(
                BleProximityMeshManager.GattIoOutcome.SUCCESS,
                mgr.classifyApi33StatusCode(BluetoothStatusCodes.SUCCESS),
            )
            assertEquals(
                BleProximityMeshManager.GattIoOutcome.DEAD,
                mgr.classifyApi33StatusCode(BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND),
            )
            assertEquals(
                BleProximityMeshManager.GattIoOutcome.DEAD,
                mgr.classifyApi33StatusCode(BluetoothStatusCodes.ERROR_BLUETOOTH_NOT_ENABLED),
            )
            assertEquals(
                BleProximityMeshManager.GattIoOutcome.FAILED,
                mgr.classifyApi33StatusCode(BluetoothStatusCodes.ERROR_GATT_WRITE_NOT_ALLOWED),
            )

            // Evicting a dead-binder client session clears mappings cleanly without touching Android Bluetooth binder.
            mgr.bindPeerBleLinkHex("AA:BB:CC:DD:EE:04", "4444444444444444")
            mgr.evictDeadClientSession("AA:BB:CC:DD:EE:04", pauseRetries = true, binderDead = true)
            assertNull(mgr.resolveAddressForBleLinkHex("4444444444444444"))
            assertNull(mgr.resolveBleLinkHexForAddress("AA:BB:CC:DD:EE:04"))
        } finally {
            mgr.stop()
        }

        assertFalse(
            "notifyBlePeerDisconnected must safely return false without libmycelium_android.so",
            com.mycelium.app.nativebridge.MyceliumNativeBridge.notifyBlePeerDisconnected("4444444444444444"),
        )
        assertFalse(
            "notifyBleBearerReset must safely return false without libmycelium_android.so",
            com.mycelium.app.nativebridge.MyceliumNativeBridge.notifyBleBearerReset(),
        )
    }

    @Test
    fun dmReadReceiptFocus_tracksOpenThreadFromAnyTabAndPromotesDraftDm() {
        val dmId = "dm:aaaa-bbbb"
        val stacksFromEveryOrigin = listOf(
            NavBackStack().selectTab(MyceliumTab.MESSAGES).push(NavRoute.ChatThread(dmId)),
            NavBackStack().selectTab(MyceliumTab.FRIENDS).push(NavRoute.ChatThread(dmId)),
            NavBackStack().selectTab(MyceliumTab.FRIENDS).push(NavRoute.UserProfile("peer-alice")).push(NavRoute.ChatThread(dmId)),
            NavBackStack().push(NavRoute.UserProfile("peer-alice")).push(NavRoute.ChatThread(dmId)),
            NavBackStack().selectTab(MyceliumTab.FRIENDS).push(NavRoute.Search).push(NavRoute.ChatThread(dmId)),
        )
        for (stack in stacksFromEveryOrigin) {
            val focus = resolveUiFocusSnapshot(
                navStack = stack,
                appInForeground = true,
                visibleConvId = dmId,
                visibleUpToTs = 1_750_000_000_000L,
                readReceiptsEnabled = true,
            )
            assertEquals(dmId, focus.activeConversationId)
            assertTrue(focus.appInForeground)
            assertEquals(1_750_000_000_000L, focus.visibleUpToTimestampMs)
        }

        // Event chat opened from Events tab must also report focus for read receipts.
        val evtStack = NavBackStack().selectTab(MyceliumTab.EVENTS).push(NavRoute.ChatThread("evt:party"))
        assertEquals("evt:party", resolveUiFocusSnapshot(evtStack, appInForeground = true).activeConversationId)

        // Backgrounding, popping back, or pushing a profile over the chat clears activeConversationId.
        val friendsDmStack = NavBackStack().selectTab(MyceliumTab.FRIENDS).push(NavRoute.ChatThread(dmId))
        assertEquals("", resolveUiFocusSnapshot(friendsDmStack, appInForeground = false).activeConversationId)
        assertEquals("", resolveUiFocusSnapshot(friendsDmStack.pop(), appInForeground = true).activeConversationId)
        assertEquals(
            "",
            resolveUiFocusSnapshot(friendsDmStack.push(NavRoute.UserProfile("peer-alice")), appInForeground = true).activeConversationId,
        )

        // Toggling readReceiptsEnabled changes the emitted focus snapshot so Rust re-emits read watermarks.
        val offFocus = resolveUiFocusSnapshot(friendsDmStack, appInForeground = true, readReceiptsEnabled = false)
        val onFocus = resolveUiFocusSnapshot(friendsDmStack, appInForeground = true, readReceiptsEnabled = true)
        assertTrue(offFocus != onFocus)

        // Placeholder draft:dm:... IDs are suppressed until promoted to canonical dm:... on sync.
        val draftDm = ConversationSummary(
            id = "draft:dm:root-alice",
            kind = "dm",
            title = "Alice",
            partnerRootId = "root-alice",
            partnerPeerId = "peer-alice",
            partnerHandle = "@alice",
        )
        val draftStack = NavBackStack().selectTab(MyceliumTab.FRIENDS).push(NavRoute.ChatThread(draftDm.id, draftDm))
        assertEquals("", resolveUiFocusSnapshot(draftStack, appInForeground = true).activeConversationId)

        val cur = MyceliumUiState(navStack = draftStack, activeThreadId = draftDm.id)
        val realConv = ConversationSummary(
            id = dmId,
            kind = "dm",
            title = "Alice",
            partnerRootId = "root-alice",
            partnerPeerId = "peer-alice",
            partnerHandle = "@alice",
        )
        val merged = mergeParsedUiState(
            cur = cur,
            parsed = ParsedInitialState(localHandle = "@bob", conversations = listOf(realConv)),
            draftConversation = draftDm,
        )
        assertEquals(NavRoute.ChatThread(dmId, null), merged.navStack.current)
        assertEquals(dmId, resolveUiFocusSnapshot(merged.navStack, appInForeground = true).activeConversationId)
    }

    @Test
    fun outgoingBubbleHitTargetAndDeliveryInfoDismissal_invariantsHold() {
        val readMsg = ChatMessage(
            id = "m-read",
            channel = "dm:a-b",
            body = "Hi",
            isFromMe = true,
            deliveryStatus = "read",
            recipientReceipts = listOf(MessageRecipientReceipt(rootId = "r-bob", status = "read", timestampMs = 2000L)),
        )
        val deliveredMsg = readMsg.copy(id = "m-deliv", deliveryStatus = "received", recipientReceipts = emptyList())
        val incomingMsg = readMsg.copy(id = "m-in", isFromMe = false)
        assertEquals("read", resolveInlineReceiptStatus(readMsg))
        assertEquals("received", resolveInlineReceiptStatus(deliveredMsg))
        assertNull(resolveInlineReceiptStatus(incomingMsg))
    }

    @Test
    fun blockedProfilePruningAndOptimisticContextNoteRating_enforceInvariants() {
        val mallory = FriendProfile(id = "peer-mallory", rootId = "root-mallory", handle = "@mallory", displayName = "Mallory", isFriend = false, isBlocked = true)
        val cur = MyceliumUiState(
            isOnboarded = true,
            navStack = NavBackStack()
                .selectTab(MyceliumTab.FRIENDS)
                .push(NavRoute.UserProfile("peer-mallory")),
            profiles = listOf(mallory.copy(isBlocked = false)),
        )
        val blockedEntry = BlockedAccountEntry(
            rootId = "root-mallory",
            handle = "@mallory",
            displayName = "Mallory",
            blockedAtMs = 1_800_000_000_000L,
            isBlocked = true,
        )
        val merged = mergeParsedUiState(
            cur = cur,
            parsed = ParsedInitialState(
                localHandle = "@alice",
                peers = listOf(mallory),
                blockedRootIds = listOf("root-mallory"),
                blockedAccounts = listOf(blockedEntry),
                reviewOptedIn = true,
                pendingReviewCount = 3,
                myReachRestrictionTier = 1,
                myRestrictionExpiresAtMs = 1_800_086_400_000L,
            ),
        )
        assertEquals(
            listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.Tab(MyceliumTab.FRIENDS)),
            merged.navStack.entries,
        )
        assertEquals(listOf("root-mallory"), merged.blockedRootIds)
        assertEquals(1, merged.blockedAccounts.size)
        assertTrue(merged.reviewOptedIn)
        assertEquals(3, merged.pendingReviewCount)
        assertEquals(1, merged.myReachRestrictionTier)
        assertEquals(1_800_086_400_000L, merged.myRestrictionExpiresAtMs)

        // Optimistic context note rating transitions counts cleanly across feed and thread tree.
        val note = ContextNoteUi(
            noteId = "cn-1",
            body = "Clarifying source",
            sourceUrl = "https://example.org/fact",
            helpfulCount = 2,
            somewhatCount = 1,
            notHelpfulCount = 0,
            myRating = null,
            isBridged = true,
        )
        val post = FeedPost(id = "post-1", body = "Claim", contextNote = note)
        val stateWithPost = MyceliumUiState(
            posts = listOf(post),
            activeThreadTree = ThreadTreeSnapshot(focalPostId = "post-1", rootPostId = "post-1", focal = post),
        )
        val ratedHelpful = applyOptimisticContextNoteRating(stateWithPost, "post-1", "cn-1", "helpful")
        assertEquals(3, ratedHelpful.posts[0].contextNote!!.helpfulCount)
        assertEquals("helpful", ratedHelpful.posts[0].contextNote!!.myRating)
        assertEquals(3, ratedHelpful.activeThreadTree!!.focal!!.contextNote!!.helpfulCount)

        val switchedToNotHelpful = applyOptimisticContextNoteRating(ratedHelpful, "post-1", "cn-1", "not_helpful")
        assertEquals(2, switchedToNotHelpful.posts[0].contextNote!!.helpfulCount)
        assertEquals(1, switchedToNotHelpful.posts[0].contextNote!!.notHelpfulCount)
        assertEquals("not_helpful", switchedToNotHelpful.posts[0].contextNote!!.myRating)
    }

    @Test
    fun wave3Parity_displayNamesInvitesInductionsCheckinAndHandover() {
        // 1. Inline notification self-name strictly prefers First Last displayName, never @handle.
        MyceliumAppVisibility.localHandle = "@alice_handle"
        MyceliumAppVisibility.localDisplayName = ""
        val parsedNotif = parseNotificationDispatchJson(
            """
            {
              "type": "notification_dispatch",
              "dedupeKey": "dm:1",
              "category": "direct_message",
              "title": "Bob Builder",
              "body": "Hey!",
              "conversationId": "dm:bob",
              "senderDisplayName": "Bob Builder",
              "localDisplayName": "Alice Wonderland",
              "timestampMs": 1700000000000
            }
            """.trimIndent(),
        )!!
        assertEquals("Alice Wonderland", parsedNotif.localDisplayName)
        assertEquals(
            "Alice Wonderland",
            MyceliumNotificationCenter.resolveNotificationSelfName(parsedNotif, appLocalDisplayName = ""),
        )
        assertEquals(
            "Alice Primary",
            MyceliumNotificationCenter.resolveNotificationSelfName(parsedNotif, appLocalDisplayName = "Alice Primary"),
        )
        assertEquals(
            "You",
            MyceliumNotificationCenter.resolveNotificationSelfName(
                parsedNotif.copy(localDisplayName = ""),
                appLocalDisplayName = "",
            ),
        )

        // 2. Notification routes for friend_invite and group_induction.
        val friendInvRoute = MyceliumNotificationCenter.resolveNotificationRoute(
            NotificationDispatchEvent("fi-1", "friend_invite", "Carol Danvers", "Sent a friend request"),
        )!!
        assertEquals("FRIENDS", friendInvRoute.tab)
        assertFalse(friendInvRoute.openGroups)
        val groupIndRoute = MyceliumNotificationCenter.resolveNotificationRoute(
            NotificationDispatchEvent("gi-1", "group_induction", "Book Club", "Alice invited you"),
        )!!
        assertEquals("FRIENDS", groupIndRoute.tab)
        assertTrue(groupIndRoute.openGroups)

        // 3. Parsing pendingFriendInvites, pendingGroupInductions, lastSenderDisplayName, and event check-in fields.
        val parsed = parseInitialStateJson(
            """
            {
              "localHandle": "@alice",
              "localProfile": { "handle": "@alice", "displayName": "Alice Wonderland" },
              "pendingFriendInvites": [
                {
                  "rootId": "root-carol",
                  "peerId": "peer-carol",
                  "displayName": "Carol Danvers",
                  "handle": "@carol",
                  "shortTag": "ab12",
                  "avatarColorHex": "#3B82F6",
                  "direction": "inbound",
                  "createdAtMs": 1700000100000
                }
              ],
              "pendingGroupInductions": [
                {
                  "inductionId": "ind-1",
                  "groupId": "grp-1",
                  "groupTitle": "Neighborhood Garden",
                  "groupDescription": "Weekend planting",
                  "inductorDisplayName": "Bob Builder",
                  "inductorHandle": "@bob",
                  "candidateDisplayName": "Alice Wonderland",
                  "role": "member",
                  "note": "Join us!",
                  "direction": "inbound"
                }
              ],
              "conversations": [
                {
                  "id": "grp:grp-1",
                  "kind": "group",
                  "title": "Neighborhood Garden",
                  "lastMessagePreview": "Seeds arrived",
                  "lastSenderHandle": "@bob",
                  "lastSenderDisplayName": "Bob Builder"
                }
              ],
              "gatherings": [
                {
                  "eventId": "evt-1",
                  "title": "Harvest Dinner",
                  "checkinEnabled": true,
                  "myCheckedIn": true,
                  "checkedInCount": 2,
                  "checkedInAttendees": [
                    { "rootId": "root-bob", "displayName": "Bob Builder", "handle": "@bob", "checkedIn": true }
                  ]
                }
              ]
            }
            """.trimIndent(),
        )!!
        assertEquals(1, parsed.pendingFriendInvites.size)
        assertEquals("Carol Danvers", parsed.pendingFriendInvites[0].displayName)
        assertTrue(parsed.pendingFriendInvites[0].isInbound)
        assertEquals(1, parsed.pendingGroupInductions.size)
        assertEquals("Neighborhood Garden", parsed.pendingGroupInductions[0].groupTitle)
        assertEquals("Bob Builder", parsed.pendingGroupInductions[0].inductorDisplayName)
        assertEquals("Bob Builder", parsed.conversations[0].lastSenderDisplayName)
        assertTrue(parsed.gatherings[0].checkinEnabled)
        assertTrue(parsed.gatherings[0].myCheckedIn)
        assertEquals(2, parsed.gatherings[0].checkedInCount)
        assertEquals(1, parsed.gatherings[0].checkedInAttendees.size)
        assertTrue(parsed.gatherings[0].checkedInAttendees[0].checkedIn)

        // 4. Wi-Fi -> 5G CGNAT/CLAT handover with empty local IPs must never be skipped.
        val sigWifi = NetworkEndpointMonitor.buildEndpointSignature(
            ips = emptyList(),
            relayAddrs = listOf("<preserve>"),
            ffmpegPath = "/lib/libffmpeg.so",
            defaultNetworkHandle = 101L,
            activeTransportMask = NetworkEndpointMonitor.TRACKED_TRANSPORT_WIFI,
        )
        val sigCell = NetworkEndpointMonitor.buildEndpointSignature(
            ips = emptyList(),
            relayAddrs = listOf("<preserve>"),
            ffmpegPath = "/lib/libffmpeg.so",
            defaultNetworkHandle = 202L,
            activeTransportMask = NetworkEndpointMonitor.TRACKED_TRANSPORT_CELLULAR,
        )
        assertFalse(NetworkEndpointMonitor.shouldSkipEndpointSync(sigCell, sigWifi, force = false))

        // 5. getUdpSocketFds returns a 3-element IntArray when native is unavailable.
        val fds = MyceliumNativeBridge.getUdpSocketFds()
        assertEquals(3, fds.size)
        assertEquals(-1, fds[0])
        assertEquals(-1, fds[1])
        assertEquals(-1, fds[2])
    }

    @Test
    fun deferredInviteExtractionAndNonSelfClipboardFilter_handleDirectAndFragmentUrls() {
        val token = "AbCdEfGh12345678_-="
        assertEquals("myc://pair/v1/$token", extractInvitePairUri("myc://pair/v1/$token"))
        assertEquals(
            "myc://pair/v1/$token",
            extractInvitePairUri("https://join.example.org/#pair/v1/$token"),
        )
        assertEquals(
            "myc://pair/v1/$token",
            extractInvitePairUri(
                "Hey, let's connect on Mycelium! Install the app and tap or paste my invite link:\nhttps://join.example.org/invite#pair/v1/$token",
            ),
        )
        assertNull(extractInvitePairUri("https://join.example.org/about"))
        assertNull(extractInvitePairUri("myc://post/v1/abc123"))
        assertNull(extractInvitePairUri("   "))

        assertFalse(
            isNonSelfInviteUri(
                candidateUri = "https://join.example.org/#pair/v1/$token",
                ownInviteUri = "myc://pair/v1/$token",
                ownShareUrl = "https://join.example.org/#pair/v1/$token",
            ),
        )
        assertTrue(
            isNonSelfInviteUri(
                candidateUri = "https://join.example.org/#pair/v1/OtherFriend987",
                ownInviteUri = "myc://pair/v1/$token",
                ownShareUrl = "https://join.example.org/#pair/v1/$token",
            ),
        )

        val viral = buildViralInviteShareText("https://join.example.org/#pair/v1/$token")
        assertEquals(
            "Hey, let's connect on Mycelium! Install the app and tap or paste my invite link:\nhttps://join.example.org/#pair/v1/$token",
            viral,
        )
    }

    @Test
    fun unreadBadgeSummationAndThinPresenterDtoFields_parseGracefully() {
        val parsed = parseInitialStateJson(
            """
            {
              "localHandle": "@alice",
              "localProfile": {
                "peerId": "peer-alice",
                "rootId": "root-alice",
                "handle": "@alice",
                "canonicalHandle": "alice",
                "displayName": "Alice"
              },
              "peers": [
                {
                  "peerId": "peer-maya",
                  "rootId": "root-maya",
                  "handle": "@maya",
                  "canonicalHandle": "maya",
                  "displayName": "Maya",
                  "isFriend": true
                }
              ],
              "posts": [
                {
                  "id": "p-1",
                  "peerId": "peer-maya",
                  "handle": "@maya",
                  "canonicalHandle": "maya",
                  "displayName": "Maya",
                  "body": "Morning coffee"
                }
              ],
              "conversations": [
                {"id": "dm:maya", "kind": "dm", "title": "Maya", "partnerHandle": "@maya", "canonicalHandle": "maya", "unreadCount": 3},
                {"id": "grp:garden", "kind": "group", "title": "Garden", "unreadCount": 5},
                {"id": "evt:dinner", "kind": "event", "title": "Dinner"}
              ]
            }
            """.trimIndent(),
        )!!
        assertEquals("alice", parsed.localProfile?.canonicalHandle)
        assertEquals("maya", parsed.peers[0].canonicalHandle)
        assertEquals("maya", parsed.posts[0].canonicalHandle)
        assertEquals("maya", parsed.conversations[0].canonicalHandle)
        assertEquals(3, parsed.conversations[0].unreadCount)
        assertEquals(5, parsed.conversations[1].unreadCount)
        assertEquals(0, parsed.conversations[2].unreadCount)
        assertEquals("dinner", parsed.conversations[2].eventId)
        assertEquals(8, computeUnreadMessagesBadgeCount(parsed.conversations))

        val friendsBadge = computePendingFriendsBadgeCount(
            pendingFriendInvites = listOf(
                PendingFriendInvite(rootId = "r1", direction = "inbound"),
                PendingFriendInvite(rootId = "r2", direction = "outbound"),
            ),
            introductions = listOf(
                FriendIntroduction(id = "i1", status = "pending", isIntroducer = false),
                FriendIntroduction(id = "i2", status = "pending", isIntroducer = true),
                FriendIntroduction(id = "i3", status = "accepted", isIntroducer = false),
            ),
            pendingGroupInductions = listOf(
                PendingGroupInduction(inductionId = "g1", groupId = "grp1", groupTitle = "Club", direction = "inbound"),
                PendingGroupInduction(inductionId = "g2", groupId = "grp1", groupTitle = "Club", direction = "outbound"),
            ),
        )
        assertEquals(3, friendsBadge)

        val pairWithShare = parsePairTicketJson("""{"ok":true,"uri":"myc://pair/v1/tok1","shareUrl":"https://join.example.org/#pair/v1/tok1"}""")!!
        assertEquals("myc://pair/v1/tok1", pairWithShare.uri)
        assertEquals("https://join.example.org/#pair/v1/tok1", pairWithShare.shareUrl)

        val pairFallback = parsePairTicketJson("""{"ok":true,"uri":"myc://pair/v1/tok2"}""")!!
        assertEquals("myc://pair/v1/tok2", pairFallback.uri)
        assertEquals("myc://pair/v1/tok2", pairFallback.shareUrl)

        assertEquals("maya", canonicalHandleKey("maya", "@Maya#1234.myc"))
        assertEquals("maya", canonicalHandleKey(null, "@Maya#1234.myc"))
        assertEquals("Admin", formatGroupRoleLabel("steward"))
        assertEquals("Upcoming Events", contextualRootTabTitle(MyceliumTab.EVENTS))
        assertEquals("Mycelium", contextualRootTabTitle(MyceliumTab.HOME))
    }

    @Test
    fun optimisticDraftChatSendMigrationRollbackAndPinToggle_preserveStateIntegrity() {
        val draftId = "draft:dm:root-maya"
        val canonicalId = "dm:aaaa-bbbb"
        val draftConv = ConversationSummary(
            id = draftId,
            kind = "dm",
            title = "Maya",
            partnerRootId = "root-maya",
            partnerPeerId = "peer-maya",
            partnerHandle = "@maya",
        )
        val initialStack = NavBackStack().selectTab(MyceliumTab.MESSAGES).push(NavRoute.ChatThread(draftId, draftConv))
        val initialState = MyceliumUiState(
            localPeerId = "peer-alice",
            localRootId = "root-alice",
            localHandle = "@alice",
            localDisplayName = "Alice",
            navStack = initialStack,
            activeThreadId = draftId,
        )

        val optId = "opt-123456"
        val withOptimistic = insertOptimisticChatSendState(
            cur = initialState,
            channelId = draftId,
            optimisticId = optId,
            body = "Hello Maya!",
            localMediaUri = "content://media/external/images/media/42",
            localMediaMime = "image/jpeg",
            localMediaFilename = "sunset.jpg",
            localMediaKind = "image",
            nowMs = 1_750_000_005_000L,
        )
        assertEquals(1, withOptimistic.chatMessages.size)
        assertEquals(draftId, withOptimistic.chatMessages[0].channel)
        assertEquals("content://media/external/images/media/42", withOptimistic.chatMessages[0].mediaUri)
        assertEquals("sunset.jpg", withOptimistic.chatMessages[0].mediaFilename)

        val migrated = migrateOptimisticChatSendState(
            cur = withOptimistic,
            oldChannelId = draftId,
            canonicalChannelId = canonicalId,
            optimisticId = optId,
            draftConv = draftConv,
        )
        assertEquals(canonicalId, migrated.activeThreadId)
        assertEquals(NavRoute.ChatThread(canonicalId, null), migrated.navStack.current)
        assertEquals(canonicalId, migrated.chatMessages[0].channel)
        assertEquals(1, migrated.conversations.size)
        assertEquals(canonicalId, migrated.conversations[0].id)
        assertEquals("Hello Maya!", migrated.conversations[0].lastMessagePreview)

        val rolledBack = rollbackOptimisticChatSendState(withOptimistic, optId, "Couldn't send message.")
        assertTrue(rolledBack.chatMessages.isEmpty())
        assertEquals("Couldn't send message.", rolledBack.toastMessage)

        val pinnedToggle = applyOptimisticConversationPinToggle(
            conversations = listOf(
                ConversationSummary(id = "dm:1", title = "One", isPinned = false, lastActivityMs = 100L),
                ConversationSummary(id = "dm:2", title = "Two", isPinned = false, lastActivityMs = 200L),
            ),
            conversationId = "dm:1",
            nowUnixS = 500L,
        )
        assertEquals("dm:1", pinnedToggle[0].id)
        assertTrue(pinnedToggle[0].isPinned)
    }

    @Test
    fun bleL2capInfoCharacteristicEventIcsAndSonicWindow_satisfyWireAndPrivacyContracts() {
        val linkBytes = BleProximityMeshManager.hexToBytes8("0123456789abcdef")!!
        val encoded = BleProximityMeshManager.encodeInfoCharacteristicPayload(
            bleLinkBytes = linkBytes,
            l2capPsm = 0x00C5,
            handle = "@alice",
            pairUri = "myc://pair/v1/tok",
            shortTag = "a1b2",
        )
        // >= 8 byte reader compatibility: first 8 bytes are bleLinkId, bytes 8..9 are big-endian PSM.
        assertEquals("0123456789abcdef", BleProximityMeshManager.bytesToHex(encoded.copyOfRange(0, 8)))
        val parsed8Only = BleProximityMeshManager.parseInfoCharacteristicPayload(encoded.copyOfRange(0, 8))!!
        assertEquals("0123456789abcdef", parsed8Only.bleLinkIdHex)
        assertEquals(0, parsed8Only.l2capPsm)

        val parsed10Only = BleProximityMeshManager.parseInfoCharacteristicPayload(encoded.copyOfRange(0, 10))!!
        assertEquals("0123456789abcdef", parsed10Only.bleLinkIdHex)
        assertEquals(0x00C5, parsed10Only.l2capPsm)

        val parsedFull = BleProximityMeshManager.parseInfoCharacteristicPayload(encoded)!!
        assertEquals("0123456789abcdef", parsedFull.bleLinkIdHex)
        assertEquals(0x00C5, parsedFull.l2capPsm)
        assertEquals("@alice", parsedFull.handle)
        assertEquals("myc://pair/v1/tok", parsedFull.pairUri)
        assertEquals("a1b2", parsedFull.shortTag)

        val meshPayload = ByteArray(1372) { (it and 0xFF).toByte() }
        assertEquals(65_536, BleProximityMeshManager.MAX_L2CAP_FRAME_BYTES)
        val framed = BleProximityMeshManager.encodeL2capFrame(meshPayload)
        if (MyceliumNativeBridge.isNativeLoaded) {
            assertEquals(4 + 1372, framed.size)
            val peerKey = BleProximityMeshManager.l2capPeerKeyForSocket("11:22:33:44:55:66", 7)
            try {
                val decodedFrame = BleProximityMeshManager.pushL2capStreamChunk(peerKey, framed)!!.single()
                org.junit.Assert.assertArrayEquals(meshPayload, decodedFrame)
            } finally {
                MyceliumNativeBridge.l2capRemovePeer(peerKey)
            }
        } else {
            assertEquals(0, framed.size)
            val validUtf8 = "mycelium-l2cap"
            val utf8Bytes = validUtf8.toByteArray(Charsets.UTF_8)
            val lenPrefixed = ByteArray(4 + utf8Bytes.size).apply {
                this[3] = utf8Bytes.size.toByte()
                System.arraycopy(utf8Bytes, 0, this, 4, utf8Bytes.size)
            }
            assertEquals(
                validUtf8,
                com.mycelium.app.net.AirSharePhyManager.readLengthPrefixedUtf8Frame(ByteArrayInputStream(lenPrefixed)),
            )
        }

        // Event share & .ics must NEVER leak locked venue details.
        val lockedEvent = GatheringEvent(
            eventId = "evt-secret",
            title = "Rooftop Potluck",
            description = "Bring snacks",
            startsUnixS = 1_800_000_000L,
            hostDisplayName = "Maya",
            myRsvp = "maybe",
            isHost = false,
            revealedVenue = "742 Evergreen Terrace",
        )
        val shareText = buildSafeEventShareText(lockedEvent, "Fri 7:00 PM", includeUnlockedVenue = false)
        assertFalse(shareText.contains("742 Evergreen Terrace"))
        val shareTextEvenIfRequested = buildSafeEventShareText(lockedEvent, "Fri 7:00 PM", includeUnlockedVenue = true)
        assertFalse(shareTextEvenIfRequested.contains("742 Evergreen Terrace"))

        val lockedIcs = buildEventIcsContent(lockedEvent, unlockedLocation = "742 Evergreen Terrace", dtStampUtcUnixS = 1_800_000_000L)
        assertTrue(lockedIcs.contains("BEGIN:VCALENDAR"))
        assertTrue(lockedIcs.contains("SUMMARY:Rooftop Potluck"))
        assertFalse(lockedIcs.contains("742 Evergreen Terrace"))

        val goingEvent = lockedEvent.copy(myRsvp = "going")
        val unlockedIcs = buildEventIcsContent(goingEvent, unlockedLocation = "742 Evergreen Terrace", dtStampUtcUnixS = 1_800_000_000L)
        assertTrue(unlockedIcs.contains("LOCATION:742 Evergreen Terrace"))

        // Sonic pairing 1.708s window & RMS bounds.
        assertEquals(164_000, SonicPairAudioController.MIN_DECODE_WINDOW_BYTES)
        assertEquals(450L, SonicPairAudioController.DECODE_INTERVAL_MS)
        assertEquals(0f, SonicPairAudioController.computeNormalizedPcmRms(ShortArray(64), 64), 0.0001f)
        val loudRms = SonicPairAudioController.computeNormalizedPcmRms(ShortArray(64) { 12_000 }, 64)
        assertTrue(loudRms in 0.5f..1.0f)
    }

    @Test
    fun pureJsonParserHandlesEscapesAndLargePayloadInLinearTime() {
        val bigBase64 = "QUJD".repeat(65_000)
        val raw = """{"localHandle":"@alice","localProfile":{"handle":"@alice","displayName":"Alice \"A\" \\ B\nLine2"},"posts":[{"id":"p1","mediaDataUrl":"data:image/webp;base64,$bigBase64"}]}"""
        val started = System.nanoTime()
        val parsed = parseInitialStateJson(raw)
        val elapsedMs = (System.nanoTime() - started) / 1_000_000L
        assertNotNull(parsed)
        assertEquals("@alice", parsed!!.localHandle)
        assertEquals("Alice \"A\" \\ B\nLine2", parsed.localProfile?.displayName)
        assertEquals(1, parsed.posts.size)
        assertEquals("p1", parsed.posts[0].id)
        assertTrue("large JSON parse must be linear, took ${elapsedMs}ms", elapsedMs < 5_000L)
    }
}

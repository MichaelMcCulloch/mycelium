package com.mycelium.app.ui.navigation

import androidx.compose.runtime.Immutable
import com.mycelium.app.model.ConversationSummary
import com.mycelium.app.model.LOCAL_PROFILE_ID
import com.mycelium.app.model.MyceliumTab

@Immutable
sealed interface NavRoute {
    @Immutable
    data class Tab(val tab: MyceliumTab) : NavRoute

    @Immutable
    data class ChatThread(
        val conversationId: String,
        val draftConversation: ConversationSummary? = null,
    ) : NavRoute

    @Immutable
    data class PostThread(val postId: String) : NavRoute

    @Immutable
    data class UserProfile(val peerId: String) : NavRoute

    @Immutable
    data object Search : NavRoute

    @Immutable
    data class EventFocus(val eventId: String) : NavRoute
}

private fun NavRoute.sameDestination(other: NavRoute): Boolean = when {
    this is NavRoute.Tab && other is NavRoute.Tab -> tab == other.tab
    this is NavRoute.ChatThread && other is NavRoute.ChatThread -> conversationId == other.conversationId
    this is NavRoute.PostThread && other is NavRoute.PostThread -> postId == other.postId
    this is NavRoute.UserProfile && other is NavRoute.UserProfile -> peerId == other.peerId
    this is NavRoute.Search && other is NavRoute.Search -> true
    this is NavRoute.EventFocus && other is NavRoute.EventFocus -> eventId == other.eventId
    else -> false
}

@Immutable
data class NavBackStack(
    val entries: List<NavRoute> = listOf(NavRoute.Tab(MyceliumTab.HOME)),
) {
    init {
        require(entries.isNotEmpty()) { "NavBackStack entries must not be empty" }
    }

    val current: NavRoute get() = entries.last()
    val canPop: Boolean get() = entries.size > 1
    val activeTab: MyceliumTab
        get() = entries.lastOrNull { it is NavRoute.Tab }
            ?.let { (it as NavRoute.Tab).tab }
            ?: MyceliumTab.HOME

    fun selectTab(tab: MyceliumTab): NavBackStack {
        if (tab == activeTab) {
            val tabIdx = entries.indexOfLast { it is NavRoute.Tab && it.tab == tab }
            return if (tabIdx >= 0 && tabIdx < entries.lastIndex) {
                copy(entries = entries.subList(0, tabIdx + 1).toList())
            } else {
                this
            }
        }
        val nextEntries = if (tab == MyceliumTab.HOME) {
            listOf(NavRoute.Tab(MyceliumTab.HOME))
        } else {
            listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.Tab(tab))
        }
        return copy(entries = nextEntries)
    }

    fun push(route: NavRoute): NavBackStack {
        if (route is NavRoute.Tab) return selectTab(route.tab)
        if (current.sameDestination(route)) {
            return if (route is NavRoute.ChatThread &&
                current is NavRoute.ChatThread &&
                route.draftConversation != (current as NavRoute.ChatThread).draftConversation
            ) {
                copy(entries = entries.dropLast(1) + route)
            } else {
                this
            }
        }
        val existingIdx = entries.indexOfLast { it.sameDestination(route) }
        return if (existingIdx >= 0) {
            val kept = entries.subList(0, existingIdx).toList()
            val updated = if (route is NavRoute.ChatThread && route.draftConversation == null) {
                entries[existingIdx]
            } else {
                route
            }
            copy(entries = kept + updated)
        } else {
            copy(entries = entries + route)
        }
    }

    fun replaceChatThreadId(oldId: String, newId: String): NavBackStack {
        if (oldId == newId || newId.isBlank()) return this
        val next = entries.map { entry ->
            if (entry is NavRoute.ChatThread && entry.conversationId == oldId) {
                NavRoute.ChatThread(conversationId = newId, draftConversation = null)
            } else {
                entry
            }
        }
        return if (next == entries) {
            this
        } else {
            val deduped = ArrayList<NavRoute>(next.size)
            for (entry in next) {
                val existing = deduped.indexOfFirst { it.sameDestination(entry) }
                if (existing >= 0) deduped.removeAt(existing)
                deduped.add(entry)
            }
            copy(entries = deduped)
        }
    }

    fun backLabel(): String = backLabel(entries.dropLast(1).lastOrNull())

    fun pop(): NavBackStack = if (entries.size > 1) {
        copy(entries = entries.dropLast(1))
    } else {
        this
    }

    fun popAllMatching(predicate: (NavRoute) -> Boolean): NavBackStack {
        val filtered = entries.filterNot(predicate)
        return when {
            filtered.isEmpty() -> NavBackStack()
            filtered == entries -> this
            else -> copy(entries = filtered)
        }
    }

    companion object {
        fun backLabel(previousRoute: NavRoute?): String = when (previousRoute) {
            is NavRoute.Tab -> when (previousRoute.tab) {
                MyceliumTab.HOME -> "Back to Home"
                MyceliumTab.MESSAGES -> "Back to Messages"
                MyceliumTab.FRIENDS -> "Back to Friends"
                MyceliumTab.EVENTS -> "Back to Events"
                MyceliumTab.PROFILE -> "Back to Profile"
            }
            is NavRoute.Search -> "Back to Search"
            is NavRoute.ChatThread -> "Back to Chat"
            is NavRoute.PostThread -> "Back to Post"
            is NavRoute.UserProfile -> "Back to Profile"
            is NavRoute.EventFocus -> "Back to Events"
            null -> "Back"
        }

        fun openDeepLink(
            tabName: String? = null,
            conversationId: String? = null,
            postId: String? = null,
            profileId: String? = null,
            eventId: String? = null,
            openIntro: Boolean = false,
        ): NavBackStack {
            val home = NavRoute.Tab(MyceliumTab.HOME)
            val entries = when {
                !conversationId.isNullOrBlank() -> listOf(
                    home,
                    NavRoute.Tab(MyceliumTab.MESSAGES),
                    NavRoute.ChatThread(conversationId.trim()),
                )
                !postId.isNullOrBlank() -> listOf(
                    home,
                    NavRoute.PostThread(postId.trim()),
                )
                !eventId.isNullOrBlank() -> listOf(
                    home,
                    NavRoute.Tab(MyceliumTab.EVENTS),
                    NavRoute.EventFocus(eventId.trim()),
                )
                !profileId.isNullOrBlank() -> {
                    val cleanProfileId = profileId.trim()
                    if (cleanProfileId == LOCAL_PROFILE_ID) {
                        listOf(home, NavRoute.Tab(MyceliumTab.PROFILE))
                    } else {
                        listOf(home, NavRoute.Tab(MyceliumTab.FRIENDS), NavRoute.UserProfile(cleanProfileId))
                    }
                }
                openIntro -> listOf(home, NavRoute.Tab(MyceliumTab.FRIENDS))
                tabName.equals("MESSAGES", ignoreCase = true) -> listOf(home, NavRoute.Tab(MyceliumTab.MESSAGES))
                tabName.equals("EVENTS", ignoreCase = true) -> listOf(home, NavRoute.Tab(MyceliumTab.EVENTS))
                tabName.equals("FRIENDS", ignoreCase = true) -> listOf(home, NavRoute.Tab(MyceliumTab.FRIENDS))
                tabName.equals("PROFILE", ignoreCase = true) -> listOf(home, NavRoute.Tab(MyceliumTab.PROFILE))
                else -> listOf(home)
            }
            return NavBackStack(entries)
        }
    }
}

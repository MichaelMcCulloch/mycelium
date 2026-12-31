package com.mycelium.app.notifications

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationChannelGroup
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.Person
import androidx.core.app.RemoteInput
import com.mycelium.app.MainActivity
import com.mycelium.app.R
import com.mycelium.app.model.NotificationDispatchEvent
import com.mycelium.app.model.parseNotificationDispatchJson
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import java.net.URLEncoder
import org.json.JSONObject

data class NotificationChannelGroupSpec(
    val id: String,
    val name: String,
)

data class NotificationChannelSpec(
    val category: String,
    val channelId: String,
    val name: String,
    val description: String,
    val groupId: String,
    val highImportance: Boolean,
)

data class NotificationRouteTarget(
    val channelId: String,
    val highImportance: Boolean,
    val useMessagingStyle: Boolean,
    val tab: String,
    val conversationId: String = "",
    val postId: String = "",
    val eventId: String = "",
    val profileId: String = "",
    val openIntro: Boolean = false,
    val openGroups: Boolean = false,
    val openAirShare: Boolean = false,
    val openCommunityReview: Boolean = false,
)

object MyceliumNotificationCenter {

    const val GROUP_MESSAGES = "group_messages"
    const val GROUP_EVENTS = "group_events"
    const val GROUP_SOCIAL = "group_social"
    const val GROUP_PEOPLE = "group_people"
    const val GROUP_SYSTEM = "group_system"

    const val CHANNEL_BG_CONNECTION = "mycelium_bg_connection"

    internal val CHANNEL_GROUPS: List<NotificationChannelGroupSpec> = listOf(
        NotificationChannelGroupSpec(GROUP_MESSAGES, "Messages"),
        NotificationChannelGroupSpec(GROUP_EVENTS, "Events"),
        NotificationChannelGroupSpec(GROUP_SOCIAL, "Social"),
        NotificationChannelGroupSpec(GROUP_PEOPLE, "People"),
        NotificationChannelGroupSpec(GROUP_SYSTEM, "System"),
    )

    internal val CATEGORY_CHANNEL_SPECS: List<NotificationChannelSpec> = listOf(
        NotificationChannelSpec(
            category = "direct_message",
            channelId = "mycelium_direct_message",
            name = "Direct messages",
            description = "1:1 messages from friends",
            groupId = GROUP_MESSAGES,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "group_message",
            channelId = "mycelium_group_message",
            name = "Group messages",
            description = "Messages in group chats",
            groupId = GROUP_MESSAGES,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "event_message",
            channelId = "mycelium_event_message",
            name = "Event chat",
            description = "Messages in events you're attending",
            groupId = GROUP_MESSAGES,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "chat_reaction",
            channelId = "mycelium_chat_reaction",
            name = "Message reactions",
            description = "Emoji reactions to your messages",
            groupId = GROUP_MESSAGES,
            highImportance = false,
        ),
        NotificationChannelSpec(
            category = "event_invite",
            channelId = "mycelium_event_invite",
            name = "Event invites",
            description = "Invitations to new events",
            groupId = GROUP_EVENTS,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "event_update",
            channelId = "mycelium_event_update",
            name = "Event updates",
            description = "Changes or cancellations for your events",
            groupId = GROUP_EVENTS,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "event_rsvp",
            channelId = "mycelium_event_rsvp",
            name = "Event RSVPs",
            description = "Guest RSVP updates for events you host",
            groupId = GROUP_EVENTS,
            highImportance = false,
        ),
        NotificationChannelSpec(
            category = "event_address_unlocked",
            channelId = "mycelium_event_address_unlocked",
            name = "Event address unlocked",
            description = "When an event's address becomes available",
            groupId = GROUP_EVENTS,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "post_reply",
            channelId = "mycelium_post_reply",
            name = "Comments & replies",
            description = "Replies to your posts and comments",
            groupId = GROUP_SOCIAL,
            highImportance = false,
        ),
        NotificationChannelSpec(
            category = "mention",
            channelId = "mycelium_mention",
            name = "Mentions",
            description = "When someone mentions you",
            groupId = GROUP_SOCIAL,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "wall_note",
            channelId = "mycelium_wall_note",
            name = "Profile wall notes",
            description = "Notes posted on your profile wall",
            groupId = GROUP_SOCIAL,
            highImportance = false,
        ),
        NotificationChannelSpec(
            category = "post_reaction",
            channelId = "mycelium_post_reaction",
            name = "Post reactions",
            description = "Reactions to your posts",
            groupId = GROUP_SOCIAL,
            highImportance = false,
        ),
        NotificationChannelSpec(
            category = "post_repost",
            channelId = "mycelium_post_repost",
            name = "Reposts & quotes",
            description = "When someone reposts or quotes your post",
            groupId = GROUP_SOCIAL,
            highImportance = false,
        ),
        NotificationChannelSpec(
            category = "friend_introduction",
            channelId = "mycelium_friend_introduction",
            name = "Friend introductions",
            description = "Introductions from mutual friends",
            groupId = GROUP_PEOPLE,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "friend_invite",
            channelId = "mycelium_friend_invite",
            name = "Friend requests",
            description = "Incoming friend requests",
            groupId = GROUP_PEOPLE,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "new_friend",
            channelId = "mycelium_new_friend",
            name = "New friends",
            description = "When a new friend connects with you",
            groupId = GROUP_PEOPLE,
            highImportance = false,
        ),
        NotificationChannelSpec(
            category = "group_invite",
            channelId = "mycelium_group_invite",
            name = "Group invites",
            description = "When you are added to a group",
            groupId = GROUP_PEOPLE,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "group_induction",
            channelId = "mycelium_group_induction",
            name = "Group invitations",
            description = "Invitations from friends to join a group",
            groupId = GROUP_PEOPLE,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "airshare_offer",
            channelId = "mycelium_airshare_offer",
            name = "AirShare offers",
            description = "Incoming nearby file and photo shares",
            groupId = GROUP_SYSTEM,
            highImportance = true,
        ),
        NotificationChannelSpec(
            category = "community_review",
            channelId = "mycelium_community_review",
            name = "Community reviews",
            description = "Pending community review ballots and account notices",
            groupId = GROUP_SYSTEM,
            highImportance = false,
        ),
    )

    private val specsByCategory: Map<String, NotificationChannelSpec> =
        CATEGORY_CHANNEL_SPECS.associateBy { it.category }

    const val STANDBY_NOTIF_ID = 1001
    const val KEY_TEXT_REPLY = "key_mycelium_reply_text"
    const val ACTION_DIRECT_REPLY = "com.mycelium.app.action.DIRECT_REPLY"

    const val EXTRA_CONVERSATION_ID = "extra_conversation_id"
    const val EXTRA_OPEN_TAB = "extra_open_tab"
    const val EXTRA_OPEN_CONVERSATION_ID = "extra_open_conversation_id"
    const val EXTRA_OPEN_POST_ID = "extra_open_post_id"
    const val EXTRA_OPEN_EVENT_ID = "extra_open_event_id"
    const val EXTRA_OPEN_PROFILE_ID = "extra_open_profile_id"
    const val EXTRA_OPEN_INTRO = "extra_open_intro"
    const val EXTRA_OPEN_GROUPS = "extra_open_groups"
    const val EXTRA_OPEN_AIRSHARE = "extra_open_airshare"
    const val EXTRA_OPEN_COMMUNITY_REVIEW = "extra_open_community_review"

    internal const val MAX_TRACKED_CONVERSATIONS = 64
    internal const val MAX_MESSAGES_PER_THREAD = 8
    private val threadMessagesLock = Any()
    private val threadMessages =
        LinkedHashMap<String, ArrayDeque<Pair<String, String>>>(16, 0.75f, true)

    internal fun trackedConversationCountForTest(): Int =
        synchronized(threadMessagesLock) { threadMessages.size }

    internal fun bufferedMessagesForConversationForTest(conversationId: String): List<Pair<String, String>> =
        synchronized(threadMessagesLock) {
            threadMessages[conversationId.trim()]?.toList().orEmpty()
        }

    internal fun recordConversationMessageForStyle(
        conversationId: String,
        sender: String,
        body: String,
    ): Pair<List<Pair<String, String>>, List<String>> {
        val cleanConv = conversationId.trim()
        if (cleanConv.isEmpty()) return emptyList<Pair<String, String>>() to emptyList()
        val evicted = ArrayList<String>(1)
        val snapshot: List<Pair<String, String>>
        synchronized(threadMessagesLock) {
            val existing = threadMessages[cleanConv]
            val deque = if (existing != null) {
                existing
            } else {
                while (threadMessages.size >= MAX_TRACKED_CONVERSATIONS) {
                    val it = threadMessages.entries.iterator()
                    if (!it.hasNext()) break
                    val eldest = it.next()
                    evicted += eldest.key
                    it.remove()
                }
                ArrayDeque<Pair<String, String>>(MAX_MESSAGES_PER_THREAD).also {
                    threadMessages[cleanConv] = it
                }
            }
            while (deque.size >= MAX_MESSAGES_PER_THREAD) {
                deque.removeFirst()
            }
            deque.addLast(sender to body)
            snapshot = deque.toList()
        }
        return snapshot to evicted
    }

    private fun canonicalEngineKindForCategory(category: String): String =
        when (category.trim().lowercase()) {
            "direct_message", "group_message", "event_message" -> "chat_message"
            "chat_reaction" -> "chat_reaction"
            "mention" -> "mention"
            "friend_invite", "friend_introduction" -> "friend_invite"
            "new_friend" -> "friend_accepted"
            "group_invite", "group_induction" -> "group_induction_invite"
            "event_invite", "event_update", "event_address_unlocked" -> "event_invite"
            "event_rsvp" -> "event_rsvp"
            "community_review" -> "tribunal_ballot_assigned"
            "post_reply" -> "post_reply"
            "post_reaction" -> "post_reaction"
            "post_repost" -> "post_repost"
            else -> "context_note_added"
        }

    private fun syncNativeNotifIngest(event: NotificationDispatchEvent): JSONObject? {
        if (!MyceliumNativeBridge.isNativeLoaded) return null
        val payload = JSONObject()
            .put("kind", canonicalEngineKindForCategory(event.category))
            .put("title", event.title.ifBlank { "Mycelium" })
            .put("body", event.body)
            .put("senderDisplayName", event.senderDisplayName)
            .put("conversationId", event.conversationId)
            .put("eventId", event.eventId)
            .put("postId", event.postId)
            .put("dedupeKey", event.dedupeKey)
            .put("timestampMs", if (event.timestampMs > 0L) event.timestampMs else System.currentTimeMillis())
        return runCatching {
            MyceliumNativeBridge.peripheralCommandJson("notif_ingest_event", payload.toString())
        }.getOrNull()
    }

    internal fun channelSpecForCategory(category: String): NotificationChannelSpec? =
        specsByCategory[category.trim().lowercase()]

    internal fun resolveNotificationRoute(event: NotificationDispatchEvent): NotificationRouteTarget? {
        val cat = event.category.trim().lowercase()
        return when (cat) {
            "direct_message", "group_message", "event_message" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = true,
                    tab = "MESSAGES",
                    conversationId = event.conversationId,
                    eventId = event.eventId,
                )
            }
            "chat_reaction" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = false,
                    tab = "MESSAGES",
                    conversationId = event.conversationId,
                )
            }
            "event_invite", "event_update", "event_rsvp", "event_address_unlocked" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = false,
                    tab = "EVENTS",
                    eventId = event.eventId,
                )
            }
            "mention" -> {
                val spec = specsByCategory.getValue(cat)
                when {
                    event.conversationId.isNotBlank() -> NotificationRouteTarget(
                        channelId = spec.channelId,
                        highImportance = spec.highImportance,
                        useMessagingStyle = false,
                        tab = "MESSAGES",
                        conversationId = event.conversationId,
                        eventId = event.eventId,
                    )
                    event.postId.isNotBlank() -> NotificationRouteTarget(
                        channelId = spec.channelId,
                        highImportance = spec.highImportance,
                        useMessagingStyle = false,
                        tab = "HOME",
                        postId = event.postId,
                    )
                    event.targetPeerId == "local" -> NotificationRouteTarget(
                        channelId = spec.channelId,
                        highImportance = spec.highImportance,
                        useMessagingStyle = false,
                        tab = "PROFILE",
                        profileId = "local",
                    )
                    event.targetPeerId.isNotBlank() -> NotificationRouteTarget(
                        channelId = spec.channelId,
                        highImportance = spec.highImportance,
                        useMessagingStyle = false,
                        tab = "FRIENDS",
                        profileId = event.targetPeerId,
                    )
                    else -> NotificationRouteTarget(
                        channelId = spec.channelId,
                        highImportance = spec.highImportance,
                        useMessagingStyle = false,
                        tab = "HOME",
                    )
                }
            }
            "post_reply", "post_reaction", "post_repost" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = false,
                    tab = "HOME",
                    postId = event.postId,
                )
            }
            "wall_note" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = false,
                    tab = "PROFILE",
                    profileId = "local",
                )
            }
            "friend_introduction" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = false,
                    tab = "FRIENDS",
                    openIntro = true,
                )
            }
            "friend_invite" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = false,
                    tab = "FRIENDS",
                )
            }
            "new_friend" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = false,
                    tab = "FRIENDS",
                    profileId = event.targetPeerId,
                )
            }
            "group_invite" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = false,
                    tab = "FRIENDS",
                    openGroups = true,
                )
            }
            "group_induction" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = false,
                    tab = "FRIENDS",
                    openGroups = true,
                )
            }
            "airshare_offer" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = false,
                    tab = "HOME",
                    openAirShare = true,
                )
            }
            "community_review" -> {
                val spec = specsByCategory.getValue(cat)
                NotificationRouteTarget(
                    channelId = spec.channelId,
                    highImportance = spec.highImportance,
                    useMessagingStyle = false,
                    tab = "HOME",
                    openCommunityReview = true,
                )
            }
            else -> null
        }
    }

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = context.getSystemService(NotificationManager::class.java) ?: return

        nm.createNotificationChannelGroups(
            CHANNEL_GROUPS.map { NotificationChannelGroup(it.id, it.name) },
        )

        val channels = ArrayList<NotificationChannel>(CATEGORY_CHANNEL_SPECS.size + 1)
        CATEGORY_CHANNEL_SPECS.forEach { spec ->
            val importance = if (spec.highImportance) {
                NotificationManager.IMPORTANCE_HIGH
            } else {
                NotificationManager.IMPORTANCE_DEFAULT
            }
            channels += NotificationChannel(spec.channelId, spec.name, importance).apply {
                description = spec.description
                group = spec.groupId
                enableVibration(spec.highImportance)
            }
        }
        channels += NotificationChannel(
            CHANNEL_BG_CONNECTION,
            "Background connection",
            NotificationManager.IMPORTANCE_MIN,
        ).apply {
            description = "Keeps messaging active in the background. You can turn this off to hide the indicator."
            group = GROUP_SYSTEM
            setShowBadge(false)
            enableLights(false)
            enableVibration(false)
            setSound(null, null)
        }
        nm.createNotificationChannels(channels)
    }

    fun buildStandbyNotification(context: Context): Notification {
        ensureChannels(context)
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentIntent = PendingIntent.getActivity(
            context,
            STANDBY_NOTIF_ID,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(context, CHANNEL_BG_CONNECTION)
            .setSmallIcon(R.drawable.ic_stat_mycelium)
            .setContentTitle("Mycelium")
            .setContentText("Background connection")
            .setContentIntent(contentIntent)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_DEFERRED)
            .setSilent(true)
            .setOngoing(false)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .build()
    }

    const val CONVERSATION_BASE_NOTIF_ID = 20_000

    private fun encodeUriPathSegment(raw: String): String =
        URLEncoder.encode(raw, Charsets.UTF_8.name()).replace("+", "%20")

    internal fun buildNotificationIntentDataUri(action: String, targetId: String): String =
        "mycelium://notif/${encodeUriPathSegment(action.trim())}/${encodeUriPathSegment(targetId.trim())}"

    /**
     * Full 32-bit FNV-1a + Murmur3 finalizer avalanche hash (eliminating 15-bit `and 0x7FFF`
     * birthday collisions across conversations and routed notifications).
     */
    internal fun deterministicRequestCode(action: String, targetId: String): Int {
        var h = -0x7ee3623b // 0x811c9dc5 FNV-1a 32-bit offset basis
        val bytes = "${action.trim()}\u0000${targetId.trim()}".toByteArray(Charsets.UTF_8)
        for (b in bytes) {
            h = h xor (b.toInt() and 0xFF)
            h *= 0x01000193
        }
        // Murmur3 32-bit finalizer mix
        h = h xor (h ushr 16)
        h *= -0x7a143595 // 0x85ebca6b
        h = h xor (h ushr 13)
        h *= -0x3d4d51cb // 0xc2b2ae35
        h = h xor (h ushr 16)
        return if (h == 0 || h == STANDBY_NOTIF_ID) h xor 0x5A5A5A5A else h
    }

    fun notificationIdForConversation(conversationId: String): Int =
        deterministicRequestCode("open", conversationId)

    fun clearConversationNotification(context: Context, conversationId: String) {
        val key = conversationId.trim()
        if (key.isEmpty()) return
        synchronized(threadMessagesLock) { threadMessages.remove(key) }
        if (MyceliumNativeBridge.isNativeLoaded) {
            runCatching {
                MyceliumNativeBridge.peripheralCommandJson(
                    "notif_clear_conversation",
                    JSONObject().put("conversationId", key).toString(),
                )
            }
        }
        runCatching { NotificationManagerCompat.from(context).cancel(key, CONVERSATION_BASE_NOTIF_ID) }
    }

    internal fun clearCachedThreadMessages() {
        synchronized(threadMessagesLock) { threadMessages.clear() }
        if (MyceliumNativeBridge.isNativeLoaded) {
            runCatching { MyceliumNativeBridge.peripheralCommandJson("notif_clear_all", "{}") }
        }
    }

    fun clearAllConversationNotifications(context: Context) {
        clearCachedThreadMessages()
        runCatching { NotificationManagerCompat.from(context).cancelAll() }
    }

    internal fun resolveNotificationSelfName(
        event: NotificationDispatchEvent,
        appLocalDisplayName: String = MyceliumAppVisibility.localDisplayName,
    ): String = appLocalDisplayName.trim()
        .ifBlank { event.localDisplayName.trim() }
        .ifBlank { "You" }

    fun onNativeEvents(context: Context, events: List<JSONObject>) {
        if (events.isEmpty()) return
        val appCtx = context.applicationContext ?: context
        if (!MyceliumNotificationPrefs.hasPostNotificationPermission(appCtx)) {
            return
        }
        ensureChannels(appCtx)
        for (ev in events) {
            if (ev.optString("type") != "notification_dispatch") continue
            val dispatch = parseNotificationDispatchJson(ev.toString()) ?: continue
            if (dispatch.localDisplayName.isNotBlank()) {
                MyceliumAppVisibility.localDisplayName = dispatch.localDisplayName
            }
            dispatchNotification(appCtx, dispatch)
        }
    }

    fun dispatchNotification(
        context: Context,
        event: NotificationDispatchEvent,
        myDisplayName: String = MyceliumAppVisibility.localDisplayName,
    ) {
        val route = resolveNotificationRoute(event) ?: return
        val nativeDecision = syncNativeNotifIngest(event)
            ?.takeIf { it.optBoolean("ok", false) }
            ?.optJSONObject("decision")
        if (nativeDecision != null) {
            if (!nativeDecision.optBoolean("shouldDisplay", true)) {
                return
            }
            if (!nativeDecision.isNull("evictedConversationTag")) {
                val evictedTag = nativeDecision.optString("evictedConversationTag", "")
                    .removePrefix("myc:conv:")
                    .trim()
                if (evictedTag.isNotEmpty()) {
                    synchronized(threadMessagesLock) { threadMessages.remove(evictedTag) }
                    runCatching {
                        NotificationManagerCompat.from(context).cancel(evictedTag, CONVERSATION_BASE_NOTIF_ID)
                    }
                }
            }
        }
        if (route.useMessagingStyle) {
            if (route.conversationId.isNotBlank()) {
                postMessageNotification(context, event, route, myDisplayName)
            } else if (route.eventId.isNotBlank()) {
                postRoutedNotification(context, event, route.copy(tab = "EVENTS"))
            }
        } else {
            postRoutedNotification(context, event, route)
        }
    }

    private fun postMessageNotification(
        context: Context,
        event: NotificationDispatchEvent,
        route: NotificationRouteTarget,
        myDisplayName: String,
    ) {
        val convId = route.conversationId.trim()
        val sender = event.senderDisplayName.ifBlank { event.title.ifBlank { "Friend" } }
        val (snapshot, evictedIds) = recordConversationMessageForStyle(convId, sender, event.body)
        for (evictedConv in evictedIds) {
            runCatching {
                NotificationManagerCompat.from(context).cancel(evictedConv, CONVERSATION_BASE_NOTIF_ID)
            }
        }

        val selfName = resolveNotificationSelfName(event, myDisplayName)
        val mePerson = Person.Builder().setName(selfName).build()
        val style = NotificationCompat.MessagingStyle(mePerson)
        if (event.title.isNotBlank() && !event.title.equals(sender, ignoreCase = true)) {
            style.conversationTitle = event.title
            style.isGroupConversation = true
        }
        val baseTs = if (event.timestampMs > 0L) event.timestampMs else System.currentTimeMillis()
        snapshot.forEachIndexed { idx, (who, text) ->
            val person = Person.Builder().setName(who.ifBlank { "Friend" }).build()
            style.addMessage(text, baseTs - ((snapshot.size - 1 - idx) * 10L), person)
        }

        val openReqCode = deterministicRequestCode("open", convId)
        val openIntent = Intent(context, MainActivity::class.java).apply {
            data = Uri.parse(buildNotificationIntentDataUri("open", convId))
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_OPEN_TAB, "MESSAGES")
            putExtra(EXTRA_OPEN_CONVERSATION_ID, convId)
            if (route.eventId.isNotBlank()) putExtra(EXTRA_OPEN_EVENT_ID, route.eventId)
        }
        val contentPi = PendingIntent.getActivity(
            context,
            openReqCode,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val replyReqCode = deterministicRequestCode("reply", convId)
        val replyIntent = Intent(context, MyceliumNotificationActionReceiver::class.java).apply {
            action = ACTION_DIRECT_REPLY
            data = Uri.parse(buildNotificationIntentDataUri("reply", convId))
            putExtra(EXTRA_CONVERSATION_ID, convId)
        }
        val replyFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val replyPi = PendingIntent.getBroadcast(context, replyReqCode, replyIntent, replyFlags)
        val replyAction = NotificationCompat.Action.Builder(R.drawable.ic_stat_mycelium, "Reply", replyPi)
            .addRemoteInput(RemoteInput.Builder(KEY_TEXT_REPLY).setLabel("Reply").build())
            .setAllowGeneratedReplies(true)
            .build()

        val notification = NotificationCompat.Builder(context, route.channelId)
            .setSmallIcon(R.drawable.ic_stat_mycelium)
            .setStyle(style)
            .setContentIntent(contentPi)
            .addAction(replyAction)
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setPriority(if (route.highImportance) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .build()
        notifySafely(context, convId.trim(), CONVERSATION_BASE_NOTIF_ID, notification)
    }

    private fun postRoutedNotification(
        context: Context,
        event: NotificationDispatchEvent,
        route: NotificationRouteTarget,
    ) {
        val baseId = when (route.tab) {
            "EVENTS" -> 95_000
            "MESSAGES" -> 40_000
            else -> 60_000
        }
        val key = event.dedupeKey.trim().ifEmpty { "${route.channelId}:${event.title}:${event.body}" }
        val routeAction = "route-${route.tab.lowercase()}"
        val requestCode = deterministicRequestCode(routeAction, key)
        val openIntent = Intent(context, MainActivity::class.java).apply {
            data = Uri.parse(buildNotificationIntentDataUri(routeAction, key))
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_OPEN_TAB, route.tab)
            if (route.conversationId.isNotBlank()) putExtra(EXTRA_OPEN_CONVERSATION_ID, route.conversationId)
            if (route.postId.isNotBlank()) putExtra(EXTRA_OPEN_POST_ID, route.postId)
            if (route.eventId.isNotBlank()) putExtra(EXTRA_OPEN_EVENT_ID, route.eventId)
            if (route.profileId.isNotBlank()) putExtra(EXTRA_OPEN_PROFILE_ID, route.profileId)
            if (route.openIntro) putExtra(EXTRA_OPEN_INTRO, true)
            if (route.openGroups) putExtra(EXTRA_OPEN_GROUPS, true)
            if (route.openAirShare) putExtra(EXTRA_OPEN_AIRSHARE, true)
            if (route.openCommunityReview) putExtra(EXTRA_OPEN_COMMUNITY_REVIEW, true)
        }
        val pi = PendingIntent.getActivity(
            context,
            requestCode,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notificationCategory = when (route.tab) {
            "EVENTS" -> NotificationCompat.CATEGORY_EVENT
            "MESSAGES" -> NotificationCompat.CATEGORY_MESSAGE
            else -> NotificationCompat.CATEGORY_SOCIAL
        }
        val defaultTitle = when (route.tab) {
            "EVENTS" -> "Event update"
            else -> "Mycelium"
        }
        val notification = NotificationCompat.Builder(context, route.channelId)
            .setSmallIcon(R.drawable.ic_stat_mycelium)
            .setContentTitle(event.title.ifBlank { defaultTitle })
            .setContentText(event.body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(event.body))
            .setContentIntent(pi)
            .setAutoCancel(true)
            .setCategory(notificationCategory)
            .setPriority(if (route.highImportance) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .build()
        notifySafely(context, key, baseId, notification)
    }

    private fun notifySafely(context: Context, tag: String, id: Int, notification: Notification) {
        if (!MyceliumNotificationPrefs.hasPostNotificationPermission(context)) {
            return
        }
        runCatching { NotificationManagerCompat.from(context).notify(tag, id, notification) }
    }
}

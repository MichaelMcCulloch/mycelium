package com.mycelium.app.model

import androidx.compose.runtime.Immutable
import com.mycelium.app.net.NearbyBleFriend
import com.mycelium.app.ui.navigation.NavBackStack
import kotlin.math.abs

const val LOCAL_PROFILE_ID = "local"
const val DefaultAvatarSeedColor = 0xFF1185FEL

enum class MyceliumTab(val label: String) {
    HOME("Home"), MESSAGES("Messages"), FRIENDS("Friends"), EVENTS("Events"), PROFILE("Profile")
}

enum class AppearanceMode(val label: String) {
    SYSTEM("System"), LIGHT("Light"), DARK("Dark");
    fun isDark(systemDark: Boolean): Boolean = when (this) { SYSTEM -> systemDark; LIGHT -> false; DARK -> true }
    companion object {
        const val PREF_KEY = "appearance_mode"
        fun fromStored(raw: String?): AppearanceMode = entries.firstOrNull { it.name.equals(raw?.trim(), ignoreCase = true) } ?: SYSTEM
    }
}

enum class FeedFilter(val label: String) {
    FOLLOWING("Following"),
    FRIENDS("Friends"),
    LOCAL("Local");
    fun matches(post: FeedPost): Boolean = when (this) {
        FOLLOWING -> post.isTopLevel && !post.isLocal && (post.showInFollowing || post.isFromMe)
        FRIENDS -> post.isTopLevel && !post.isLocal && (post.showInFriends || post.isFromMe)
        LOCAL -> post.isTopLevel && post.isLocal
    }
}

enum class VisibilityRingSpec(val code: String, val label: String, val isPublic: Boolean) {
    PUBLIC("RING_PUBLIC", "Public", true), FRIENDS("RING_FRIENDS", "Friends", false);
    companion object {
        val DEFAULT = FRIENDS
        fun isPublicRing(code: String?): Boolean = code?.trim() == PUBLIC.code
    }
}

fun parseAvatarColorHex(hex: String?): Long {
    val clean = hex?.trim()?.removePrefix("#").orEmpty()
    if (clean.length == 6) {
        clean.toLongOrNull(16)?.let { return 0xFF000000L or it }
    } else if (clean.length == 8) {
        clean.toLongOrNull(16)?.let { return it }
    }
    return DefaultAvatarSeedColor
}

fun canonicalHandleKey(canonicalHandle: String?, fallbackHandle: String? = null): String {
    val preferred = canonicalHandle?.trim()?.takeIf { it.isNotEmpty() } ?: fallbackHandle?.trim().orEmpty()
    return preferred.removePrefix("@").substringBefore('#').removeSuffix(".myc").trim().lowercase()
}

fun formatGroupRoleLabel(role: String): String = when (role.trim().lowercase()) {
    "founder" -> "Founder"
    "steward" -> "Admin"
    "member" -> "Member"
    else -> role.trim().replaceFirstChar { it.uppercase() }
}

@Immutable
data class BodySpan(
    val kind: String,
    val text: String,
    val targetPeerId: String? = null,
    val targetRootId: String? = null,
    val handle: String? = null,
    val displayName: String? = null,
)

@Immutable
data class MutualFriendRef(
    val peerId: String,
    val rootId: String = "",
    val handle: String = "",
    val displayName: String,
    val avatarDataUrl: String? = null,
    val avatarColorHex: String = "#5865F2",
) {
    val avatarColorLong: Long get() = parseAvatarColorHex(avatarColorHex)
}

@Immutable
data class EventAttendee(
    val peerId: String = "",
    val rootId: String = "",
    val handle: String = "",
    val canonicalHandle: String? = null,
    val shortTag: String = "",
    val displayName: String = "",
    val avatarDataUrl: String? = null,
    val avatarColorHex: String = "#5865F2",
    val status: String = "invited",
    val statusLabel: String = "Invited",
    val inviteDelivered: Boolean = false,
    val deliveryStatus: String? = null,
    val canInvite: Boolean = false,
    val isHost: Boolean = false,
    val isMe: Boolean = false,
    val isOnline: Boolean = false,
    val bringingItem: String? = null,
    val checkedIn: Boolean = false,
    val checkedInAtMs: Long? = null,
) {
    val avatarColorLong: Long get() = parseAvatarColorHex(avatarColorHex)
}

fun normalizeMediaLabel(raw: String?): String = when (raw?.trim()?.lowercase()) {
    "mature" -> "mature"
    "withheld" -> "withheld"
    else -> "normal"
}

fun mostRestrictiveMediaLabel(a: String, b: String): String {
    val na = normalizeMediaLabel(a)
    val nb = normalizeMediaLabel(b)
    return when {
        na == "withheld" || nb == "withheld" -> "withheld"
        na == "mature" || nb == "mature" -> "mature"
        else -> "normal"
    }
}

@Immutable
data class BlockedAccountEntry(
    val rootId: String,
    val handle: String = "",
    val displayName: String = "",
    val blockedAtMs: Long = 0L,
    val isBlocked: Boolean = true,
    val unblockedAtMs: Long = 0L,
    val reblockAvailableAtMs: Long = 0L,
)

@Immutable
data class MutedAccountEntry(
    val key: String,
    val rootId: String = "",
    val peerId: String = "",
    val handle: String = "",
    val shortTag: String = "",
    val displayName: String = "",
) {
    val formattedHandle: String
        get() {
            val clean = handle.trim()
            if (clean.isEmpty()) return ""
            val withAt = if (clean.startsWith("@")) clean else "@$clean"
            val tag = shortTag.trim().removePrefix("#").lowercase()
            return if (tag.isNotEmpty() && "#" !in withAt) "$withAt#$tag" else withAt
        }

    val primaryLabel: String
        get() = displayName.trim().ifBlank {
            formattedHandle.ifBlank {
                "Mycelium user"
            }
        }
}

@Immutable
data class ContextNoteUi(
    val noteId: String,
    val body: String,
    val sourceUrl: String = "",
    val helpfulCount: Int = 0,
    val somewhatCount: Int = 0,
    val notHelpfulCount: Int = 0,
    val myRating: String? = null,
    val isBridged: Boolean = false,
)

@Immutable
data class ReportCategorySpec(
    val key: String,
    val label: String,
    val groupTitle: String,
)

val ALL_REPORT_CATEGORIES: List<ReportCategorySpec> = listOf(
    ReportCategorySpec("child_safety", "Child safety", "Safety & severe harm"),
    ReportCategorySpec("terrorism_gore", "Extreme violence or gore", "Safety & severe harm"),
    ReportCategorySpec("ncii", "Private or intimate images", "Privacy & personal safety"),
    ReportCategorySpec("doxxing", "Personal info shared", "Privacy & personal safety"),
    ReportCategorySpec("self_harm", "Self-harm or suicide", "Privacy & personal safety"),
    ReportCategorySpec("explicit_media", "Untagged adult media", "Content labels & spam"),
    ReportCategorySpec("spam", "Spam or automated flood", "Content labels & spam"),
    ReportCategorySpec("scam_fraud", "Scam or fraud", "Abuse & impersonation"),
    ReportCategorySpec("impersonation", "Impersonation", "Abuse & impersonation"),
    ReportCategorySpec("not_a_human", "Automated impersonator", "Abuse & impersonation"),
    ReportCategorySpec("harassment_hate", "Harassment, hate, or threats", "Abuse & impersonation"),
    ReportCategorySpec("illegal_behavior", "Illegal activity", "Abuse & impersonation"),
    ReportCategorySpec("self_harm_encouragement", "Encouraging self-harm", "Abuse & impersonation"),
)

fun humanizeReportCategory(key: String?): String {
    val clean = key?.trim()?.lowercase().orEmpty()
    if (clean.isEmpty()) return "Community report"
    ALL_REPORT_CATEGORIES.firstOrNull { it.key == clean }?.let { return it.label }
    return clean.replace('_', ' ').replaceFirstChar { it.uppercase() }
}

enum class TribunalDurationPreset(val label: String, val hours: Int, val isPermanent: Boolean = false) {
    H1("1h", 1),
    D1("1d", 24),
    D7("7d", 168),
    D30("30d", 720),
    D180("180d", 4320),
    D365("365d", 8760),
    PERMANENT("Permanent", 8760, isPermanent = true),
}

@Immutable
data class ResolvedDurationInterval(
    val minDurationHours: Int,
    val maxDurationHours: Int,
    val isPermanent: Boolean,
)

fun resolveDurationInterval(
    minPreset: TribunalDurationPreset,
    maxPreset: TribunalDurationPreset,
): ResolvedDurationInterval {
    val orderedMin = if (minPreset.ordinal <= maxPreset.ordinal) minPreset else maxPreset
    val orderedMax = if (maxPreset.ordinal >= minPreset.ordinal) maxPreset else minPreset
    val minH = orderedMin.hours.coerceAtLeast(1)
    val maxH = maxOf(minH, orderedMax.hours)
    return ResolvedDurationInterval(
        minDurationHours = minH,
        maxDurationHours = maxH,
        isPermanent = orderedMin.isPermanent || orderedMax.isPermanent,
    )
}

@Immutable
data class TribunalTranscriptEntry(
    val entryId: String = "",
    val kind: String = "message",
    val speakerLabel: String = "Respondent",
    val body: String = "",
    val timestampLabel: String = "",
    val isTarget: Boolean = false,
    val hasWithheldMedia: Boolean = false,
)

@Immutable
data class TribunalDiscoveryNotice(
    val caseId: String,
    val category: String = "",
    val categoryLabel: String = "Community report",
    val status: String = "Under review",
    val createdAtMs: Long = 0L,
    val entries: List<TribunalTranscriptEntry> = emptyList(),
)

@Immutable
data class TribunalPriorIndictmentItem(
    val caseId: String = "",
    val category: String = "",
    val categoryLabel: String = "",
    val reachTier: Int = 0,
    val summary: String = "",
)

@Immutable
data class TribunalPriorSummary(
    val confirmedCount: Int = 0,
    val categories: List<String> = emptyList(),
    val items: List<TribunalPriorIndictmentItem> = emptyList(),
    val summaryText: String? = null,
)

@Immutable
data class TribunalBallot(
    val caseId: String,
    val category: String = "",
    val categoryLabel: String = "Community report",
    val status: String = "pending",
    val entries: List<TribunalTranscriptEntry> = emptyList(),
    val phase1Locked: Boolean = false,
    val myPhase1Choice: String? = null,
    val phase2Submitted: Boolean = false,
    val myMinDurationHours: Int? = null,
    val myMaxDurationHours: Int? = null,
    val myIsPermanent: Boolean = false,
    val myReachTier: Int = 0,
    val priorSummary: TribunalPriorSummary? = null,
)

@Immutable
data class TribunalInboxSnapshot(
    val reviewOptedIn: Boolean = false,
    val evaluatorStandingPct: Int = 0,
    val discoveryNotices: List<TribunalDiscoveryNotice> = emptyList(),
    val pendingBallots: List<TribunalBallot> = emptyList(),
)

fun resolveMutedAccountEntries(
    mutedRootIds: List<String>,
    mutedHandles: List<String>,
    profiles: List<FriendProfile>,
    posts: List<FeedPost> = emptyList(),
): List<MutedAccountEntry> {
    fun normHandle(raw: String): String =
        raw.trim().removePrefix("@").substringBefore('#').removeSuffix(".myc").trim().lowercase()

    val out = ArrayList<MutedAccountEntry>()
    val seenRoots = HashSet<String>()
    val seenHandles = HashSet<String>()

    for (rawRoot in mutedRootIds) {
        val cleanRoot = rawRoot.trim()
        if (cleanRoot.isEmpty() || !seenRoots.add(cleanRoot.lowercase())) continue
        val matchedProfile = profiles.firstOrNull { p ->
            p.rootId.equals(cleanRoot, ignoreCase = true) || p.id.equals(cleanRoot, ignoreCase = true)
        }
        val matchedPost = if (matchedProfile == null) {
            posts.firstOrNull { p ->
                p.effectiveAuthorRootId.equals(cleanRoot, ignoreCase = true) ||
                    p.effectiveAuthorPeerId.equals(cleanRoot, ignoreCase = true)
            }
        } else null
        val handle = matchedProfile?.handle?.takeIf { it.isNotBlank() }
            ?: matchedPost?.effectiveAuthorHandle?.takeIf { it.isNotBlank() }
            ?: ""
        val shortTag = matchedProfile?.shortTag?.takeIf { it.isNotBlank() }
            ?: matchedPost?.effectiveShortTag?.takeIf { it.isNotBlank() }
            ?: ""
        val displayName = matchedProfile?.displayName?.takeIf { it.isNotBlank() }
            ?: matchedPost?.effectiveAuthorName?.takeIf { it.isNotBlank() }
            ?: ""
        val peerId = matchedProfile?.id?.takeIf { it.isNotBlank() }
            ?: matchedPost?.effectiveAuthorPeerId?.takeIf { it.isNotBlank() }
            ?: ""
        val nh = normHandle(handle)
        if (nh.isNotEmpty() && shortTag.isEmpty()) {
            seenHandles.add(nh)
        } else if (nh.isNotEmpty()) {
            seenHandles.add(nh)
        }
        out.add(
            MutedAccountEntry(
                key = "root:${cleanRoot.lowercase()}",
                rootId = cleanRoot,
                peerId = peerId,
                handle = handle,
                shortTag = shortTag,
                displayName = displayName,
            ),
        )
    }

    for (rawHandle in mutedHandles) {
        val cleanHandle = rawHandle.trim()
        if (cleanHandle.isEmpty()) continue
        val nh = normHandle(cleanHandle)
        if (nh.isEmpty() || !seenHandles.add(nh)) continue
        val explicitTag = cleanHandle.substringAfter('#', "").trim().removePrefix("#").lowercase()
        val matchedProfile = profiles.firstOrNull { p ->
            normHandle(p.handle) == nh && (explicitTag.isEmpty() || p.shortTag.trim().removePrefix("#").lowercase() == explicitTag)
        }
        val rootId = matchedProfile?.rootId?.trim().orEmpty()
        if (rootId.isNotEmpty() && !seenRoots.add(rootId.lowercase())) continue
        val baseHandle = cleanHandle.substringBefore('#').trim().let { h ->
            if (h.startsWith("@")) h else "@$h"
        }
        out.add(
            MutedAccountEntry(
                key = if (rootId.isNotEmpty()) "root:${rootId.lowercase()}" else "handle:$nh",
                rootId = rootId,
                peerId = matchedProfile?.id.orEmpty(),
                handle = matchedProfile?.handle?.takeIf { it.isNotBlank() } ?: baseHandle,
                shortTag = matchedProfile?.shortTag?.takeIf { it.isNotBlank() } ?: explicitTag,
                displayName = matchedProfile?.displayName.orEmpty(),
            ),
        )
    }
    return out
}

fun resolveBlockedAccountEntries(
    blockedAccounts: List<BlockedAccountEntry>,
    blockedRootIds: List<String>,
    profiles: List<FriendProfile>,
): List<BlockedAccountEntry> {
    val byRoot = LinkedHashMap<String, BlockedAccountEntry>()
    for (entry in blockedAccounts) {
        val rid = entry.rootId.trim()
        if (rid.isEmpty()) continue
        val matched = profiles.firstOrNull { p ->
            p.rootId.equals(rid, ignoreCase = true) || p.id.equals(rid, ignoreCase = true)
        }
        val enriched = entry.copy(
            rootId = rid,
            handle = entry.handle.ifBlank { matched?.handle.orEmpty() },
            displayName = entry.displayName.ifBlank { matched?.displayName ?: entry.handle.ifBlank { "Mycelium user" } },
        )
        byRoot[rid.lowercase()] = enriched
    }
    for (rawRoot in blockedRootIds) {
        val rid = rawRoot.trim()
        if (rid.isEmpty()) continue
        val key = rid.lowercase()
        val existing = byRoot[key]
        if (existing != null) {
            if (!existing.isBlocked) byRoot[key] = existing.copy(isBlocked = true)
            continue
        }
        val matched = profiles.firstOrNull { p ->
            p.rootId.equals(rid, ignoreCase = true) || p.id.equals(rid, ignoreCase = true)
        }
        byRoot[key] = BlockedAccountEntry(
            rootId = rid,
            handle = matched?.handle.orEmpty(),
            displayName = matched?.displayName ?: matched?.handle?.takeIf { it.isNotBlank() } ?: "Mycelium user",
            isBlocked = true,
            reblockAvailableAtMs = matched?.reblockAvailableAtMs ?: 0L,
        )
    }
    for (prof in profiles) {
        val rid = prof.rootId.ifBlank { prof.id }.trim()
        if (rid.isEmpty()) continue
        val key = rid.lowercase()
        if (key in byRoot) continue
        if (prof.isBlocked || prof.reblockAvailableAtMs > 0L) {
            byRoot[key] = BlockedAccountEntry(
                rootId = rid,
                handle = prof.handle,
                displayName = prof.displayName.ifBlank { prof.handle.ifBlank { "Mycelium user" } },
                isBlocked = prof.isBlocked,
                reblockAvailableAtMs = prof.reblockAvailableAtMs,
            )
        }
    }
    return byRoot.values.toList()
}

fun formatCooldownRemaining(remainingMs: Long): String {
    if (remainingMs <= 0L) return ""
    val totalMinutes = ((remainingMs + 59_999L) / 60_000L).coerceAtLeast(1L)
    val hours = totalMinutes / 60L
    val mins = totalMinutes % 60L
    return when {
        hours >= 24L -> {
            val days = hours / 24L
            val remH = hours % 24L
            if (remH > 0L) "${days}d ${remH}h" else "${days}d"
        }
        hours > 0L -> if (mins > 0L) "${hours}h ${mins}m" else "${hours}h"
        else -> "${mins}m"
    }
}

@Immutable
data class WallNote(
    val id: String = "", val authorName: String, val authorHandle: String, val authorPeerId: String = "",
    val authorRootId: String = "",
    val shortTag: String = "",
    val authorAvatarDataUrl: String? = null, val text: String, val bodySpans: List<BodySpan> = emptyList(),
    val timestampLabel: String, val timestampUnixS: Long = 0L,
    val mediaDataUrl: String? = null, val mediaUri: String? = null, val mediaMime: String? = null, val mediaAnimated: Boolean = false,
    val mediaFilename: String? = null, val mediaKind: String? = null, val mediaSizeBytes: Long = 0L,
    val mediaLabel: String = "normal",
    val isEdited: Boolean = false, val editedAtMs: Long = 0L, val canEdit: Boolean = false,
    val isDeleted: Boolean = false, val deletedAtMs: Long = 0L, val canDelete: Boolean = false,
    val avatarColorHex: Long = DefaultAvatarSeedColor,
    val targetPeerId: String = "",
    val targetRootId: String = "",
    val targetHandle: String = "",
    val targetDisplayName: String? = null,
    val reactions: Map<String, Int> = emptyMap(),
    val myReactions: List<String> = emptyList(),
    val likeCount: Int = 0,
    val isLikedByMe: Boolean = false,
    val canReact: Boolean = !isDeleted,
    val replyCount: Int = 0,
    val repostCount: Int = 0,
    val isRepostedByMe: Boolean = false,
) {
    fun toFeedPost(): FeedPost = FeedPost(
        id = id,
        peerId = authorPeerId,
        rootId = authorRootId,
        handle = authorHandle,
        shortTag = shortTag,
        displayName = authorName,
        avatarDataUrl = authorAvatarDataUrl,
        body = text,
        bodySpans = bodySpans,
        ring = VisibilityRingSpec.FRIENDS.code,
        timestamp = timestampLabel,
        timestampUnixS = timestampUnixS,
        mediaDataUrl = mediaDataUrl,
        mediaUri = mediaUri,
        mediaMime = mediaMime,
        mediaFilename = mediaFilename,
        mediaKind = mediaKind,
        mediaSizeBytes = mediaSizeBytes,
        mediaLabel = mediaLabel,
        animated = mediaAnimated,
        isLikedByMe = isLikedByMe,
        isRepostedByMe = isRepostedByMe,
        myReactions = myReactions,
        likeCount = likeCount,
        repostCount = repostCount,
        replyCount = replyCount,
        isTopLevel = true,
        targetWallPeerId = targetPeerId.takeIf { it.isNotBlank() },
        targetWallHandle = targetHandle.takeIf { it.isNotBlank() },
        targetWallDisplayName = targetDisplayName?.takeIf { it.isNotBlank() },
        isEdited = isEdited,
        editedAtMs = editedAtMs,
        canEdit = canEdit,
        isDeleted = isDeleted,
        deletedAtMs = deletedAtMs,
        canDelete = canDelete,
        avatarColorHex = avatarColorHex,
    )
}

@Immutable
data class FriendProfile(
    val id: String, val rootId: String = "", val handle: String, val shortTag: String = "", val displayName: String, val bio: String = "",
    val avatarDataUrl: String? = null, val bannerDataUrl: String? = null, val isOnline: Boolean = false,
    val isFollowing: Boolean = true, val isFriend: Boolean = true, val isMuted: Boolean = false,
    val isBlocked: Boolean = false, val reblockAvailableAtMs: Long = 0L, val restrictionTier: Int = 0,
    val mutualFriends: List<String> = emptyList(),
    val mutualFriendProfiles: List<MutualFriendRef> = emptyList(),
    val wallPosts: List<WallNote> = emptyList(),
    val relayAddrs: List<String> = emptyList(),
    val introducedByPeerId: String? = null,
    val introducedByHandle: String? = null, val introducedByDisplayName: String? = null,
    val avatarColorHex: Long = DefaultAvatarSeedColor,
    val dmChannelId: String = "",
    val canonicalHandle: String? = null,
)

@Immutable
data class PendingFriendInvite(
    val rootId: String,
    val peerId: String = "",
    val displayName: String = "",
    val handle: String = "",
    val shortTag: String = "",
    val avatarDataUrl: String? = null,
    val avatarColorHex: Long = DefaultAvatarSeedColor,
    val direction: String = "inbound",
    val timestampMs: Long = 0L,
) {
    val isInbound: Boolean get() = direction.equals("inbound", ignoreCase = true)
    val isOutbound: Boolean get() = !isInbound
}

@Immutable
data class PendingGroupInduction(
    val inductionId: String,
    val groupId: String,
    val groupTitle: String = "Group",
    val groupDescription: String = "",
    val inductorDisplayName: String = "",
    val inductorHandle: String = "",
    val candidateDisplayName: String = "",
    val candidateHandle: String = "",
    val role: String = "member",
    val note: String = "",
    val direction: String = "inbound",
    val createdAtMs: Long = 0L,
) {
    val isInbound: Boolean get() = direction.equals("inbound", ignoreCase = true)
}

@Immutable
data class FriendIntroduction(
    val id: String,
    val status: String = "pending",
    val isIntroducer: Boolean = false,
    val introducerPeerId: String = "",
    val introducerRootId: String = "",
    val introducerHandle: String = "",
    val introducerDisplayName: String = "",
    val otherPeerId: String = "",
    val otherRootId: String = "",
    val otherHandle: String = "",
    val shortTag: String = "",
    val otherDisplayName: String = "",
    val otherAvatarDataUrl: String? = null,
    val note: String = "",
    val createdAtMs: Long = 0L,
    val canAccept: Boolean = false,
    val canReject: Boolean = false,
    val avatarColorHex: Long = DefaultAvatarSeedColor,
)

@Immutable
data class QuotedPostPreview(
    val id: String, val peerId: String = "", val rootId: String = "", val handle: String = "", val shortTag: String = "", val displayName: String = "",
    val avatarDataUrl: String? = null, val body: String = "", val bodySpans: List<BodySpan> = emptyList(),
    val timestamp: String = "", val timestampUnixS: Long = 0L,
    val mediaDataUrl: String? = null, val animated: Boolean = false, val avatarColorHex: Long = DefaultAvatarSeedColor,
    val mediaMime: String? = null, val mediaFilename: String? = null, val mediaKind: String? = null, val mediaSizeBytes: Long = 0L,
    val mediaLabel: String = "normal",
    val canonicalHandle: String? = null,
)

@Immutable
data class FeedPost(
    val id: String, val peerId: String = "", val rootId: String = "", val handle: String = "", val shortTag: String = "", val displayName: String = "",
    val avatarDataUrl: String? = null, val isAuthorOnline: Boolean = false, val body: String = "",
    val bodySpans: List<BodySpan> = emptyList(),
    val ring: String = VisibilityRingSpec.DEFAULT.code, val timestamp: String = "", val timestampUnixS: Long = 0L,
    val timestampMs: Long = 0L, val hlcLogical: Int = 0, val mediaDataUrl: String? = null, val mediaUri: String? = null,
    val mediaMime: String? = null, val mediaFilename: String? = null, val mediaKind: String? = null, val mediaSizeBytes: Long = 0L,
    val mediaLabel: String = "normal",
    val animated: Boolean = false, val isFromMe: Boolean = false,
    val isLikedByMe: Boolean = false, val isRepostedByMe: Boolean = false, val myReactions: List<String> = emptyList(),
    val likeCount: Int = 0, val repostCount: Int = 0, val replyCount: Int = 0, val parentPostId: String? = null,
    val rootPostId: String? = null, val isTopLevel: Boolean = parentPostId == null, val showInForYou: Boolean = true,
    val showInFollowing: Boolean = false, val showInFriends: Boolean = false,
    val groupId: String? = null, val groupTitle: String? = null,
    val isLocal: Boolean = false, val isPseudonymous: Boolean = false,
    val pseudonymPrincipalId: String? = null, val authorName: String = "",
    val repostOfId: String? = null, val isPureRepost: Boolean = false,
    val repostedByPeerId: String? = null, val repostedByHandle: String? = null,
    val repostedByDisplayName: String? = null, val quotedPost: QuotedPostPreview? = null,
    val targetWallPeerId: String? = null, val targetWallHandle: String? = null, val targetWallDisplayName: String? = null,
    val isMuted: Boolean = false, val isEdited: Boolean = false, val editedAtMs: Long = 0L, val canEdit: Boolean = false,
    val isDeleted: Boolean = false, val deletedAtMs: Long = 0L, val canDelete: Boolean = false,
    val canAuthorContextNote: Boolean = false,
    val contextNote: ContextNoteUi? = null,
    val proposedContextNotes: List<ContextNoteUi> = emptyList(),
    val avatarColorHex: Long = DefaultAvatarSeedColor,
    val canonicalHandle: String? = null,
) {
    val isVerified: Boolean get() = !VisibilityRingSpec.isPublicRing(ring)
    val effectiveAuthorName: String get() = when {
        isLocal && isPseudonymous && authorName.isNotBlank() -> authorName
        isPureRepost && quotedPost != null && quotedPost.displayName.isNotBlank() -> quotedPost.displayName
        else -> displayName.ifBlank { authorName }
    }
    val effectiveAuthorHandle: String get() = if (isPureRepost && quotedPost != null && quotedPost.handle.isNotBlank()) quotedPost.handle else handle
    val effectiveCanonicalHandle: String? get() = if (isPureRepost && quotedPost != null && !quotedPost.canonicalHandle.isNullOrBlank()) quotedPost.canonicalHandle else canonicalHandle
    val effectiveShortTag: String get() = if (isPureRepost && quotedPost != null && quotedPost.shortTag.isNotBlank()) quotedPost.shortTag else shortTag
    val effectiveAuthorPeerId: String get() = if (isPureRepost && quotedPost != null && quotedPost.peerId.isNotBlank()) quotedPost.peerId else peerId
    val effectiveAuthorRootId: String get() = if (isPureRepost && quotedPost != null && quotedPost.rootId.isNotBlank()) quotedPost.rootId else rootId
    val effectiveAuthorAvatarUrl: String? get() = if (isPureRepost && quotedPost != null) quotedPost.avatarDataUrl ?: avatarDataUrl else avatarDataUrl
    val effectiveBody: String get() = if (isPureRepost && quotedPost != null && body.isBlank()) quotedPost.body else body
    val effectiveBodySpans: List<BodySpan> get() = if (isPureRepost && quotedPost != null && body.isBlank()) quotedPost.bodySpans else bodySpans
    val effectiveMediaDataUrl: String? get() = if (isPureRepost && quotedPost != null && mediaDataUrl.isNullOrBlank()) quotedPost.mediaDataUrl else mediaDataUrl
    val effectiveMediaMime: String? get() = if (isPureRepost && quotedPost != null && mediaDataUrl.isNullOrBlank()) quotedPost.mediaMime else mediaMime
    val effectiveMediaFilename: String? get() = if (isPureRepost && quotedPost != null && mediaDataUrl.isNullOrBlank()) quotedPost.mediaFilename else mediaFilename
    val effectiveMediaKind: String? get() = if (isPureRepost && quotedPost != null && mediaDataUrl.isNullOrBlank()) quotedPost.mediaKind else mediaKind
    val effectiveMediaSizeBytes: Long get() = if (isPureRepost && quotedPost != null && mediaDataUrl.isNullOrBlank()) quotedPost.mediaSizeBytes else mediaSizeBytes
    val effectiveMediaLabel: String get() = if (isPureRepost && quotedPost != null && mediaDataUrl.isNullOrBlank()) mostRestrictiveMediaLabel(mediaLabel, quotedPost.mediaLabel) else normalizeMediaLabel(mediaLabel)
    fun canonicalPostId(): String = if (isPureRepost && !repostOfId.isNullOrBlank()) repostOfId else id
    fun toQuotedPreview(): QuotedPostPreview = QuotedPostPreview(canonicalPostId(), effectiveAuthorPeerId, effectiveAuthorRootId, effectiveAuthorHandle, effectiveShortTag, effectiveAuthorName, effectiveAuthorAvatarUrl, effectiveBody, effectiveBodySpans, timestamp, timestampUnixS, effectiveMediaDataUrl, animated, avatarColorHex, effectiveMediaMime, effectiveMediaFilename, effectiveMediaKind, effectiveMediaSizeBytes, effectiveMediaLabel, effectiveCanonicalHandle)
}

@Immutable
data class ConversationParticipant(
    val peerId: String = "",
    val rootId: String = "",
    val handle: String = "",
    val canonicalHandle: String? = null,
    val shortTag: String = "",
    val displayName: String = "",
    val avatarDataUrl: String? = null,
    val avatarColorHex: String = "#5865F2",
    val isOnline: Boolean = false,
    val isMe: Boolean = false,
) {
    val avatarColorLong: Long get() = parseAvatarColorHex(avatarColorHex)
}

@Immutable
data class ConversationSummary(
    val id: String, val kind: String = "dm", val channelKind: String = kind, val title: String, val subtitle: String = "", val avatarDataUrl: String? = null,
    val isOnline: Boolean = false, val partnerPeerId: String? = null, val partnerRootId: String? = null, val partnerHandle: String? = null,
    val canonicalHandle: String? = null,
    val partnerRestrictionTier: Int = 0,
    val shortTag: String = "",
    val eventId: String? = null, val groupId: String? = null, val participantHandles: List<String> = emptyList(), val participantPeerIds: List<String> = emptyList(),
    val participants: List<ConversationParticipant> = emptyList(),
    val goingAttendees: List<ConversationParticipant> = emptyList(),
    val isPinned: Boolean = false, val pinnedUnixS: Long? = null,
    val isArchived: Boolean = false, val archivedUnixS: Long? = null,
    val unreadCount: Int = 0,
    val lastMessagePreview: String = "",
    val lastSenderHandle: String? = null,
    val lastSenderDisplayName: String? = null,
    val relativeTime: String = "", val lastActivityUnixS: Long = 0L,
    val lastActivityMs: Long = 0L, val hlcLogical: Int = 0,
    val avatarColorHex: Long = DefaultAvatarSeedColor,
)

@Immutable
data class MessageRecipientReceipt(
    val rootId: String = "",
    val peerId: String = "",
    val handle: String = "",
    val shortTag: String = "",
    val displayName: String = "",
    val avatarDataUrl: String? = null,
    val avatarColorHex: Long = DefaultAvatarSeedColor,
    val status: String = "sent",
    val timestampMs: Long = 0L,
)

@Immutable
data class ChatMessage(
    val id: String, val channel: String, val senderPeerId: String = "", val senderRootId: String = "", val senderHandle: String = "",
    val shortTag: String = "",
    val senderDisplayName: String = "", val senderAvatarDataUrl: String? = null, val isFromMe: Boolean = false,
    val body: String = "", val bodySpans: List<BodySpan> = emptyList(),
    val relativeTime: String = "", val spacetimeTimeLabel: String = "",
    val deliveryStatus: String? = null, val statusTimestampMs: Long? = null,
    val sentTimestampMs: Long? = null, val receivedTimestampMs: Long? = null, val readTimestampMs: Long? = null,
    val recipientReceipts: List<MessageRecipientReceipt> = emptyList(),
    val timestampUnixS: Long = 0L, val timestampMs: Long = 0L, val displayTimestampMs: Long = 0L,
    val hlcLogical: Int = 0, val replyToId: String? = null, val replyPreviewText: String? = null,
    val replyAuthorIsMe: Boolean = false,
    val replySenderDisplayName: String? = null,
    val replySenderHandle: String? = null,
    val replySenderPeerId: String? = null,
    val replyIsDeleted: Boolean = false,
    val reactions: Map<String, Int> = emptyMap(),
    val myReactions: List<String> = emptyList(),
    val sharedPost: QuotedPostPreview? = null,
    val mediaUri: String? = null, val mediaDataUrl: String? = null, val mediaMime: String? = null,
    val mediaFilename: String? = null, val mediaKind: String? = null, val mediaSizeBytes: Long = 0L,
    val mediaLabel: String = "normal",
    val animated: Boolean = false,
    val isEdited: Boolean = false, val editedAtMs: Long = 0L, val editedTimeLabel: String = "", val canEdit: Boolean = false,
    val isDeleted: Boolean = false, val deletedAtMs: Long = 0L, val canDelete: Boolean = false,
    val avatarColorHex: Long = DefaultAvatarSeedColor,
)

@Immutable
data class PrivacySettings(
    val deliveryReceiptsEnabled: Boolean = true,
    val readReceiptsEnabled: Boolean = true,
)

val DEFAULT_QUICK_REACTIONS: List<String> = listOf("❤️", "👍", "👎", "😂", "😮", "😢")
val EMOJI_SKIN_TONE_OPTIONS: List<String> = listOf("🖐️", "🖐🏻", "🖐🏼", "🖐🏽", "🖐🏾", "🖐🏿")

@Immutable
data class EmojiPreferences(
    val sex: String = "neither",
    val skinToneIndex: Int = 0,
    val skinToneHand: String = "🖐️",
    val skinToneOptions: List<String> = EMOJI_SKIN_TONE_OPTIONS,
    val variantSlot: Int = 0,
    val quickReactions: List<String> = DEFAULT_QUICK_REACTIONS,
)

@Immutable
data class EmojiCategoryDto(
    val id: String,
    val label: String,
    val icon: String,
    val emojis: List<String> = emptyList(),
)

data class ParsedEmojiCatalog(
    val preferences: EmojiPreferences,
    val categories: List<EmojiCategoryDto>,
)

@Immutable
data class PotluckItem(
    val displayName: String,
    val item: String,
    val peerId: String? = null,
    val handle: String? = null,
    val avatarDataUrl: String? = null,
)

@Immutable
data class GatheringEvent(
    val eventId: String, val title: String, val description: String = "", val descriptionSpans: List<BodySpan> = emptyList(),
    val startsUnixS: Long = 0L, val endsUnixS: Long? = null, val startsLabel: String = "",
    val hostPeerId: String = "", val hostRootId: String = "", val hostHandle: String = "", val hostDisplayName: String = "",
    val ring: String = VisibilityRingSpec.DEFAULT.code, val isHost: Boolean = false, val myRsvp: String? = null,
    val rsvpDeadlineMode: String = "none", val rsvpDeadlineModeCode: Int = 0,
    val rsvpDeadlineOffsetS: Long = 0L, val rsvpDeadlineUnixS: Long? = null, val rsvpDeadlineMs: Long? = null,
    val deadlinePassed: Boolean = false, val canRsvpMaybe: Boolean = true, val showRsvpChoices: Boolean = true,
    val canInvite: Boolean = false, val isEventChatMember: Boolean = false,
    val goingCount: Int = 0, val maybeCount: Int = 0, val notGoingCount: Int = 0, val invitedCount: Int = 0,
    val goingHandles: List<String> = emptyList(), val maybeHandles: List<String> = emptyList(),
    val attendees: List<EventAttendee> = emptyList(),
    val goingAttendees: List<EventAttendee> = emptyList(),
    val maybeAttendees: List<EventAttendee> = emptyList(),
    val notGoingAttendees: List<EventAttendee> = emptyList(),
    val invitedAttendees: List<EventAttendee> = emptyList(),
    val revealedVenue: String? = null, val conversationId: String? = null,
    val parentGroupId: String? = null, val parentGroupTitle: String? = null, val isLocal: Boolean = false,
    val potluckItems: List<PotluckItem> = emptyList(), val bannerStartHex: Long = 0xFF1185FE, val bannerEndHex: Long = 0xFF38BDF8,
    val isEdited: Boolean = false, val editedAtMs: Long = 0L, val canEdit: Boolean = false,
    val isDeleted: Boolean = false, val deletedAtMs: Long = 0L, val canDelete: Boolean = false,
    val checkinEnabled: Boolean = false,
    val myCheckedIn: Boolean = false,
    val checkedInCount: Int = 0,
    val checkedInAttendees: List<EventAttendee> = emptyList(),
)

@Immutable
data class GroupJoinPolicy(
    val kind: String = "steward_invite_only",
    val maxDelegationDepth: Int = 2,
) {
    val label: String get() = when (kind) {
        "member_vouched" -> "Members can invite"
        "local_proximity_open" -> "Nearby open"
        else -> "Admin invite only"
    }
}

@Immutable
data class GroupMemberItem(
    val rootId: String = "",
    val displayName: String = "",
    val handle: String = "",
    val role: String = "member",
    val vouchedByRootId: String = "",
)

@Immutable
data class GroupSummary(
    val id: String,
    val title: String,
    val description: String = "",
    val founderRootId: String = "",
    val joinPolicy: GroupJoinPolicy = GroupJoinPolicy(),
    val chatEnabled: Boolean = true,
    val myRole: String = "member",
    val memberCount: Int = 0,
    val members: List<GroupMemberItem> = emptyList(),
    val channelId: String? = null,
) {
    val canManageMembers: Boolean get() = myRole == "founder" || myRole == "steward"
    val canInvite: Boolean get() = canManageMembers || joinPolicy.kind == "member_vouched" || joinPolicy.kind == "local_proximity_open"
}

@Immutable
data class AirShareBearerHint(
    val kind: String = "",
    val addr: String? = null,
    val serviceIdHex: String? = null,
    val peerToken: String? = null,
    val ssid: String? = null,
    val passphrase: String? = null,
    val gatewayAddr: String? = null,
    val psm: Int? = null,
    val bleId: Long? = null,
)

@Immutable
data class AirShareReceiveWindow(
    val active: Boolean = true,
    val sessionId: String = "",
    val sasCode: String = "",
    val qrUri: String = "",
    val expiresAtUnixS: Long = 0L,
    val bearerHints: List<AirShareBearerHint> = emptyList(),
)

@Immutable
data class AirShareOfferItem(
    val cid: String = "",
    val baoRoot: String = "",
    val mime: String = "application/octet-stream",
    val byteLen: Long = 0L,
    val titleHint: String = "",
)

@Immutable
data class AirSharePendingOffer(
    val transferId: String = "",
    val itemCount: Int = 0,
    val mimeTypes: List<String> = emptyList(),
    val totalBytes: Long = 0L,
    val sasCode: String = "",
    val items: List<AirShareOfferItem> = emptyList(),
    val preferredBearers: List<AirShareBearerHint> = emptyList(),
    val expiresAtUnixS: Long = 0L,
)

@Immutable
data class AirShareTransferProgress(
    val transferId: String = "",
    val direction: String = "inbound",
    val sasCode: String = "",
    val receivedChunks: Int = 0,
    val totalChunks: Int = 0,
    val receivedBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val completed: Boolean = false,
) {
    val progressFraction: Float get() = when {
        completed -> 1f
        totalBytes > 0L -> (receivedBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
        totalChunks > 0 -> (receivedChunks.toFloat() / totalChunks.toFloat()).coerceIn(0f, 1f)
        else -> 0f
    }
}

@Immutable
data class AirShareNearbyReceiver(
    val sessionId: String = "",
    val sasCode: String = "",
    val qrUri: String = "",
    val expiresAtUnixS: Long = 0L,
)

@Immutable
data class AirShareCompletedItem(
    val transferId: String = "",
    val cid: String = "",
    val titleHint: String = "",
    val mime: String = "application/octet-stream",
    val byteLen: Long = 0L,
    val sasCode: String = "",
    val textPreview: String? = null,
)

@Immutable
data class AirShareState(
    val active: Boolean = false,
    val receiveWindow: AirShareReceiveWindow? = null,
    val pendingOffers: List<AirSharePendingOffer> = emptyList(),
    val activeTransfers: List<AirShareTransferProgress> = emptyList(),
    val nearbyReceivers: List<AirShareNearbyReceiver> = emptyList(),
    val completedItems: List<AirShareCompletedItem> = emptyList(),
)

@Immutable
data class ThreadReplyNode(val post: FeedPost, val depth: Int)

@Immutable
data class ThreadTreeSnapshot(
    val focalPostId: String = "", val rootPostId: String = "", val ancestors: List<FeedPost> = emptyList(),
    val focal: FeedPost? = null, val replies: List<ThreadReplyNode> = emptyList(),
)

@Immutable
data class SearchSnapshot(
    val friends: List<FriendProfile> = emptyList(), val posts: List<FeedPost> = emptyList(),
    val events: List<GatheringEvent> = emptyList(), val messages: List<ChatMessage> = emptyList(),
    val conversations: List<ConversationSummary> = emptyList(),
) {
    val isEmpty: Boolean get() = friends.isEmpty() && posts.isEmpty() && events.isEmpty() && messages.isEmpty() && conversations.isEmpty()
}

data class NotificationDispatchEvent(
    val dedupeKey: String, val category: String, val title: String, val body: String,
    val conversationId: String = "", val senderDisplayName: String = "", val postId: String = "",
    val eventId: String = "", val targetPeerId: String = "", val timestampMs: Long = 0L,
    val localDisplayName: String = "",
)

@Immutable
data class QrMatrixData(val version: Int, val size: Int, val modules: String, val quietZone: Int = 4) {
    fun isDark(row: Int, col: Int): Boolean = row in 0 until size && col in 0 until size && (row * size + col).let { it < modules.length && modules[it] == '1' }
}

@Immutable
data class LocalUserProfile(val displayName: String, val handle: String, val bio: String = "", val localAvatarBase64: String? = null, val localBannerBase64: String? = null)

@Immutable
data class ApkUpdateUiState(
    val installedVersionCode: Long = 1L,
    val candidateVersionCode: Long? = null,
    val verifiedBranches: Int = 0, val requiredBranches: Int = 4, val readyToInstall: Boolean = false,
    val isPreparingInstall: Boolean = false, val statusSummary: String = "Up to date",
)

@Immutable
data class ConnectedFriendCelebration(
    val peerId: String = "",
    val rootId: String = "",
    val handle: String = "",
    val shortTag: String = "",
    val displayName: String,
    val avatarDataUrl: String? = null,
    val avatarColorHex: Long = DefaultAvatarSeedColor,
)

@Immutable
data class ParsedPairTicket(
    val uri: String,
    val shareUrl: String,
)

@Immutable
data class LinkedDeviceItem(
    val deviceId: String,
    val shortId: String,
    val label: String,
    val isCurrent: Boolean,
    val online: Boolean,
    val addedAtMs: Long,
    val canRevoke: Boolean,
    val revoked: Boolean = false,
)

@Immutable
data class FailedChatDraft(
    val conversationId: String,
    val body: String,
    val mediaUriString: String? = null,
    val seq: Long = 0L,
)

@Immutable
data class MyceliumUiState(
    val isCheckingOnboarding: Boolean = true, val isOnboarded: Boolean = false,
    val localHandle: String = "", val localCanonicalHandle: String? = null, val localPeerId: String = "", val localRootId: String = "",
    val localShortTag: String = "",
    val rootId: String = "", val deviceId: String = "", val deviceEpoch: Long = 0L,
    val linkedDevices: List<LinkedDeviceItem> = emptyList(),
    val localDisplayName: String = "", val localBio: String = "", val localAvatarBase64: String? = null,
    val localBannerBase64: String? = null, val localAvatarColorHex: Long = 0xFF1185FE,
    val hasBackup: Boolean = false, val backupRevision: Int = 0,
    val isCreatingProfile: Boolean = false, val pendingOnboardingRecoveryCode: String? = null,
    val isLoadingRecoveryCode: Boolean = false, val recoveryCodeDialogCode: String? = null,
    val isRestoring: Boolean = false, val restoreErrorMessage: String? = null,
    val navStack: NavBackStack = NavBackStack(),
    val selectedTab: MyceliumTab = MyceliumTab.HOME, val appearanceMode: AppearanceMode = AppearanceMode.SYSTEM,
    val searchActive: Boolean = false, val searchQuery: String = "",
    val searchResults: SearchSnapshot = SearchSnapshot(), val activeThreadPostId: String? = null,
    val activeThreadTree: ThreadTreeSnapshot? = null, val localWallNotes: List<WallNote> = emptyList(),
    val feedFilter: FeedFilter = FeedFilter.FOLLOWING, val posts: List<FeedPost> = emptyList(),
    val expandedMutedPostIds: Set<String> = emptySet(), val mutedHandles: List<String> = emptyList(),
    val mutedRootIds: List<String> = emptyList(),
    val blockedRootIds: List<String> = emptyList(),
    val blockedAccounts: List<BlockedAccountEntry> = emptyList(),
    val reviewOptedIn: Boolean = false,
    val pendingReviewCount: Int = 0,
    val myReachRestrictionTier: Int = 0,
    val myRestrictionExpiresAtMs: Long = 0L,
    val tribunalInbox: TribunalInboxSnapshot = TribunalInboxSnapshot(),
    val isLoadingTribunalInbox: Boolean = false,
    val busyTribunalCaseIds: Set<String> = emptySet(),
    val communityReviewSheetOpen: Boolean = false,
    val crisisSupportVisible: Boolean = false,
    val conversations: List<ConversationSummary> = emptyList(),
    val archivedConversations: List<ConversationSummary> = emptyList(),
    val activeThreadId: String? = null,
    val chatMessages: List<ChatMessage> = emptyList(), val replyingToMessage: ChatMessage? = null,
    val failedChatDraftsByChannel: Map<String, FailedChatDraft> = emptyMap(),
    val events: List<GatheringEvent> = emptyList(), val focusedEventId: String? = null,
    val profiles: List<FriendProfile> = emptyList(),
    val introductions: List<FriendIntroduction> = emptyList(),
    val pendingFriendInvites: List<PendingFriendInvite> = emptyList(),
    val pendingGroupInductions: List<PendingGroupInduction> = emptyList(),
    val inspectedFriendProfileId: String? = null, val qrDialogOpen: Boolean = false, val qrInviteUri: String = "",
    val qrShareUrl: String = "",
    val qrMatrix: QrMatrixData? = null, val nearbyBleFriends: List<NearbyBleFriend> = emptyList(),
    val connectedCelebration: ConnectedFriendCelebration? = null,
    val pendingDeferredInviteUri: String? = null,
    val clipboardInviteUri: String? = null,
    val homeRelayAddr: String = "", val connectBannerMessage: String? = null, val isConnecting: Boolean = false,
    val toastMessage: String? = null, val apkUpdate: ApkUpdateUiState = ApkUpdateUiState(), val meshClockOffsetMs: Long = 0L,
    val privacySettings: PrivacySettings = PrivacySettings(),
    val emojiPreferences: EmojiPreferences = EmojiPreferences(),
    val emojiCatalog: List<EmojiCategoryDto> = emptyList(),
    val emojiCatalogVariantSlot: Int = -1,
    val modalDismissEpoch: Long = 0L,
    val expandIntroductionsEpoch: Long = 0L,
    val openGroupsEpoch: Long = 0L,
    val resetFriendsSubTabEpoch: Long = 0L,
    val groups: List<GroupSummary> = emptyList(),
    val localBoardOptedIn: Boolean = true,
    val localDefaultPseudonymous: Boolean = true,
    val airShare: AirShareState = AirShareState(),
    val airShareQrMatrix: QrMatrixData? = null,
    val airShareQrEncodeFailed: Boolean = false,
    val airShareStatusMessage: String? = null,
    val isTogglingAirShareReceive: Boolean = false,
    val busyAirShareOfferIds: Set<String> = emptySet(),
    val isSendingAirShareOffer: Boolean = false,
    val qrDialogInitialTab: Int = 0,
    val prefilledAirShareReceiverUri: String = "",
    val pendingAirShareSendUris: List<String> = emptyList(),
    val pendingAirShareSendText: String? = null,
)

data class ParsedLocalProfile(
    val peerId: String = "", val rootId: String = "", val displayName: String, val handle: String, val canonicalHandle: String? = null, val shortTag: String = "", val bio: String,
    val avatarDataUrl: String? = null, val bannerDataUrl: String? = null, val hasBackup: Boolean = false,
    val backupRevision: Int = 0, val wallPosts: List<WallNote> = emptyList(), val relayAddrs: List<String> = emptyList(),
    val avatarColorHex: Long = DefaultAvatarSeedColor,
)

data class ParsedInitialState(
    val localHandle: String, val localPeerId: String = "", val localRootId: String = "",
    val rootId: String = "", val deviceId: String = "", val deviceEpoch: Long = 0L,
    val linkedDevices: List<LinkedDeviceItem> = emptyList(),
    val localProfile: ParsedLocalProfile? = null,
    val relayAddrs: List<String> = emptyList(), val udpListenAddr: String = "", val meshClockOffsetMs: Long = 0L,
    val properTimeMs: Long = 0L, val hlcPhysicalMs: Long = 0L, val hlcLogical: Int = 0,
    val peers: List<FriendProfile> = emptyList(), val mutedHandles: List<String> = emptyList(),
    val mutedRootIds: List<String> = emptyList(),
    val blockedRootIds: List<String> = emptyList(),
    val blockedAccounts: List<BlockedAccountEntry> = emptyList(),
    val reviewOptedIn: Boolean = false,
    val pendingReviewCount: Int = 0,
    val myReachRestrictionTier: Int = 0,
    val myRestrictionExpiresAtMs: Long = 0L,
    val introductions: List<FriendIntroduction> = emptyList(),
    val pendingFriendInvites: List<PendingFriendInvite> = emptyList(),
    val pendingGroupInductions: List<PendingGroupInduction> = emptyList(),
    val posts: List<FeedPost> = emptyList(), val conversations: List<ConversationSummary> = emptyList(),
    val archivedConversations: List<ConversationSummary> = emptyList(),
    val chatMessages: List<ChatMessage> = emptyList(), val gatherings: List<GatheringEvent> = emptyList(),
    val privacySettings: PrivacySettings = PrivacySettings(),
    val emojiPreferences: EmojiPreferences = EmojiPreferences(),
    val groups: List<GroupSummary> = emptyList(),
    val localBoardOptedIn: Boolean = true,
    val localDefaultPseudonymous: Boolean = true,
    val airShare: AirShareState = AirShareState(),
)

// Read-only JSON parser kept because android.jar stubs org.json.JSONObject under offline host-JVM testDebugUnitTest.
// On real Android devices (!Build.FINGERPRINT.isNullOrBlank()), delegates to libcore's fast org.json.JSONObject.
internal object PureJson {
    private val useNativeOrgJson: Boolean = !android.os.Build.FINGERPRINT.isNullOrBlank()

    fun parseObject(raw: String): Map<String, Any?>? {
        if (useNativeOrgJson) {
            return runCatching { jsonObjectToKotlinMap(org.json.JSONObject(raw)) }.getOrNull()
        }
        val m = Parser(raw).parseValue() as? Map<*, *> ?: return null
        return buildMap(m.size) { for ((k, v) in m) if (k is String) put(k, v) }
    }

    private fun jsonObjectToKotlinMap(obj: org.json.JSONObject): Map<String, Any?> {
        val out = LinkedHashMap<String, Any?>(obj.length())
        val it = obj.keys()
        while (it.hasNext()) {
            val key = it.next()
            out[key] = jsonValueToKotlin(obj.opt(key))
        }
        return out
    }

    private fun jsonArrayToKotlinList(arr: org.json.JSONArray): List<Any?> {
        val out = ArrayList<Any?>(arr.length())
        for (i in 0 until arr.length()) {
            out.add(jsonValueToKotlin(arr.opt(i)))
        }
        return out
    }

    private fun jsonValueToKotlin(v: Any?): Any? = when (v) {
        null, org.json.JSONObject.NULL -> null
        is org.json.JSONObject -> jsonObjectToKotlinMap(v)
        is org.json.JSONArray -> jsonArrayToKotlinList(v)
        else -> v
    }

    private class Parser(private val src: String) {
        private var pos = 0
        fun parseValue(): Any? {
            skipWs(); if (pos >= src.length) return null
            return when (src[pos]) {
                '{' -> parseObj(); '[' -> parseArr(); '"' -> parseStr()
                't', 'f' -> if (src.startsWith("true", pos)) { pos += 4; true } else { pos += 5; false }
                'n' -> { if (src.startsWith("null", pos)) pos += 4; null }
                '-', in '0'..'9' -> parseNum(); else -> null
            }
        }
        private fun parseObj(): Map<String, Any?> = LinkedHashMap<String, Any?>().also { m ->
            pos++; skipWs(); if (pos < src.length && src[pos] == '}') { pos++; return m }
            while (pos < src.length) {
                skipWs(); if (pos >= src.length || src[pos] != '"') break
                val k = parseStr(); skipWs(); if (pos < src.length && src[pos] == ':') pos++
                m[k] = parseValue(); skipWs()
                if (pos < src.length && src[pos] == ',') pos++ else { if (pos < src.length && src[pos] == '}') pos++; break }
            }
        }
        private fun parseArr(): List<Any?> = ArrayList<Any?>().also { l ->
            pos++; skipWs(); if (pos < src.length && src[pos] == ']') { pos++; return l }
            while (pos < src.length) {
                l.add(parseValue()); skipWs()
                if (pos < src.length && src[pos] == ',') pos++ else { if (pos < src.length && src[pos] == ']') pos++; break }
            }
        }
        private fun parseStr(): String {
            pos++
            var i = pos
            while (i < src.length) {
                val ch = src[i]
                if (ch == '"') {
                    val out = src.substring(pos, i)
                    pos = i + 1
                    return out
                }
                if (ch == '\\') break
                i++
            }
            return buildString {
                while (pos < src.length) when (val ch = src[pos++]) {
                    '"' -> return@buildString
                    '\\' -> if (pos < src.length) when (val e = src[pos++]) {
                        '"', '\\', '/' -> append(e); 'b' -> append('\b'); 'f' -> append('\u000C')
                        'n' -> append('\n'); 'r' -> append('\r'); 't' -> append('\t')
                        'u' -> if (pos + 4 <= src.length) { append((src.substring(pos, pos + 4).toIntOrNull(16) ?: 0).toChar()); pos += 4 }
                        else -> append(e)
                    }
                    else -> append(ch)
                }
            }
        }
        private fun parseNum(): Number {
            val st = pos; while (pos < src.length && src[pos] in "-0123456789.eE+") pos++
            val t = src.substring(st, pos)
            return if ('.' in t || 'e' in t || 'E' in t) t.toDoubleOrNull() ?: 0.0 else t.toLongOrNull() ?: 0L
        }
        private fun skipWs() { while (pos < src.length && src[pos].isWhitespace()) pos++ }
    }
}

private fun Map<*, *>.str(k: String): String = (this[k] as? String).orEmpty()
private fun Map<*, *>.optStr(k: String): String? = (this[k] as? String)?.takeIf { it.isNotBlank() }
private fun Map<*, *>.tagStr(vararg keys: String): String =
    keys.firstNotNullOfOrNull { optStr(it) }?.trim()?.removePrefix("#")?.lowercase().orEmpty()
private fun Map<*, *>.bool(k: String, d: Boolean = false): Boolean = (this[k] as? Boolean) ?: d
private fun Map<*, *>.long(k: String, d: Long = 0L): Long = (this[k] as? Number)?.toLong() ?: d
private fun Map<*, *>.optLong(k: String): Long? = (this[k] as? Number)?.toLong()
private fun Map<*, *>.int(k: String, d: Int = 0): Int = (this[k] as? Number)?.toInt() ?: d
private fun Map<*, *>.optInt(k: String, d: Int = 0): Int = (this[k] as? Number)?.toInt() ?: d
private fun Map<*, *>.map(k: String): Map<*, *>? = this[k] as? Map<*, *>
private fun Map<*, *>.list(k: String): List<*> = (this[k] as? List<*>) ?: emptyList<Any?>()
private fun Map<*, *>.strList(k: String): List<String> = list(k).mapNotNull { (it as? String)?.takeIf(String::isNotBlank) }

private fun parseBodySpans(raw: List<*>): List<BodySpan> = raw.mapNotNull { item ->
    val m = item as? Map<*, *> ?: return@mapNotNull null
    val text = (m["text"] as? String) ?: return@mapNotNull null
    BodySpan(
        kind = m.optStr("kind") ?: "text",
        text = text,
        targetPeerId = m.optStr("targetPeerId"),
        targetRootId = m.optStr("targetRootId"),
        handle = m.optStr("handle"),
        displayName = m.optStr("displayName"),
    )
}

private fun parseMutualFriendMap(m: Map<*, *>): MutualFriendRef? {
    val peerId = m.str("peerId")
    val rootId = m.str("rootId")
    val handle = m.str("handle")
    val displayName = m.optStr("displayName") ?: handle.ifBlank { peerId.take(8) }
    if (peerId.isBlank() && rootId.isBlank() && handle.isBlank() && displayName.isBlank()) return null
    return MutualFriendRef(
        peerId = peerId,
        rootId = rootId,
        handle = handle,
        displayName = displayName,
        avatarDataUrl = m.optStr("avatarDataUrl"),
        avatarColorHex = m.optStr("avatarColorHex") ?: "#5865F2",
    )
}

private fun parseEventAttendeeMap(m: Map<*, *>): EventAttendee? {
    val peerId = m.str("peerId")
    val rootId = m.str("rootId")
    val handle = m.str("handle")
    val displayName = m.optStr("displayName") ?: handle.trim().removePrefix("@").ifBlank { peerId.take(8) }
    if (peerId.isBlank() && rootId.isBlank() && handle.isBlank() && displayName.isBlank()) return null
    val status = m.optStr("status") ?: "invited"
    val inviteDelivered = m.bool("inviteDelivered", status.lowercase() != "invited")
    val deliveryStatus = m.optStr("deliveryStatus")
    val defaultStatusLabel = when (status.lowercase()) {
        "going" -> "Going"
        "maybe" -> "Maybe"
        "not_going" -> "Not going"
        else -> if (inviteDelivered) "Delivered" else "Invited"
    }
    return EventAttendee(
        peerId = peerId,
        rootId = rootId,
        handle = handle,
        canonicalHandle = m.optStr("canonicalHandle"),
        shortTag = m.tagStr("shortTag"),
        displayName = displayName,
        avatarDataUrl = m.optStr("avatarDataUrl"),
        avatarColorHex = m.optStr("avatarColorHex") ?: "#5865F2",
        status = status,
        statusLabel = m.optStr("statusLabel") ?: defaultStatusLabel,
        inviteDelivered = inviteDelivered,
        deliveryStatus = deliveryStatus,
        canInvite = m.bool("canInvite"),
        isHost = m.bool("isHost"),
        isMe = m.bool("isMe"),
        isOnline = m.bool("isOnline"),
        bringingItem = m.optStr("bringingItem"),
        checkedIn = m.bool("checkedIn"),
        checkedInAtMs = m.optLong("checkedInAtMs"),
    )
}

fun parseWallNoteMap(m: Map<*, *>): WallNote {
    val authorPeerId = m.str("authorPeerId")
    val authorRootId = m.str("authorRootId")
    val authorHandle = m.str("authorHandle")
    val isDeleted = m.bool("isDeleted")
    val reacts = m.map("reactions")?.entries?.mapNotNull { (k, v) ->
        val e = k?.toString()?.takeIf(String::isNotBlank) ?: return@mapNotNull null
        val c = (v as? Number)?.toInt() ?: 0
        if (c > 0) e to c else null
    }?.toMap().orEmpty()
    val myReacts = m.strList("myReactions")
    val likeFromMap = reacts["❤️"] ?: 0
    return WallNote(
        id = m.str("id"),
        authorName = m.optStr("authorDisplayName") ?: m.str("authorName").ifBlank { authorHandle },
        authorHandle = authorHandle,
        authorPeerId = authorPeerId,
        authorRootId = authorRootId,
        shortTag = m.tagStr("authorShortTag", "shortTag"),
        authorAvatarDataUrl = m.optStr("authorAvatarDataUrl") ?: m.optStr("avatarDataUrl"),
        text = m.optStr("text") ?: m.str("body"),
        bodySpans = parseBodySpans(m.list("bodySpans")),
        timestampLabel = m.optStr("relativeTime") ?: m.str("timestampLabel").ifBlank { m.str("timestamp") },
        timestampUnixS = m.long("timestampUnixS"),
        mediaDataUrl = m.optStr("mediaDataUrl"),
        mediaUri = m.optStr("mediaUri"),
        mediaMime = m.optStr("mediaMime"),
        mediaAnimated = m.bool("animated") || m.bool("mediaAnimated"),
        mediaFilename = m.optStr("mediaFilename"),
        mediaKind = m.optStr("mediaKind"),
        mediaSizeBytes = m.long("mediaSizeBytes"),
        mediaLabel = normalizeMediaLabel(m.optStr("mediaLabel")),
        isEdited = m.bool("isEdited"),
        editedAtMs = m.long("editedAtMs"),
        canEdit = m.bool("canEdit"),
        isDeleted = isDeleted,
        deletedAtMs = m.long("deletedAtMs"),
        canDelete = m.bool("canDelete"),
        avatarColorHex = parseAvatarColorHex(
            m.optStr("avatarColorHex") ?: m.optStr("authorAvatarColorHex"),
        ),
        targetPeerId = m.str("targetPeerId"),
        targetRootId = m.str("targetRootId"),
        targetHandle = m.str("targetHandle"),
        targetDisplayName = m.optStr("targetDisplayName"),
        reactions = reacts,
        myReactions = myReacts,
        likeCount = m.int("likeCount", likeFromMap),
        isLikedByMe = m.bool("isLikedByMe", m.bool("likedByMe", "❤️" in myReacts)),
        canReact = m.bool("canReact", !isDeleted),
        replyCount = m.int("replyCount"),
        repostCount = m.int("repostCount"),
        isRepostedByMe = m.bool("isRepostedByMe", m.bool("repostedByMe")),
    )
}

private fun parseFriendProfileMap(m: Map<*, *>, keyFallback: String = "", defaultFriend: Boolean = true): FriendProfile? {
    val id = m.optStr("peerId") ?: m.optStr("id") ?: keyFallback.takeIf { it.isNotBlank() } ?: return null
    val rootId = m.str("rootId")
    val h = m.str("handle")
    val wall = ((m["wallPosts"] as? List<*>) ?: (m["wallNotes"] as? List<*>) ?: (m["guestbook"] as? List<*>))
        ?.mapNotNull { (it as? Map<*, *>)?.let(::parseWallNoteMap) }.orEmpty()
    val following = m.bool("isFollowing", m.bool("following", true))
    val online = m.bool("isOnline", m.bool("online", m.bool("connected", false)))
    val muted = m.bool("isMuted", !following)
    return FriendProfile(
        id = id,
        rootId = rootId,
        handle = h,
        shortTag = m.tagStr("shortTag"),
        displayName = m.optStr("displayName") ?: h.ifBlank { "Friend" },
        bio = m.str("bio").trim(),
        avatarDataUrl = m.optStr("avatarDataUrl"),
        bannerDataUrl = m.optStr("bannerDataUrl"),
        isOnline = online && !muted,
        isFollowing = following,
        isFriend = m.bool("isFriend", defaultFriend),
        isMuted = muted,
        isBlocked = m.bool("isBlocked", false),
        reblockAvailableAtMs = m.long("reblockAvailableAtMs", 0L),
        restrictionTier = m.int("restrictionTier", 0).coerceIn(0, 3),
        mutualFriends = m.strList("mutualFriends"),
        mutualFriendProfiles = m.list("mutualFriendProfiles").mapNotNull { (it as? Map<*, *>)?.let(::parseMutualFriendMap) },
        wallPosts = wall,
        relayAddrs = m.strList("relayAddrs"),
        introducedByPeerId = m.optStr("introducedByPeerId"),
        introducedByHandle = m.optStr("introducedByHandle"),
        introducedByDisplayName = m.optStr("introducedByDisplayName"),
        avatarColorHex = parseAvatarColorHex(m.optStr("avatarColorHex")),
        dmChannelId = m.str("dmChannelId"),
        canonicalHandle = m.optStr("canonicalHandle"),
    )
}

private fun parsePendingFriendInviteMap(m: Map<*, *>): PendingFriendInvite? {
    val rootId = m.optStr("rootId") ?: m.optStr("peerId") ?: return null
    val peerId = m.optStr("peerId") ?: rootId
    val handle = m.str("handle")
    val displayName = m.optStr("displayName") ?: handle.ifBlank { "Friend" }
    val direction = m.optStr("direction")?.lowercase()
        ?: if (m.bool("isOutbound")) "outbound" else "inbound"
    return PendingFriendInvite(
        rootId = rootId,
        peerId = peerId,
        displayName = displayName,
        handle = handle,
        shortTag = m.tagStr("shortTag"),
        avatarDataUrl = m.optStr("avatarDataUrl"),
        avatarColorHex = parseAvatarColorHex(m.optStr("avatarColorHex")),
        direction = direction,
        timestampMs = m.long("timestampMs", m.long("createdAtMs", 0L)),
    )
}

private fun parsePendingGroupInductionMap(m: Map<*, *>): PendingGroupInduction? {
    val inductionId = m.optStr("inductionId") ?: m.optStr("id") ?: return null
    val groupId = m.optStr("groupId") ?: return null
    val inductorHandle = m.str("inductorHandle")
    val candidateHandle = m.str("candidateHandle")
    val direction = m.optStr("direction")?.lowercase()
        ?: if (m.bool("isInbound", true)) "inbound" else "outbound"
    return PendingGroupInduction(
        inductionId = inductionId,
        groupId = groupId,
        groupTitle = m.optStr("groupTitle") ?: "Group",
        groupDescription = m.str("groupDescription").trim(),
        inductorDisplayName = m.optStr("inductorDisplayName") ?: inductorHandle.ifBlank { "A friend" },
        inductorHandle = inductorHandle,
        candidateDisplayName = m.optStr("candidateDisplayName") ?: candidateHandle.ifBlank { "Friend" },
        candidateHandle = candidateHandle,
        role = m.optStr("role") ?: "member",
        note = m.str("note").trim(),
        direction = direction,
        createdAtMs = m.long("createdAtMs", 0L),
    )
}

private fun parseFriendIntroductionMap(m: Map<*, *>): FriendIntroduction? {
    val id = m.optStr("id") ?: return null
    val status = m.optStr("status")?.lowercase() ?: "pending"
    val isIntroducer = m.bool("isIntroducer")
    val introducerHandle = m.str("introducerHandle")
    val otherPeerId = m.str("otherPeerId")
    val otherRootId = m.str("otherRootId")
    val otherHandle = m.str("otherHandle")
    val defaultActionable = status == "pending" && !isIntroducer
    return FriendIntroduction(
        id = id,
        status = status,
        isIntroducer = isIntroducer,
        introducerPeerId = m.str("introducerPeerId"),
        introducerRootId = m.str("introducerRootId"),
        introducerHandle = introducerHandle,
        introducerDisplayName = m.optStr("introducerDisplayName") ?: introducerHandle,
        otherPeerId = otherPeerId,
        otherRootId = otherRootId,
        otherHandle = otherHandle,
        shortTag = m.tagStr("otherShortTag", "shortTag"),
        otherDisplayName = m.optStr("otherDisplayName") ?: otherHandle.ifBlank { "Friend" },
        otherAvatarDataUrl = m.optStr("otherAvatarDataUrl"),
        note = m.str("note").trim(),
        createdAtMs = m.long("createdAtMs"),
        canAccept = m.bool("canAccept", defaultActionable),
        canReject = m.bool("canReject", defaultActionable),
        avatarColorHex = parseAvatarColorHex(
            m.optStr("otherAvatarColorHex") ?: m.optStr("avatarColorHex"),
        ),
    )
}

private fun parseQuotedPreviewMap(m: Map<*, *>): QuotedPostPreview? = m.optStr("id")?.let { id ->
    val peerId = m.optStr("peerId") ?: m.optStr("authorPeerId") ?: ""
    val rootId = m.optStr("rootId") ?: m.optStr("authorRootId") ?: m.optStr("originRootId") ?: ""
    QuotedPostPreview(
        id = id, peerId = peerId, rootId = rootId, handle = m.str("handle"),
        shortTag = m.tagStr("shortTag", "authorShortTag"),
        displayName = m.optStr("displayName") ?: m.str("handle"),
        avatarDataUrl = m.optStr("avatarDataUrl"), body = m.str("body"),
        bodySpans = parseBodySpans(m.list("bodySpans")),
        timestamp = m.optStr("relativeTime") ?: m.str("timestamp"),
        timestampUnixS = m.long("timestampUnixS"), mediaDataUrl = m.optStr("mediaDataUrl"),
        animated = m.bool("animated") || m.bool("mediaAnimated"),
        avatarColorHex = parseAvatarColorHex(m.optStr("avatarColorHex")),
        mediaMime = m.optStr("mediaMime"), mediaFilename = m.optStr("mediaFilename"),
        mediaKind = m.optStr("mediaKind"), mediaSizeBytes = m.long("mediaSizeBytes"),
        mediaLabel = normalizeMediaLabel(m.optStr("mediaLabel")),
        canonicalHandle = m.optStr("canonicalHandle") ?: m.optStr("authorCanonicalHandle"),
    )
}

fun parseBlockedAccountEntryMap(m: Map<*, *>): BlockedAccountEntry? {
    val rootId = m.optStr("rootId") ?: m.optStr("peerId") ?: return null
    val handle = m.str("handle")
    return BlockedAccountEntry(
        rootId = rootId,
        handle = handle,
        displayName = m.optStr("displayName") ?: handle,
        blockedAtMs = m.long("blockedAtMs", 0L),
        isBlocked = m.bool("isBlocked", true),
        unblockedAtMs = m.long("unblockedAtMs", 0L),
        reblockAvailableAtMs = m.long("reblockAvailableAtMs", 0L),
    )
}

fun parseContextNoteMap(m: Map<*, *>, defaultBridged: Boolean = false): ContextNoteUi? {
    val noteId = m.optStr("noteId") ?: m.optStr("id") ?: return null
    val body = m.str("body")
    return ContextNoteUi(
        noteId = noteId,
        body = body,
        sourceUrl = m.str("sourceUrl"),
        helpfulCount = m.int("helpfulCount", 0),
        somewhatCount = m.int("somewhatCount", 0),
        notHelpfulCount = m.int("notHelpfulCount", 0),
        myRating = m.optStr("myRating"),
        isBridged = m.bool("isBridged", defaultBridged),
    )
}

fun parseFeedPostMap(m: Map<*, *>): FeedPost? {
    val id = m.optStr("id") ?: return null
    val peerId = m.optStr("peerId") ?: m.optStr("authorPeerId") ?: ""
    val rootId = m.optStr("rootId") ?: m.optStr("authorRootId") ?: m.optStr("originRootId") ?: ""
    val handle = m.optStr("handle") ?: m.optStr("authorHandle") ?: ""
    val displayName = m.optStr("displayName") ?: m.optStr("authorDisplayName") ?: handle
    val avatarDataUrl = m.optStr("avatarDataUrl") ?: m.optStr("authorAvatarDataUrl")
    val parentId = m.optStr("parentPostId") ?: m.optStr("parentId")
    val likeFromMap = m.map("reactions")?.let { (it["❤️"] as? Number)?.toInt() } ?: 0
    return FeedPost(
        id = id, peerId = peerId, rootId = rootId, handle = handle,
        shortTag = m.tagStr("shortTag", "authorShortTag"),
        displayName = displayName, avatarDataUrl = avatarDataUrl,
        isAuthorOnline = m.bool("isAuthorOnline"), body = m.str("body"),
        bodySpans = parseBodySpans(m.list("bodySpans")),
        ring = m.optStr("ring") ?: VisibilityRingSpec.DEFAULT.code,
        timestamp = m.optStr("relativeTime") ?: m.str("timestamp"), timestampUnixS = m.long("timestampUnixS", m.long("createdAtUnixS")),
        timestampMs = m.long("timestampMs"), hlcLogical = m.int("hlcLogical"), mediaDataUrl = m.optStr("mediaDataUrl"),
        mediaUri = m.optStr("mediaUri"), mediaMime = m.optStr("mediaMime"),
        mediaFilename = m.optStr("mediaFilename"), mediaKind = m.optStr("mediaKind"), mediaSizeBytes = m.long("mediaSizeBytes"),
        mediaLabel = normalizeMediaLabel(m.optStr("mediaLabel")),
        animated = m.bool("animated") || m.bool("mediaAnimated"),
        isFromMe = m.bool("isFromMe"), isLikedByMe = m.bool("isLikedByMe", m.bool("likedByMe")),
        isRepostedByMe = m.bool("isRepostedByMe", m.bool("repostedByMe")), myReactions = m.strList("myReactions"),
        likeCount = m.int("likeCount", likeFromMap), repostCount = m.int("repostCount"), replyCount = m.int("replyCount"),
        parentPostId = parentId, rootPostId = m.optStr("rootPostId"), isTopLevel = m.bool("isTopLevel", parentId == null),
        showInForYou = m.bool("showInForYou", true),
        showInFollowing = m.bool("showInFollowing", m.bool("isFromMe") || m.bool("isFollowingAuthor")),
        showInFriends = m.bool("showInFriends", m.optStr("ring") == VisibilityRingSpec.FRIENDS.code),
        groupId = m.optStr("groupId"),
        groupTitle = m.optStr("groupTitle"),
        isLocal = m.bool("isLocal"),
        isPseudonymous = m.bool("isPseudonymous"),
        pseudonymPrincipalId = m.optStr("pseudonymPrincipalId"),
        authorName = m.optStr("authorName") ?: displayName,
        repostOfId = m.optStr("repostOfId"), isPureRepost = m.bool("isPureRepost"),
        repostedByPeerId = m.optStr("repostedByPeerId"),
        repostedByHandle = m.optStr("repostedByHandle"), repostedByDisplayName = m.optStr("repostedByDisplayName"),
        quotedPost = m.map("quotedPost")?.let(::parseQuotedPreviewMap),
        targetWallPeerId = m.optStr("targetWallPeerId"), targetWallHandle = m.optStr("targetWallHandle"),
        targetWallDisplayName = m.optStr("targetWallDisplayName"), isMuted = m.bool("isMuted"),
        isEdited = m.bool("isEdited"), editedAtMs = m.long("editedAtMs"), canEdit = m.bool("canEdit"),
        isDeleted = m.bool("isDeleted"), deletedAtMs = m.long("deletedAtMs"), canDelete = m.bool("canDelete"),
        canAuthorContextNote = m.bool("canAuthorContextNote", false),
        contextNote = m.map("contextNote")?.let { parseContextNoteMap(it, defaultBridged = true) },
        proposedContextNotes = m.list("proposedContextNotes").mapNotNull { (it as? Map<*, *>)?.let { cm -> parseContextNoteMap(cm, defaultBridged = false) } },
        avatarColorHex = parseAvatarColorHex(m.optStr("avatarColorHex")),
        canonicalHandle = m.optStr("canonicalHandle") ?: m.optStr("authorCanonicalHandle"),
    )
}

private fun parseConversationParticipantMap(m: Map<*, *>): ConversationParticipant? {
    val peerId = m.str("peerId")
    val rootId = m.str("rootId")
    val handle = m.str("handle")
    val displayName = m.optStr("displayName") ?: m.optStr("name") ?: handle.trim().removePrefix("@").ifBlank { peerId.take(8) }
    if (peerId.isBlank() && handle.isBlank() && displayName.isBlank()) return null
    return ConversationParticipant(
        peerId = peerId,
        rootId = rootId,
        handle = handle,
        canonicalHandle = m.optStr("canonicalHandle"),
        shortTag = m.tagStr("shortTag"),
        displayName = displayName,
        avatarDataUrl = m.optStr("avatarDataUrl"),
        avatarColorHex = m.optStr("avatarColorHex") ?: "#5865F2",
        isOnline = m.bool("isOnline"),
        isMe = m.bool("isMe"),
    )
}

private fun parseConversationMap(m: Map<*, *>): ConversationSummary? {
    val id = m.optStr("id") ?: return null
    val pHandle = m.optStr("partnerHandle")
    val pRootId = m.optStr("partnerRootId")
    val pPeerId = m.optStr("partnerPeerId")
    val participantHandles = m.strList("participantHandles")
    val participantPeerIds = m.strList("participantPeerIds")
    val participants = m.list("participants").mapNotNull { (it as? Map<*, *>)?.let(::parseConversationParticipantMap) }
    val goingAttendees = m.list("goingAttendees").mapNotNull { (it as? Map<*, *>)?.let(::parseConversationParticipantMap) }
    val channelKind = m.optStr("channelKind")
        ?: m.optStr("kind")
        ?: if (m.optStr("eventId") != null) "event" else if (id.startsWith("grp:") || m.optStr("groupId") != null || participantPeerIds.size > 2 || participants.size > 2) "group" else "dm"
    val resolvedEventId = m.optStr("eventId") ?: if (channelKind == "event" && id.startsWith("evt:")) id.removePrefix("evt:").takeIf { it.isNotBlank() } else null
    val resolvedGroupId = m.optStr("groupId") ?: if (channelKind == "group" && id.startsWith("grp:")) id.removePrefix("grp:").takeIf { it.isNotBlank() } else null
    val rawTitle = m.optStr("title")
    val partnerDisplay = m.optStr("partnerDisplayName")
    val resolvedTitle = when {
        channelKind == "dm" && !partnerDisplay.isNullOrBlank() && (rawTitle.isNullOrBlank() || rawTitle.startsWith("@")) -> partnerDisplay
        !rawTitle.isNullOrBlank() -> rawTitle
        !partnerDisplay.isNullOrBlank() -> partnerDisplay
        else -> pHandle ?: "Chat"
    }
    return ConversationSummary(
        id = id, kind = m.optStr("kind") ?: channelKind, channelKind = channelKind,
        title = resolvedTitle, subtitle = m.str("subtitle"), avatarDataUrl = m.optStr("avatarDataUrl"),
        isOnline = m.bool("isOnline"), partnerPeerId = pPeerId, partnerRootId = pRootId, partnerHandle = pHandle,
        canonicalHandle = m.optStr("canonicalHandle") ?: m.optStr("partnerCanonicalHandle"),
        partnerRestrictionTier = m.int("partnerRestrictionTier", 0).coerceIn(0, 3),
        shortTag = m.tagStr("partnerShortTag", "shortTag"),
        eventId = resolvedEventId, groupId = resolvedGroupId, participantHandles = participantHandles,
        participantPeerIds = participantPeerIds, participants = participants, goingAttendees = goingAttendees,
        isPinned = m.bool("isPinned"),
        pinnedUnixS = (m["pinnedUnixS"] as? Number)?.toLong(),
        isArchived = m.bool("isArchived"),
        archivedUnixS = (m["archivedUnixS"] as? Number)?.toLong(),
        unreadCount = m.optInt("unreadCount", 0).coerceAtLeast(0),
        lastMessagePreview = m.str("lastMessagePreview"),
        lastSenderHandle = m.optStr("lastSenderHandle"),
        lastSenderDisplayName = m.optStr("lastSenderDisplayName"),
        relativeTime = m.optStr("relativeTime") ?: m.str("timestamp"),
        lastActivityUnixS = m.long("lastActivityUnixS"), lastActivityMs = m.long("lastActivityMs"), hlcLogical = m.int("hlcLogical"),
        avatarColorHex = parseAvatarColorHex(m.optStr("avatarColorHex")),
    )
}

private fun parseMessageRecipientReceiptMap(m: Map<*, *>): MessageRecipientReceipt? {
    val rootId = m.str("rootId")
    val peerId = m.str("peerId")
    val handle = m.str("handle")
    val displayName = m.optStr("displayName") ?: handle.trim().removePrefix("@").ifBlank { peerId.take(8) }
    if (rootId.isBlank() && peerId.isBlank() && handle.isBlank() && displayName.isBlank()) return null
    val rawStatus = (m.optStr("status") ?: "sent").lowercase()
    val status = when (rawStatus) {
        "read", "received", "sent" -> rawStatus
        else -> "sent"
    }
    return MessageRecipientReceipt(
        rootId = rootId,
        peerId = peerId,
        handle = handle,
        shortTag = m.tagStr("shortTag"),
        displayName = displayName,
        avatarDataUrl = m.optStr("avatarDataUrl"),
        avatarColorHex = parseAvatarColorHex(m.optStr("avatarColorHex")),
        status = status,
        timestampMs = m.long("timestampMs"),
    )
}

private fun parseChatMessageMap(m: Map<*, *>): ChatMessage? {
    val id = m.optStr("id") ?: return null
    val channel = m.optStr("channel") ?: m.optStr("channelId") ?: return null
    val senderPeerId = m.str("senderPeerId")
    val senderRootId = m.str("senderRootId")
    val senderHandle = m.str("senderHandle")
    val isFromMe = m.bool("isFromMe")
    val recipientReceipts = if (isFromMe) {
        m.list("recipientReceipts").mapNotNull { item ->
            (item as? Map<*, *>)?.let(::parseMessageRecipientReceiptMap)
        }
    } else {
        emptyList()
    }
    val reacts = m.map("reactions")?.entries?.mapNotNull { (k, v) ->
        val e = k?.toString()?.takeIf(String::isNotBlank) ?: return@mapNotNull null
        val c = (v as? Number)?.toInt() ?: 0; if (c > 0) e to c else null
    }?.toMap().orEmpty()
    val tsVal = m["timestamp"]
    val timestampMs = m.long("timestampMs")
    val displayTimestampMs = m.optLong("displayTimestampMs")?.takeIf { it > 0L } ?: timestampMs
    return ChatMessage(
        id = id, channel = channel, senderPeerId = senderPeerId, senderRootId = senderRootId, senderHandle = senderHandle,
        shortTag = m.tagStr("senderShortTag", "shortTag"),
        senderDisplayName = m.optStr("senderDisplayName") ?: m.optStr("senderName") ?: senderHandle,
        senderAvatarDataUrl = m.optStr("senderAvatarDataUrl") ?: m.optStr("avatarDataUrl"), isFromMe = isFromMe,
        body = m.str("body"), bodySpans = parseBodySpans(m.list("bodySpans")),
        relativeTime = m.optStr("relativeTime") ?: (tsVal as? String).orEmpty(),
        spacetimeTimeLabel = m.optStr("spacetimeTimeLabel").orEmpty(),
        deliveryStatus = m.optStr("deliveryStatus")?.lowercase(),
        statusTimestampMs = m.optLong("statusTimestampMs"),
        sentTimestampMs = m.optLong("sentTimestampMs"),
        receivedTimestampMs = m.optLong("receivedTimestampMs"),
        readTimestampMs = m.optLong("readTimestampMs"),
        recipientReceipts = recipientReceipts,
        timestampUnixS = m.long("timestampUnixS", (tsVal as? Number)?.toLong() ?: 0L),
        timestampMs = timestampMs, displayTimestampMs = displayTimestampMs,
        hlcLogical = m.int("hlcLogical"), replyToId = m.optStr("replyToId"),
        replyPreviewText = m.optStr("replyPreviewText") ?: m.optStr("replyToBody"),
        replyAuthorIsMe = m.bool("replyAuthorIsMe"),
        replySenderDisplayName = m.optStr("replySenderDisplayName"),
        replySenderHandle = m.optStr("replySenderHandle"),
        replySenderPeerId = m.optStr("replySenderPeerId"),
        replyIsDeleted = m.bool("replyIsDeleted"),
        reactions = reacts,
        myReactions = m.strList("myReactions"),
        sharedPost = m.map("sharedPost")?.let(::parseQuotedPreviewMap),
        mediaUri = m.optStr("mediaUri"),
        mediaDataUrl = m.optStr("mediaDataUrl"),
        mediaMime = m.optStr("mediaMime"),
        mediaFilename = m.optStr("mediaFilename"),
        mediaKind = m.optStr("mediaKind"),
        mediaSizeBytes = m.long("mediaSizeBytes"),
        mediaLabel = normalizeMediaLabel(m.optStr("mediaLabel")),
        animated = m.bool("animated") || m.bool("mediaAnimated"),
        isEdited = m.bool("isEdited"), editedAtMs = m.long("editedAtMs"),
        editedTimeLabel = m.optStr("editedTimeLabel").orEmpty(), canEdit = m.bool("canEdit"),
        isDeleted = m.bool("isDeleted"), deletedAtMs = m.long("deletedAtMs"), canDelete = m.bool("canDelete"),
        avatarColorHex = parseAvatarColorHex(
            m.optStr("avatarColorHex") ?: m.optStr("senderAvatarColorHex"),
        ),
    )
}

fun parsePrivacySettingsMap(m: Map<*, *>?): PrivacySettings = PrivacySettings(
    deliveryReceiptsEnabled = true,
    readReceiptsEnabled = m?.bool("readReceiptsEnabled", true) ?: true,
)

fun parseEmojiPreferencesMap(m: Map<*, *>?): EmojiPreferences {
    if (m == null) return EmojiPreferences()
    val rawSex = m.optStr("sex")?.lowercase()
    val sex = when (rawSex) {
        "male", "female", "neither" -> rawSex
        else -> "neither"
    }
    val skinToneIndex = m.int("skinToneIndex", 0).coerceIn(0, 5)
    val skinToneOptions = m.strList("skinToneOptions").takeIf { it.size == 6 } ?: EMOJI_SKIN_TONE_OPTIONS
    val skinToneHand = m.optStr("skinToneHand") ?: skinToneOptions.getOrElse(skinToneIndex) { "🖐️" }
    val variantSlot = m.int("variantSlot", 0)
    val quickReactions = m.strList("quickReactions").takeIf { it.isNotEmpty() } ?: DEFAULT_QUICK_REACTIONS
    return EmojiPreferences(
        sex = sex,
        skinToneIndex = skinToneIndex,
        skinToneHand = skinToneHand,
        skinToneOptions = skinToneOptions,
        variantSlot = variantSlot,
        quickReactions = quickReactions,
    )
}

private fun parseEmojiCategoryList(rawList: List<*>): List<EmojiCategoryDto> = rawList.mapNotNull { item ->
    val m = item as? Map<*, *> ?: return@mapNotNull null
    val id = m.optStr("id") ?: return@mapNotNull null
    val label = m.optStr("label") ?: id
    val icon = m.optStr("icon") ?: "😀"
    EmojiCategoryDto(id = id, label = label, icon = icon, emojis = m.strList("emojis"))
}

fun parseEmojiCatalogJson(rawJson: String): ParsedEmojiCatalog? {
    val root = PureJson.parseObject(rawJson) ?: return null
    if (root["ok"] as? Boolean == false) return null
    val prefs = parseEmojiPreferencesMap(root.map("preferences") ?: root.map("emojiPreferences"))
    val rawCats = root.list("categories").ifEmpty { root.map("catalog")?.list("categories").orEmpty() }
    return ParsedEmojiCatalog(preferences = prefs, categories = parseEmojiCategoryList(rawCats))
}

fun parseEmojiPreferencesUpdateJson(rawJson: String): ParsedEmojiCatalog? = parseEmojiCatalogJson(rawJson)

private fun parseLinkedDeviceMap(m: Map<*, *>): LinkedDeviceItem? {
    val deviceId = m.optStr("deviceId") ?: return null
    val isCurrent = m.bool("isCurrent", false)
    val revoked = m.bool("revoked", false)
    return LinkedDeviceItem(
        deviceId = deviceId,
        shortId = m.optStr("shortId") ?: deviceId.take(8),
        label = m.optStr("label") ?: "Device",
        isCurrent = isCurrent,
        online = m.bool("online", m.bool("isOnline", false)),
        addedAtMs = m.long("addedAtMs", m.long("addedHlcMs", 0L)),
        canRevoke = m.bool("canRevoke", !isCurrent) && !revoked,
        revoked = revoked,
    )
}

private val EVENT_GRADIENTS = listOf(0xFF1185FE to 0xFF38BDF8, 0xFFEC4899 to 0xFFF97316, 0xFF10B981 to 0xFF14B8A6, 0xFF6366F1 to 0xFFA855F7)

private fun parseGatheringMap(m: Map<*, *>, idx: Int): GatheringEvent? {
    val id = m.optStr("eventId") ?: m.optStr("id") ?: return null
    val potluck = m.list("potluckItems").mapNotNull { item ->
        val p = item as? Map<*, *> ?: return@mapNotNull null
        val n = p.optStr("displayName") ?: p.optStr("handle") ?: return@mapNotNull null
        p.optStr("item")?.let {
            PotluckItem(
                displayName = n,
                item = it,
                peerId = p.optStr("peerId"),
                handle = p.optStr("handle"),
                avatarDataUrl = p.optStr("avatarDataUrl"),
            )
        }
    }
    val (gs, ge) = EVENT_GRADIENTS[abs(idx) % EVENT_GRADIENTS.size]
    val isHost = m.bool("isHost")
    val isDeleted = m.bool("isDeleted")
    val myRsvp = if (isHost) "going" else (m.optStr("myRsvp") ?: m.optStr("myStatus"))
    val deadlinePassed = m.bool("deadlinePassed")
    val showRsvpChoices = m.bool("showRsvpChoices", !isHost && !isDeleted)
    val attendees = m.list("attendees").mapNotNull { (it as? Map<*, *>)?.let(::parseEventAttendeeMap) }
    val goingAttendees = m.list("goingAttendees").mapNotNull { (it as? Map<*, *>)?.let(::parseEventAttendeeMap) }
    val maybeAttendees = m.list("maybeAttendees").mapNotNull { (it as? Map<*, *>)?.let(::parseEventAttendeeMap) }
    val notGoingAttendees = m.list("notGoingAttendees").mapNotNull { (it as? Map<*, *>)?.let(::parseEventAttendeeMap) }
    val invitedAttendees = m.list("invitedAttendees").mapNotNull { (it as? Map<*, *>)?.let(::parseEventAttendeeMap) }
    val rawDeadlineMode = m["rsvpDeadlineMode"]
    val parsedDeadlineModeCode = m.int(
        "rsvpDeadlineModeCode",
        when (rawDeadlineMode) {
            is Number -> rawDeadlineMode.toInt()
            is String -> when (rawDeadlineMode.trim().lowercase()) {
                "relative", "1" -> 1
                "absolute", "2" -> 2
                else -> 0
            }
            else -> 0
        },
    )
    val parsedDeadlineMode = when (rawDeadlineMode) {
        is Number -> when (rawDeadlineMode.toInt()) {
            1 -> "relative"
            2 -> "absolute"
            else -> "none"
        }
        is String -> when (rawDeadlineMode.trim().lowercase()) {
            "relative", "1" -> "relative"
            "absolute", "2" -> "absolute"
            "none", "0" -> "none"
            else -> when (parsedDeadlineModeCode) {
                1 -> "relative"
                2 -> "absolute"
                else -> "none"
            }
        }
        else -> when (parsedDeadlineModeCode) {
            1 -> "relative"
            2 -> "absolute"
            else -> "none"
        }
    }
    val parsedDeadlineMs = m.optLong("rsvpDeadlineMs")
    val parsedDeadlineUnixS = m.optLong("rsvpDeadlineUnixS")?.takeIf { it > 0L }
        ?: parsedDeadlineMs?.takeIf { it > 0L }?.div(1000L)
    val checkedInAttendees = m.list("checkedInAttendees").mapNotNull { (it as? Map<*, *>)?.let(::parseEventAttendeeMap) }
    return GatheringEvent(
        eventId = id, title = m.optStr("title") ?: "Gathering", description = m.str("description"),
        descriptionSpans = parseBodySpans(m.list("descriptionSpans")),
        startsUnixS = m.long("startsUnixS"), endsUnixS = m.optLong("endsUnixS")?.takeIf { it > 0L }, startsLabel = m.str("startsLabel"), hostPeerId = m.str("hostPeerId"),
        hostRootId = m.str("hostRootId"),
        hostHandle = m.str("hostHandle"), hostDisplayName = m.optStr("hostDisplayName") ?: m.optStr("hostName") ?: m.str("hostHandle"),
        ring = m.optStr("ring") ?: VisibilityRingSpec.DEFAULT.code, isHost = isHost,
        myRsvp = myRsvp,
        rsvpDeadlineMode = parsedDeadlineMode,
        rsvpDeadlineModeCode = parsedDeadlineModeCode,
        rsvpDeadlineOffsetS = m.long("rsvpDeadlineOffsetS"),
        rsvpDeadlineUnixS = parsedDeadlineUnixS,
        rsvpDeadlineMs = parsedDeadlineMs,
        deadlinePassed = deadlinePassed,
        canRsvpMaybe = m.bool("canRsvpMaybe", !deadlinePassed),
        showRsvpChoices = showRsvpChoices,
        canInvite = m.bool("canInvite", isHost),
        isEventChatMember = m.bool("isEventChatMember", isHost || myRsvp == "going" || myRsvp == "maybe"),
        goingCount = m.int("goingCount", goingAttendees.size),
        maybeCount = m.int("maybeCount", maybeAttendees.size),
        notGoingCount = m.int("notGoingCount", notGoingAttendees.size),
        invitedCount = m.int("invitedCount", invitedAttendees.size),
        goingHandles = m.strList("goingHandles"), maybeHandles = m.strList("maybeHandles"),
        attendees = attendees,
        goingAttendees = goingAttendees,
        maybeAttendees = maybeAttendees,
        notGoingAttendees = notGoingAttendees,
        invitedAttendees = invitedAttendees,
        revealedVenue = m.optStr("revealedVenue") ?: m.optStr("venueRevealed"), conversationId = m.optStr("conversationId"),
        parentGroupId = m.optStr("parentGroupId"),
        parentGroupTitle = m.optStr("parentGroupTitle"),
        isLocal = m.bool("isLocal"),
        potluckItems = potluck, bannerStartHex = gs, bannerEndHex = ge,
        isEdited = m.bool("isEdited"), editedAtMs = m.long("editedAtMs"), canEdit = m.bool("canEdit"),
        isDeleted = isDeleted, deletedAtMs = m.long("deletedAtMs"), canDelete = m.bool("canDelete"),
        checkinEnabled = m.bool("checkinEnabled"),
        myCheckedIn = m.bool("myCheckedIn"),
        checkedInCount = m.int("checkedInCount", checkedInAttendees.size),
        checkedInAttendees = checkedInAttendees,
    )
}

private fun parseGroupJoinPolicy(raw: Any?): GroupJoinPolicy = when (raw) {
    is Map<*, *> -> GroupJoinPolicy(
        kind = raw.optStr("kind") ?: raw.optStr("type") ?: "steward_invite_only",
        maxDelegationDepth = raw.int("maxDelegationDepth", raw.int("max_delegation_depth", 2)),
    )
    is String -> GroupJoinPolicy(kind = raw.trim().ifBlank { "steward_invite_only" })
    else -> GroupJoinPolicy()
}

private fun parseGroupMemberMap(m: Map<*, *>): GroupMemberItem? {
    val rootId = m.optStr("rootId") ?: return null
    val handle = m.str("handle")
    return GroupMemberItem(
        rootId = rootId,
        displayName = m.optStr("displayName") ?: handle.ifBlank { rootId.take(8) },
        handle = handle,
        role = m.optStr("role") ?: "member",
        vouchedByRootId = m.str("vouchedByRootId"),
    )
}

fun parseGroupSummaryMap(m: Map<*, *>): GroupSummary? {
    val id = m.optStr("id") ?: m.optStr("groupId") ?: return null
    val members = m.list("members").mapNotNull { (it as? Map<*, *>)?.let(::parseGroupMemberMap) }
    return GroupSummary(
        id = id,
        title = m.optStr("title") ?: "Group",
        description = m.str("description"),
        founderRootId = m.str("founderRootId"),
        joinPolicy = parseGroupJoinPolicy(m["joinPolicy"]),
        chatEnabled = m.bool("chatEnabled", true),
        myRole = m.optStr("myRole") ?: "member",
        memberCount = m.int("memberCount", members.size),
        members = members,
        channelId = m.optStr("channelId"),
    )
}

private fun parseAirShareBearerHintMap(m: Map<*, *>): AirShareBearerHint? {
    val kind = m.optStr("kind") ?: m.optStr("type") ?: return null
    return AirShareBearerHint(
        kind = kind,
        addr = m.optStr("addr"),
        serviceIdHex = m.optStr("serviceIdHex") ?: m.optStr("service_id_hex"),
        peerToken = m.optStr("peerToken") ?: m.optStr("peer_token"),
        ssid = m.optStr("ssid"),
        passphrase = m.optStr("passphrase"),
        gatewayAddr = m.optStr("gatewayAddr") ?: m.optStr("gateway_addr"),
        psm = (m["psm"] as? Number)?.toInt(),
        bleId = (m["bleId"] as? Number)?.toLong() ?: (m["ble_id"] as? Number)?.toLong(),
    )
}

private fun parseAirShareReceiveWindowMap(m: Map<*, *>): AirShareReceiveWindow? {
    val sessionId = m.optStr("sessionId") ?: return null
    val qrUri = m.optStr("qrUri") ?: return null
    return AirShareReceiveWindow(
        active = m.bool("active", true),
        sessionId = sessionId,
        sasCode = m.str("sasCode"),
        qrUri = qrUri,
        expiresAtUnixS = m.long("expiresAtUnixS"),
        bearerHints = m.list("bearerHints").mapNotNull { (it as? Map<*, *>)?.let(::parseAirShareBearerHintMap) },
    )
}

private fun parseAirShareOfferItemMap(m: Map<*, *>): AirShareOfferItem? {
    val mime = m.optStr("mime") ?: "application/octet-stream"
    return AirShareOfferItem(
        cid = m.str("cid"),
        baoRoot = m.str("baoRoot"),
        mime = mime,
        byteLen = m.long("byteLen"),
        titleHint = m.str("titleHint"),
    )
}

fun parseAirSharePendingOfferMap(m: Map<*, *>): AirSharePendingOffer? {
    val transferId = m.optStr("transferId") ?: return null
    val items = m.list("items").mapNotNull { (it as? Map<*, *>)?.let(::parseAirShareOfferItemMap) }
    return AirSharePendingOffer(
        transferId = transferId,
        itemCount = m.int("itemCount", items.size),
        mimeTypes = m.strList("mimeTypes"),
        totalBytes = m.long("totalBytes"),
        sasCode = m.str("sasCode"),
        items = items,
        preferredBearers = m.list("preferredBearers").mapNotNull { (it as? Map<*, *>)?.let(::parseAirShareBearerHintMap) },
        expiresAtUnixS = m.long("expiresAtUnixS"),
    )
}

private fun parseAirShareTransferMap(m: Map<*, *>): AirShareTransferProgress? {
    val transferId = m.optStr("transferId") ?: return null
    return AirShareTransferProgress(
        transferId = transferId,
        direction = m.optStr("direction") ?: "inbound",
        sasCode = m.str("sasCode"),
        receivedChunks = m.int("receivedChunks"),
        totalChunks = m.int("totalChunks"),
        receivedBytes = m.long("receivedBytes"),
        totalBytes = m.long("totalBytes"),
        completed = m.bool("completed"),
    )
}

private fun parseAirShareNearbyReceiverMap(m: Map<*, *>): AirShareNearbyReceiver? {
    val qrUri = m.optStr("qrUri") ?: return null
    return AirShareNearbyReceiver(
        sessionId = m.str("sessionId"),
        sasCode = m.str("sasCode"),
        qrUri = qrUri,
        expiresAtUnixS = m.long("expiresAtUnixS"),
    )
}

private fun parseAirShareCompletedItemMap(m: Map<*, *>): AirShareCompletedItem? {
    val transferId = m.optStr("transferId") ?: return null
    val cid = m.optStr("cid") ?: return null
    return AirShareCompletedItem(
        transferId = transferId,
        cid = cid,
        titleHint = m.str("titleHint"),
        mime = m.optStr("mime") ?: "application/octet-stream",
        byteLen = m.long("byteLen"),
        sasCode = m.str("sasCode"),
        textPreview = (m["textPreview"] as? String)?.takeIf { it.isNotEmpty() },
    )
}

fun parseAirShareStateMap(m: Map<*, *>?): AirShareState {
    if (m == null) return AirShareState()
    val rw = m.map("receiveWindow")?.let(::parseAirShareReceiveWindowMap)
        ?: if (m.bool("active") && m.optStr("sessionId") != null) parseAirShareReceiveWindowMap(m) else null
    val pending = m.list("pendingOffers").mapNotNull { (it as? Map<*, *>)?.let(::parseAirSharePendingOfferMap) }
    val transfers = m.list("activeTransfers").mapNotNull { (it as? Map<*, *>)?.let(::parseAirShareTransferMap) }
    val nearby = m.list("nearbyReceivers").mapNotNull { (it as? Map<*, *>)?.let(::parseAirShareNearbyReceiverMap) }
    val completed = m.list("completedItems").mapNotNull { (it as? Map<*, *>)?.let(::parseAirShareCompletedItemMap) }
    return AirShareState(
        active = m.bool("active", rw != null),
        receiveWindow = rw,
        pendingOffers = pending,
        activeTransfers = transfers,
        nearbyReceivers = nearby,
        completedItems = completed,
    )
}

fun parseAirShareStatusJson(rawJson: String): AirShareState? {
    val root = PureJson.parseObject(rawJson) ?: return null
    if (root["ok"] as? Boolean == false) return null
    return parseAirShareStateMap(root)
}

private fun parseTribunalTranscriptEntryMap(m: Map<*, *>): TribunalTranscriptEntry {
    val rawKind = (m.optStr("kind") ?: m.optStr("entryKind") ?: "message").trim().lowercase()
    val kind = if (rawKind == "intentional_absence_stub") "withheld_stub" else rawKind
    val withheld = m.bool("hasWithheldMedia") ||
        m.bool("withheldMedia") ||
        m.optStr("mediaLabel")?.equals("withheld", ignoreCase = true) == true ||
        kind == "withheld_stub"
    return TribunalTranscriptEntry(
        entryId = m.optStr("entryId") ?: m.optStr("entityId") ?: m.str("id"),
        kind = kind,
        speakerLabel = m.optStr("speakerLabel") ?: m.optStr("authorLabel") ?: m.optStr("speaker") ?: m.optStr("role") ?: "Respondent",
        body = m.optStr("body") ?: m.str("text"),
        timestampLabel = m.optStr("timestampLabel") ?: m.optStr("relativeTime") ?: m.str("timestamp"),
        isTarget = m.bool("isTarget", m.bool("isReportedTarget", false)),
        hasWithheldMedia = withheld,
    )
}

private fun parseTribunalPriorItemMap(m: Map<*, *>): TribunalPriorIndictmentItem {
    val cat = m.str("category")
    return TribunalPriorIndictmentItem(
        caseId = m.str("caseId"),
        category = cat,
        categoryLabel = m.optStr("categoryLabel") ?: humanizeReportCategory(cat),
        reachTier = m.int("reachTier", m.int("sentenceTier", 0)).coerceIn(0, 3),
        summary = m.optStr("summary") ?: m.str("excerpt"),
    )
}

fun parseTribunalPriorSummaryAny(raw: Any?): TribunalPriorSummary? = when (raw) {
    is Map<*, *> -> {
        val items = ((raw["items"] as? List<*>) ?: (raw["indictments"] as? List<*>) ?: (raw["records"] as? List<*>))
            .orEmpty()
            .mapNotNull { (it as? Map<*, *>)?.let(::parseTribunalPriorItemMap) }
        val count = raw.int("confirmedCount", raw.int("priorCount", raw.int("count", raw.int("priorConfirmedViolations", items.size))))
        TribunalPriorSummary(
            confirmedCount = count.coerceAtLeast(0),
            categories = raw.strList("categories").map(::humanizeReportCategory),
            items = items,
            summaryText = raw.optStr("summaryText") ?: raw.optStr("summary"),
        )
    }
    is Number -> TribunalPriorSummary(confirmedCount = raw.toInt().coerceAtLeast(0))
    is String -> {
        val clean = raw.trim()
        if (clean.isEmpty()) null
        else TribunalPriorSummary(
            confirmedCount = clean.toIntOrNull()?.coerceAtLeast(0) ?: 0,
            summaryText = clean,
        )
    }
    else -> null
}

private fun parseTribunalDiscoveryNoticeMap(m: Map<*, *>): TribunalDiscoveryNotice? {
    val caseId = m.optStr("caseId") ?: m.optStr("id") ?: return null
    val category = m.optStr("category") ?: m.str("primaryCategory")
    val rawEntries = (m["entries"] as? List<*>) ?: (m["transcript"] as? List<*>) ?: (m["messages"] as? List<*>) ?: emptyList<Any?>()
    return TribunalDiscoveryNotice(
        caseId = caseId,
        category = category,
        categoryLabel = m.optStr("categoryLabel") ?: humanizeReportCategory(category),
        status = m.optStr("status") ?: "Under review",
        createdAtMs = m.long("createdAtMs", 0L),
        entries = rawEntries.mapNotNull { (it as? Map<*, *>)?.let(::parseTribunalTranscriptEntryMap) },
    )
}

private fun parseTribunalBallotMap(m: Map<*, *>): TribunalBallot? {
    val caseId = m.optStr("caseId") ?: m.optStr("id") ?: return null
    val category = m.optStr("category") ?: m.str("primaryCategory")
    val rawEntries = (m["entries"] as? List<*>) ?: (m["transcript"] as? List<*>) ?: (m["messages"] as? List<*>) ?: emptyList<Any?>()
    val phase1Locked = m.bool("phase1Locked", false)
    val myChoice = (m.optStr("myPhase1Choice") ?: m.optStr("phase1Choice") ?: m.optStr("choice"))?.lowercase()
    val phase2Submitted = m.bool("phase2Submitted", false)
    // Propensity-bias firewall: priorSummary is strictly hidden unless Phase 1 is locked with "indict".
    val priorSummary = if (phase1Locked && myChoice == "indict") {
        parseTribunalPriorSummaryAny(m["priorSummary"]) ?: TribunalPriorSummary(confirmedCount = 0)
    } else {
        null
    }
    return TribunalBallot(
        caseId = caseId,
        category = category,
        categoryLabel = m.optStr("categoryLabel") ?: humanizeReportCategory(category),
        status = m.optStr("status") ?: "pending",
        entries = rawEntries.mapNotNull { (it as? Map<*, *>)?.let(::parseTribunalTranscriptEntryMap) },
        phase1Locked = phase1Locked,
        myPhase1Choice = myChoice,
        phase2Submitted = phase2Submitted,
        myMinDurationHours = m.optLong("myMinDurationHours")?.toInt(),
        myMaxDurationHours = m.optLong("myMaxDurationHours")?.toInt(),
        myIsPermanent = m.bool("myIsPermanent", false),
        myReachTier = m.int("myReachTier", 0).coerceIn(0, 3),
        priorSummary = priorSummary,
    )
}

fun parseTribunalInboxJson(rawJson: String): TribunalInboxSnapshot? {
    val root = PureJson.parseObject(rawJson) ?: return null
    if (root["ok"] as? Boolean == false) return null
    val inbox = root.map("inbox") ?: root
    return TribunalInboxSnapshot(
        reviewOptedIn = inbox.bool("reviewOptedIn", root.bool("reviewOptedIn", false)),
        evaluatorStandingPct = inbox.int("evaluatorStandingPct", root.int("evaluatorStandingPct", 0)).coerceIn(0, 100),
        discoveryNotices = inbox.list("discoveryNotices").mapNotNull { (it as? Map<*, *>)?.let(::parseTribunalDiscoveryNoticeMap) },
        pendingBallots = inbox.list("pendingBallots").mapNotNull { (it as? Map<*, *>)?.let(::parseTribunalBallotMap) },
    )
}

data class ParsedTribunalVoteCommit(
    val ok: Boolean,
    val error: String? = null,
    val phase1Locked: Boolean = false,
    val phase2Submitted: Boolean = false,
    val priorSummary: TribunalPriorSummary? = null,
)

fun parseTribunalVoteCommitJson(rawJson: String, submittedChoice: String? = null): ParsedTribunalVoteCommit? {
    val root = PureJson.parseObject(rawJson) ?: return null
    val ok = (root["ok"] as? Boolean) ?: true
    if (!ok) {
        return ParsedTribunalVoteCommit(ok = false, error = root.optStr("error"))
    }
    val choice = (root.optStr("myPhase1Choice") ?: root.optStr("choice") ?: submittedChoice)?.lowercase()
    val phase1Locked = root.bool("phase1Locked", choice != null)
    val phase2Submitted = root.bool("phase2Submitted", (root["phase"] as? Number)?.toInt() == 2)
    val prior = if (phase1Locked && choice == "indict") {
        parseTribunalPriorSummaryAny(root["priorSummary"]) ?: TribunalPriorSummary(confirmedCount = 0)
    } else {
        null
    }
    return ParsedTribunalVoteCommit(
        ok = true,
        phase1Locked = phase1Locked,
        phase2Submitted = phase2Submitted,
        priorSummary = prior,
    )
}

fun parseInitialStateJson(rawJson: String): ParsedInitialState? {
    val root = PureJson.parseObject(rawJson) ?: return null
    val lpMap = root.map("localProfile")
    val localHandle = root.optStr("localHandle") ?: lpMap?.optStr("handle") ?: "@you"
    val localPeerId = root.optStr("localPeerId") ?: lpMap?.optStr("peerId").orEmpty()
    val localRootId = root.optStr("localRootId") ?: root.optStr("rootId") ?: lpMap?.optStr("rootId").orEmpty()
    val rootId = root.optStr("rootId") ?: localRootId
    val deviceId = root.str("deviceId")
    val deviceEpoch = root.long("deviceEpoch", 0L)
    val linkedDevices = root.list("linkedDevices").mapNotNull { (it as? Map<*, *>)?.let(::parseLinkedDeviceMap) }
    val parsedLp = lpMap?.let { lp ->
        val wall = ((lp["wallPosts"] as? List<*>) ?: (lp["wallNotes"] as? List<*>) ?: (lp["guestbook"] as? List<*>))
            ?.mapNotNull { (it as? Map<*, *>)?.let(::parseWallNoteMap) }.orEmpty()
        val lpPeerId = lp.optStr("peerId") ?: localPeerId
        val lpRootId = lp.optStr("rootId") ?: localRootId
        ParsedLocalProfile(
            peerId = lpPeerId,
            rootId = lpRootId,
            displayName = lp.optStr("displayName") ?: "You",
            handle = lp.optStr("handle") ?: localHandle,
            canonicalHandle = lp.optStr("canonicalHandle"),
            shortTag = lp.tagStr("shortTag"),
            bio = lp.str("bio").trim(),
            avatarDataUrl = lp.optStr("avatarDataUrl"),
            bannerDataUrl = lp.optStr("bannerDataUrl"),
            hasBackup = lp.bool("hasBackup"),
            backupRevision = lp.int("backupRevision"),
            wallPosts = wall,
            relayAddrs = lp.strList("relayAddrs"),
            avatarColorHex = parseAvatarColorHex(lp.optStr("avatarColorHex")),
        )
    }
    val peers = ArrayList<FriendProfile>()
    when (val rp = root["peers"]) {
        is List<*> -> rp.mapNotNullTo(peers) { (it as? Map<*, *>)?.let { m -> parseFriendProfileMap(m) } }
        is Map<*, *> -> rp.forEach { (k, v) -> (v as? Map<*, *>)?.let { parseFriendProfileMap(it, k as? String ?: "") }?.let(peers::add) }
    }
    for (item in root.list("followedAuthors")) {
        val fa = (item as? Map<*, *>)?.let { parseFriendProfileMap(it, defaultFriend = false) } ?: continue
        if (peers.none { it.id == fa.id }) peers.add(fa)
    }
    val feedRaw = (root["posts"] as? List<*>) ?: (root["feed"] as? List<*>) ?: emptyList<Any?>()
    return ParsedInitialState(
        localHandle = localHandle, localPeerId = localPeerId, localRootId = localRootId,
        rootId = rootId, deviceId = deviceId, deviceEpoch = deviceEpoch, linkedDevices = linkedDevices,
        localProfile = parsedLp,
        relayAddrs = root.strList("relayAddrs"), udpListenAddr = root.str("udpListenAddr"),
        meshClockOffsetMs = root.long("meshClockOffsetMs"), properTimeMs = root.long("properTimeMs"),
        hlcPhysicalMs = root.long("hlcPhysicalMs"), hlcLogical = root.int("hlcLogical"), peers = peers,
        mutedHandles = root.strList("mutedHandles"),
        mutedRootIds = root.strList("mutedRootIds"),
        blockedRootIds = root.strList("blockedRootIds"),
        blockedAccounts = root.list("blockedAccounts").mapNotNull { (it as? Map<*, *>)?.let(::parseBlockedAccountEntryMap) },
        reviewOptedIn = root.bool("reviewOptedIn", false),
        pendingReviewCount = root.int("pendingReviewCount", 0).coerceAtLeast(0),
        myReachRestrictionTier = root.int("myReachRestrictionTier", 0).coerceIn(0, 3),
        myRestrictionExpiresAtMs = root.long("myRestrictionExpiresAtMs", 0L),
        introductions = root.list("introductions").mapNotNull { (it as? Map<*, *>)?.let(::parseFriendIntroductionMap) },
        pendingFriendInvites = root.list("pendingFriendInvites").mapNotNull { (it as? Map<*, *>)?.let(::parsePendingFriendInviteMap) },
        pendingGroupInductions = root.list("pendingGroupInductions").mapNotNull { (it as? Map<*, *>)?.let(::parsePendingGroupInductionMap) },
        posts = feedRaw.mapNotNull { (it as? Map<*, *>)?.let(::parseFeedPostMap) },
        conversations = root.list("conversations").mapNotNull { (it as? Map<*, *>)?.let(::parseConversationMap) },
        archivedConversations = root.list("archivedConversations").mapNotNull { (it as? Map<*, *>)?.let(::parseConversationMap) },
        chatMessages = root.list("chatMessages").mapNotNull { (it as? Map<*, *>)?.let(::parseChatMessageMap) },
        gatherings = root.list("gatherings").mapIndexedNotNull { idx, it -> (it as? Map<*, *>)?.let { m -> parseGatheringMap(m, idx) } },
        privacySettings = parsePrivacySettingsMap(root.map("privacySettings")),
        emojiPreferences = parseEmojiPreferencesMap(root.map("emojiPreferences")),
        groups = root.list("groups").mapNotNull { (it as? Map<*, *>)?.let(::parseGroupSummaryMap) },
        localBoardOptedIn = root.bool("localBoardOptedIn", true),
        localDefaultPseudonymous = root.bool("localDefaultPseudonymous", true),
        airShare = parseAirShareStateMap(root.map("airshare")),
    )
}

fun parseThreadTreeJson(rawJson: String): ThreadTreeSnapshot? {
    val root = PureJson.parseObject(rawJson) ?: return null
    if (root["ok"] as? Boolean == false) return null
    val tree = root.map("thread") ?: root
    val focal = tree.map("focal")?.let(::parseFeedPostMap)
    val ancestors = tree.list("ancestors").mapNotNull { (it as? Map<*, *>)?.let(::parseFeedPostMap) }
    val replies = tree.list("replies").mapNotNull { item ->
        val node = item as? Map<*, *> ?: return@mapNotNull null
        val post = parseFeedPostMap(node.map("post") ?: node) ?: return@mapNotNull null
        ThreadReplyNode(post, node.int("depth", 1))
    }
    return ThreadTreeSnapshot(tree.optStr("focalPostId") ?: focal?.id.orEmpty(), tree.optStr("rootPostId") ?: focal?.rootPostId ?: focal?.id.orEmpty(), ancestors, focal, replies)
}

fun parseSearchSnapshotJson(rawJson: String): SearchSnapshot? {
    val root = PureJson.parseObject(rawJson) ?: return null
    if (root["ok"] as? Boolean == false) return null
    val friends = root.list("friends").mapNotNull { (it as? Map<*, *>)?.let { m -> parseFriendProfileMap(m) } }
    val posts = root.list("posts").mapNotNull { (it as? Map<*, *>)?.let(::parseFeedPostMap) }
    val events = ((root["events"] as? List<*>) ?: (root["gatherings"] as? List<*>) ?: emptyList<Any?>()).mapIndexedNotNull { idx, it -> (it as? Map<*, *>)?.let { m -> parseGatheringMap(m, idx) } }
    val msgs = ((root["messages"] as? List<*>) ?: (root["chatMessages"] as? List<*>) ?: emptyList<Any?>()).mapNotNull { (it as? Map<*, *>)?.let(::parseChatMessageMap) }
    val convs = root.list("conversations").mapNotNull { (it as? Map<*, *>)?.let(::parseConversationMap) }
    return SearchSnapshot(friends, posts, events, msgs, convs)
}

fun parseNotificationDispatchJson(rawJson: String): NotificationDispatchEvent? {
    val root = PureJson.parseObject(rawJson) ?: return null
    if (root.str("type") != "notification_dispatch") return null
    val key = root.optStr("dedupeKey") ?: return null
    return NotificationDispatchEvent(
        dedupeKey = key,
        category = root.optStr("category") ?: "social",
        title = root.str("title"),
        body = root.str("body"),
        conversationId = root.str("conversationId"),
        senderDisplayName = root.str("senderDisplayName"),
        postId = root.str("postId"),
        eventId = root.str("eventId"),
        targetPeerId = root.str("targetPeerId"),
        timestampMs = root.long("timestampMs"),
        localDisplayName = root.str("localDisplayName"),
    )
}

fun parseQrMatrixJson(rawJson: String): QrMatrixData? {
    val root = PureJson.parseObject(rawJson) ?: return null
    if (root["ok"] as? Boolean != true) return null
    val ver = root.int("version", -1).takeIf { it >= 0 } ?: return null
    val size = root.int("size", -1).takeIf { it > 0 } ?: return null
    val quietZone = root.int("quietZone", 4).coerceAtLeast(0)
    val mods = root.optStr("modules")?.takeIf { it.length == size * size } ?: return null
    return QrMatrixData(ver, size, mods, quietZone)
}

fun parsePairTicketJson(rawJson: String): ParsedPairTicket? {
    val root = PureJson.parseObject(rawJson) ?: return null
    if (root["ok"] as? Boolean == false) return null
    val uri = root.optStr("uri")?.trim() ?: return null
    val shareUrl = root.optStr("shareUrl")?.trim()?.takeIf { it.isNotEmpty() } ?: uri
    return ParsedPairTicket(uri = uri, shareUrl = shareUrl)
}

fun isApkUpdateVersionAllowed(candidateVersionCode: Long?, installedVersionCode: Long): Boolean = candidateVersionCode != null && candidateVersionCode > installedVersionCode

fun parseApkUpdateStatusJson(rawJson: String, installedVersionCode: Long = 1L): ApkUpdateUiState {
    val root = PureJson.parseObject(rawJson) ?: return ApkUpdateUiState(installedVersionCode)
    if (root["ok"] as? Boolean == false) return ApkUpdateUiState(installedVersionCode)
    val p = root.map("status") ?: root.map("apkUpdate") ?: root.map("update") ?: root
    val rCode = p.long("installedVersionCode").takeIf { it > 0L } ?: installedVersionCode
    val req = p.int("requiredBranches", p.int("requiredQuorumBranches", 4)).coerceAtLeast(1)
    val staged = p.map("stagedVerifiedApk")
    val cCode = (p["candidateVersionCode"] as? Number)?.toLong()
        ?: (staged?.get("versionCode") as? Number)?.toLong()
        ?: (p["versionCode"] as? Number)?.toLong()
    if (!isApkUpdateVersionAllowed(cCode, rCode)) return ApkUpdateUiState(rCode, requiredBranches = req)
    val ver = p.int("verifiedBranches", p.int("disjointBranchesCount")).coerceAtLeast(0)
    val ready = (p.bool("readyToInstall") || staged != null) && ver >= req
    val sum = p.optStr("statusSummary") ?: if (ready) "Update ready" else "Waiting for independent friend verification ($ver of $req confirmed) before downloading."
    return ApkUpdateUiState(rCode, cCode, ver, req, ready, statusSummary = sum)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Panic-Safe Swift C-FFI Wrapper & Thin Observable Presenter Store (`MyceliumStore`)

import CMyceliumAppleFFI
import Combine
import Foundation
import SwiftUI
import UniformTypeIdentifiers
import UserNotifications
#if canImport(UIKit)
import UIKit
#endif

// MARK: - Thin-Client Domain Models (JSON Contract)

public enum MyceliumNotificationSection: String, CaseIterable, Identifiable, Sendable {
    case messages = "Messages"
    case events = "Events"
    case social = "Social"
    case people = "People"
    public var id: String { rawValue }
}

public struct MyceliumNotificationCategorySpec: Identifiable, Equatable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let section: MyceliumNotificationSection
    public let supportsInlineReply: Bool

    public static let inlineReplyActionId = "MYCELIUM_INLINE_REPLY"

    public static let allCategories: [MyceliumNotificationCategorySpec] = [
        // Messages
        .init(id: "direct_message", title: "Direct messages", section: .messages, supportsInlineReply: true),
        .init(id: "group_message", title: "Group messages", section: .messages, supportsInlineReply: true),
        .init(id: "event_message", title: "Event chat", section: .messages, supportsInlineReply: true),
        .init(id: "chat_reaction", title: "Message reactions", section: .messages, supportsInlineReply: false),
        // Events
        .init(id: "event_invite", title: "Event invites", section: .events, supportsInlineReply: false),
        .init(id: "event_update", title: "Event updates", section: .events, supportsInlineReply: false),
        .init(id: "event_rsvp", title: "Event RSVPs", section: .events, supportsInlineReply: false),
        .init(id: "event_address_unlocked", title: "Event address unlocked", section: .events, supportsInlineReply: false),
        // Social
        .init(id: "post_reply", title: "Comments & replies", section: .social, supportsInlineReply: false),
        .init(id: "mention", title: "Mentions", section: .social, supportsInlineReply: false),
        .init(id: "wall_note", title: "Profile wall notes", section: .social, supportsInlineReply: false),
        .init(id: "post_reaction", title: "Post reactions", section: .social, supportsInlineReply: false),
        .init(id: "post_repost", title: "Reposts & quotes", section: .social, supportsInlineReply: false),
        // People
        .init(id: "friend_introduction", title: "Friend introductions", section: .people, supportsInlineReply: false),
        .init(id: "new_friend", title: "New friends", section: .people, supportsInlineReply: false),
        .init(id: "group_invite", title: "Group invites", section: .people, supportsInlineReply: false),
        .init(id: "airshare_offer", title: "AirShare offers", section: .people, supportsInlineReply: false),
        .init(id: "community_review", title: "Community review", section: .social, supportsInlineReply: false),
    ]

    public static func categories(in section: MyceliumNotificationSection) -> [MyceliumNotificationCategorySpec] {
        allCategories.filter { $0.section == section }
    }

    public static func defaultsKey(for categoryId: String) -> String {
        "mycelium.notif.cat.\(categoryId)"
    }
}

public enum MyceliumNavTab: String, CaseIterable, Identifiable {
    case home = "Home", messages = "Messages", friends = "Friends", events = "Events", profile = "Profile"
    public var id: String { rawValue }
}

public enum MyceliumFeedFilter: String, CaseIterable, Identifiable {
    case following = "Following", friends = "Friends", local = "Local"
    public var id: String { rawValue }
}

public enum MyceliumFriendsTopSection: String, CaseIterable, Identifiable {
    case friends = "Friends", groups = "Groups"
    public var id: String { rawValue }
}

public enum MyceliumFriendsSubcategory: String, CaseIterable, Identifiable {
    case all = "All", friends = "Friends", introductions = "Introductions", following = "Following"
    public var id: String { rawValue }
}

public enum MyceliumMessagesFilter: String, CaseIterable, Identifiable {
    case all = "All", dms = "DMs", groups = "Groups", events = "Events"
    public var id: String { rawValue }
}

// MARK: - Synthesized Codable Defaults (`@DecodableDefault`)

public protocol DecodableDefaultProvider {
    associatedtype Value: Decodable
    static var defaultValue: Value { get }
}

@propertyWrapper
public struct DecodableDefault<Provider: DecodableDefaultProvider> {
    public var wrappedValue: Provider.Value
    public init() { self.wrappedValue = Provider.defaultValue }
    public init(wrappedValue: Provider.Value) { self.wrappedValue = wrappedValue }
}

extension DecodableDefault: Decodable {
    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        wrappedValue = (try? c.decode(Provider.Value.self)) ?? Provider.defaultValue
    }
}
extension DecodableDefault: Encodable where Provider.Value: Encodable {
    public func encode(to encoder: Encoder) throws { var c = encoder.singleValueContainer(); try c.encode(wrappedValue) }
}
extension DecodableDefault: Equatable where Provider.Value: Equatable {}
extension DecodableDefault: Hashable where Provider.Value: Hashable {}
extension DecodableDefault: Sendable where Provider.Value: Sendable {}

@propertyWrapper
public struct DecodableNonEmptyOptional: Codable, Equatable, Hashable, Sendable {
    public var wrappedValue: String?
    public init() { self.wrappedValue = nil }
    public init(wrappedValue: String?) { self.wrappedValue = wrappedValue.flatMap { $0.isEmpty ? nil : $0 } }
    public init(from decoder: Decoder) throws {
        let raw = try? decoder.singleValueContainer().decode(String.self)
        self.wrappedValue = raw.flatMap { $0.isEmpty ? nil : $0 }
    }
    public func encode(to encoder: Encoder) throws { var c = encoder.singleValueContainer(); try c.encode(wrappedValue) }
}

public extension KeyedDecodingContainer {
    func decode<P: DecodableDefaultProvider>(_ type: DecodableDefault<P>.Type, forKey key: Key) throws -> DecodableDefault<P> {
        try decodeIfPresent(type, forKey: key) ?? DecodableDefault()
    }
    func decode(_ type: DecodableNonEmptyOptional.Type, forKey key: Key) throws -> DecodableNonEmptyOptional {
        (try? decodeIfPresent(type, forKey: key)) ?? DecodableNonEmptyOptional()
    }
}

public enum DecodableDefaults {
    public enum EmptyString: DecodableDefaultProvider { public static var defaultValue: String { "" } }
    public enum False: DecodableDefaultProvider { public static var defaultValue: Bool { false } }
    public enum True: DecodableDefaultProvider { public static var defaultValue: Bool { true } }
    public enum ZeroInt: DecodableDefaultProvider { public static var defaultValue: Int { 0 } }
    public enum ZeroInt64: DecodableDefaultProvider { public static var defaultValue: Int64 { 0 } }
    public enum ZeroUInt64: DecodableDefaultProvider { public static var defaultValue: UInt64 { 0 } }
    public enum EmptyArray<T: Decodable>: DecodableDefaultProvider { public static var defaultValue: [T] { [] } }
    public enum EmptyDict<K: Decodable & Hashable, V: Decodable>: DecodableDefaultProvider { public static var defaultValue: [K: V] { [:] } }
    public enum LossyNil<T: Decodable>: DecodableDefaultProvider { public static var defaultValue: T? { nil } }
    public enum BodySpanKind: DecodableDefaultProvider { public static var defaultValue: String { "text" } }
    public enum JustNow: DecodableDefaultProvider { public static var defaultValue: String { "Just now" } }
    public enum ConversationKind: DecodableDefaultProvider { public static var defaultValue: String { "dm" } }
    public enum EventStartsLabel: DecodableDefaultProvider { public static var defaultValue: String { "Upcoming" } }
    public enum RsvpDeadlineMode: DecodableDefaultProvider { public static var defaultValue: String { "none" } }
    public enum EmojiSex: DecodableDefaultProvider { public static var defaultValue: String { "neither" } }
    public enum SkinToneHand: DecodableDefaultProvider { public static var defaultValue: String { "🖐️" } }
    public enum QuickReactions: DecodableDefaultProvider { public static var defaultValue: [String] { MyceliumEmojiPreferences.defaultQuickReactions } }
    public enum RingCode: DecodableDefaultProvider { public static var defaultValue: String { MyceliumVisibilityRingSpec.friends.code } }
    public enum SmileIcon: DecodableDefaultProvider { public static var defaultValue: String { "😀" } }
    public enum GuestName: DecodableDefaultProvider { public static var defaultValue: String { "Guest" } }
    public enum PendingStatus: DecodableDefaultProvider { public static var defaultValue: String { "pending" } }
    public enum InvitedStatus: DecodableDefaultProvider { public static var defaultValue: String { "invited" } }
    public enum SentStatus: DecodableDefaultProvider { public static var defaultValue: String { "sent" } }
    public enum NormalMediaLabel: DecodableDefaultProvider { public static var defaultValue: String { "normal" } }
}

// MARK: - Canonical Rust DTOs (Synthesized `Codable` / `Decodable`)

public struct MyceliumUserProfile: Equatable, Decodable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyString> public var peerId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var rootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var displayName: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var handle: String
    @DecodableNonEmptyOptional public var canonicalHandle: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var shortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var bio: String
    @DecodableNonEmptyOptional public var shareUrl: String?
    @DecodableNonEmptyOptional public var avatarDataUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableNonEmptyOptional public var bannerDataUrl: String?
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumWallNote>> public var wallPosts: [MyceliumWallNote]
    @DecodableDefault<DecodableDefaults.EmptyArray<String>> public var relayAddrs: [String]
    public init() {}
}

public struct MyceliumBodySpan: Codable, Hashable, Identifiable, Sendable {
    @DecodableDefault<DecodableDefaults.BodySpanKind> public var kind: String // "text" | "mention"
    @DecodableDefault<DecodableDefaults.EmptyString> public var text: String
    @DecodableNonEmptyOptional public var targetPeerId: String?
    @DecodableNonEmptyOptional public var targetRootId: String?
    @DecodableNonEmptyOptional public var handle: String?
    @DecodableNonEmptyOptional public var displayName: String?
    public var id: String { "\(kind):\(text):\(targetPeerId ?? targetRootId ?? "")" }

    public init(kind: String, text: String, targetPeerId: String? = nil, targetRootId: String? = nil, handle: String? = nil, displayName: String? = nil) {
        self._kind = .init(wrappedValue: kind); self._text = .init(wrappedValue: text)
        self._targetPeerId = .init(wrappedValue: targetPeerId); self._targetRootId = .init(wrappedValue: targetRootId)
        self._handle = .init(wrappedValue: handle); self._displayName = .init(wrappedValue: displayName)
    }
}

public struct MyceliumMutualFriend: Identifiable, Equatable, Hashable, Decodable, Sendable {
    public var id: String { peerId.isEmpty ? handle : peerId }
    @DecodableDefault<DecodableDefaults.EmptyString> public var peerId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var handle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var displayName: String
    @DecodableNonEmptyOptional public var avatarDataUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?

    public init(peerId: String, handle: String, displayName: String, avatarDataUrl: String? = nil, avatarColorHex: String? = nil) {
        self._peerId = .init(wrappedValue: peerId); self._handle = .init(wrappedValue: handle)
        self._displayName = .init(wrappedValue: displayName.isEmpty ? handle : displayName)
        self._avatarDataUrl = .init(wrappedValue: avatarDataUrl); self._avatarColorHex = .init(wrappedValue: avatarColorHex)
    }
}

public struct MyceliumWallNote: Identifiable, Equatable, Decodable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyString> public var id: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var targetPeerId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var targetHandle: String
    @DecodableNonEmptyOptional public var targetDisplayName: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var authorName: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var authorHandle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var authorShortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var authorPeerId: String
    @DecodableNonEmptyOptional public var authorRootId: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var text: String
    @DecodableDefault<DecodableDefaults.JustNow> public var timestampLabel: String
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var createdAtUnixS: UInt64
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumBodySpan>> public var bodySpans: [MyceliumBodySpan]
    @DecodableNonEmptyOptional public var authorAvatarUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableNonEmptyOptional public var mediaDataUrl: String?
    @DecodableNonEmptyOptional public var mediaUri: String?
    @DecodableNonEmptyOptional public var mediaMime: String?
    @DecodableNonEmptyOptional public var mediaKind: String?
    @DecodableNonEmptyOptional public var mediaFilename: String?
    public var mediaSizeBytes: UInt64?
    @DecodableDefault<DecodableDefaults.False> public var animated: Bool
    @DecodableDefault<DecodableDefaults.EmptyDict<String, Int>> public var reactions: [String: Int]
    @DecodableDefault<DecodableDefaults.EmptyArray<String>> public var myReactions: [String]
    @DecodableDefault<DecodableDefaults.ZeroInt> public var likeCount: Int
    @DecodableDefault<DecodableDefaults.False> public var isLikedByMe: Bool
    @DecodableDefault<DecodableDefaults.True> public var canReact: Bool
    @DecodableDefault<DecodableDefaults.ZeroInt> public var replyCount: Int
    @DecodableDefault<DecodableDefaults.ZeroInt> public var repostCount: Int
    @DecodableDefault<DecodableDefaults.False> public var isRepostedByMe: Bool
    @DecodableDefault<DecodableDefaults.False> public var isEdited: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var editedAtMs: UInt64
    @DecodableDefault<DecodableDefaults.EmptyString> public var editedTimeLabel: String
    @DecodableDefault<DecodableDefaults.False> public var canEdit: Bool
    @DecodableDefault<DecodableDefaults.False> public var isDeleted: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var deletedAtMs: UInt64
    @DecodableDefault<DecodableDefaults.False> public var canDelete: Bool
    @DecodableDefault<DecodableDefaults.NormalMediaLabel> public var mediaLabel: String

    public var avatarDataUrl: String? { authorAvatarUrl }

    enum CodingKeys: String, CodingKey {
        case id, targetPeerId, targetHandle, targetDisplayName
        case authorName = "authorDisplayName", authorHandle, authorShortTag, authorPeerId, authorRootId
        case text = "body", timestampLabel = "timestamp", createdAtUnixS, bodySpans
        case authorAvatarUrl = "avatarDataUrl", avatarColorHex
        case mediaDataUrl, mediaUri, mediaMime, mediaKind, mediaFilename, mediaSizeBytes, animated
        case reactions, myReactions, likeCount, isLikedByMe, canReact, replyCount, repostCount, isRepostedByMe
        case isEdited, editedAtMs, editedTimeLabel, canEdit, isDeleted, deletedAtMs, canDelete, mediaLabel
    }

    public func toFeedPost() -> MyceliumFeedPost {
        MyceliumFeedPost(
            id: id, peerId: authorPeerId, handle: authorHandle, shortTag: authorShortTag, displayName: authorName,
            body: text, ring: MyceliumVisibilityRingSpec.friends.code, timestamp: timestampLabel, rootId: authorRootId ?? "",
            bodySpans: bodySpans, avatarDataUrl: authorAvatarUrl, avatarColorHex: avatarColorHex,
            mediaDataUrl: mediaDataUrl ?? mediaUri, mediaUri: mediaUri, mediaMime: mediaMime, mediaFilename: mediaFilename,
            mediaKind: mediaKind, mediaSizeBytes: mediaSizeBytes.flatMap { Int(exactly: $0) }, animated: animated,
            isFromMe: canEdit, isLikedByMe: isLikedByMe, isRepostedByMe: isRepostedByMe,
            isTopLevel: true, showInForYou: false, showInFollowing: false, showInFriends: true,
            isPureRepost: false, myReactions: myReactions, likeCount: likeCount, repostCount: repostCount, replyCount: replyCount,
            targetWallPeerId: targetPeerId.isEmpty ? nil : targetPeerId,
            targetWallHandle: targetHandle.isEmpty ? nil : targetHandle, targetWallDisplayName: targetDisplayName,
            isEdited: isEdited, editedAtMs: editedAtMs, editedTimeLabel: editedTimeLabel, canEdit: canEdit,
            isDeleted: isDeleted, deletedAtMs: deletedAtMs, canDelete: canDelete, mediaLabel: mediaLabel
        )
    }
}

public struct MyceliumFriend: Identifiable, Equatable, Decodable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyString> public var id: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var handle: String
    @DecodableNonEmptyOptional public var canonicalHandle: String?
    @DecodableNonEmptyOptional public var shareUrl: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var shortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var displayName: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var bio: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var rootId: String
    @DecodableNonEmptyOptional public var avatarDataUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableNonEmptyOptional public var bannerDataUrl: String?
    @DecodableNonEmptyOptional public var dmChannelId: String?
    @DecodableDefault<DecodableDefaults.False> public var isOnline: Bool
    @DecodableDefault<DecodableDefaults.True> public var isFollowing: Bool
    @DecodableDefault<DecodableDefaults.True> public var isFriend: Bool
    @DecodableDefault<DecodableDefaults.False> public var isBlocked: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var reblockAvailableAtMs: UInt64
    @DecodableDefault<DecodableDefaults.ZeroInt> public var restrictionTier: Int
    @DecodableDefault<DecodableDefaults.EmptyArray<String>> public var mutualFriends: [String]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumMutualFriend>> public var mutualFriendProfiles: [MyceliumMutualFriend]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumWallNote>> public var wallNotes: [MyceliumWallNote]
    @DecodableNonEmptyOptional public var introducedByPeerId: String?
    @DecodableNonEmptyOptional public var introducedByHandle: String?
    @DecodableNonEmptyOptional public var introducedByDisplayName: String?

    enum CodingKeys: String, CodingKey {
        case id = "peerId", handle, canonicalHandle, shareUrl, shortTag, displayName, bio, rootId
        case avatarDataUrl, avatarColorHex, bannerDataUrl, dmChannelId
        case isOnline, isFollowing, isFriend, isBlocked, reblockAvailableAtMs, restrictionTier
        case mutualFriends, mutualFriendProfiles, wallNotes
        case introducedByPeerId, introducedByHandle, introducedByDisplayName
    }

    public init(
        id: String, handle: String, canonicalHandle: String? = nil, shareUrl: String? = nil, shortTag: String = "", displayName: String,
        avatarDataUrl: String? = nil, avatarColorHex: String? = nil, dmChannelId: String? = nil,
        isOnline: Bool = false, isFollowing: Bool = true, isFriend: Bool = true,
        isBlocked: Bool = false, reblockAvailableAtMs: UInt64 = 0, restrictionTier: Int = 0,
        rootId: String = "", mutualFriendProfiles: [MyceliumMutualFriend] = [],
        introducedByPeerId: String? = nil, introducedByHandle: String? = nil, introducedByDisplayName: String? = nil
    ) {
        self._id = .init(wrappedValue: id); self._handle = .init(wrappedValue: handle)
        self._canonicalHandle = .init(wrappedValue: canonicalHandle); self._shareUrl = .init(wrappedValue: shareUrl)
        self._shortTag = .init(wrappedValue: shortTag); self._displayName = .init(wrappedValue: displayName)
        self._bio = .init(); self._rootId = .init(wrappedValue: rootId)
        self._avatarDataUrl = .init(wrappedValue: avatarDataUrl); self._avatarColorHex = .init(wrappedValue: avatarColorHex)
        self._bannerDataUrl = .init(); self._dmChannelId = .init(wrappedValue: dmChannelId)
        self._isOnline = .init(wrappedValue: isOnline); self._isFollowing = .init(wrappedValue: isFollowing)
        self._isFriend = .init(wrappedValue: isFriend); self._isBlocked = .init(wrappedValue: isBlocked)
        self._reblockAvailableAtMs = .init(wrappedValue: reblockAvailableAtMs)
        self._restrictionTier = .init(wrappedValue: restrictionTier)
        self._mutualFriends = .init()
        self._mutualFriendProfiles = .init(wrappedValue: mutualFriendProfiles); self._wallNotes = .init()
        self._introducedByPeerId = .init(wrappedValue: introducedByPeerId)
        self._introducedByHandle = .init(wrappedValue: introducedByHandle)
        self._introducedByDisplayName = .init(wrappedValue: introducedByDisplayName)
    }
}

public struct MyceliumFriendIntroduction: Identifiable, Equatable, Decodable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyString> public var id: String
    @DecodableDefault<DecodableDefaults.PendingStatus> public var status: String // "pending" | "accepted" | "rejected"
    @DecodableDefault<DecodableDefaults.False> public var isIntroducer: Bool
    @DecodableDefault<DecodableDefaults.EmptyString> public var introducerHandle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var introducerRootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var introducerShortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var introducerDisplayName: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var otherPeerId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var otherRootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var otherHandle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var otherShortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var otherDisplayName: String
    @DecodableNonEmptyOptional public var otherAvatarDataUrl: String?
    @DecodableNonEmptyOptional public var otherAvatarColorHex: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var note: String
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var createdAtMs: UInt64
    @DecodableDefault<DecodableDefaults.False> public var canAccept: Bool
    @DecodableDefault<DecodableDefaults.False> public var canReject: Bool
    public var isPending: Bool { status == "pending" }
}

public struct PendingFriendInviteItem: Identifiable, Equatable, Decodable, Sendable {
    public var id: String { !rootId.isEmpty ? rootId : peerId }
    @DecodableDefault<DecodableDefaults.EmptyString> public var rootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var peerId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var shortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var handle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var displayName: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var initials: String
    @DecodableNonEmptyOptional public var avatarDataUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var direction: String
    @DecodableDefault<DecodableDefaults.False> public var isInbound: Bool
    @DecodableDefault<DecodableDefaults.False> public var isOutbound: Bool
    @DecodableDefault<DecodableDefaults.False> public var canAccept: Bool
    @DecodableDefault<DecodableDefaults.True> public var canDecline: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var createdAtMs: UInt64
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var createdUnixS: UInt64

    public var resolvedName: String {
        let dn = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        if !dn.isEmpty { return dn }
        let h = handle.trimmingCharacters(in: .whitespacesAndNewlines)
        return h.isEmpty ? "Friend" : h
    }
}

public struct MyceliumBackupExportResult: Equatable, Sendable {
    public let filename: String
    public let data: Data
}

public struct MyceliumBackupDocument: FileDocument {
    public static var readableContentTypes: [UTType] { [.data] }
    public static var writableContentTypes: [UTType] { [.data] }

    public var data: Data

    public init(data: Data = Data()) {
        self.data = data
    }

    public init(configuration: ReadConfiguration) throws {
        self.data = configuration.file.regularFileContents ?? Data()
    }

    public func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

public struct EventCheckinQrPayload: Equatable, Sendable {
    public let eventId: String
    public let title: String
    public let uri: String
    public let qrMatrix: QrMatrixPayload?
}

public struct MyceliumQuotedPostPreview: Identifiable, Equatable, Decodable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyString> public var id: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var peerId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var rootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var handle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var shortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var displayName: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var body: String
    @DecodableDefault<DecodableDefaults.JustNow> public var timestamp: String
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumBodySpan>> public var bodySpans: [MyceliumBodySpan]
    @DecodableNonEmptyOptional public var avatarDataUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableNonEmptyOptional public var mediaDataUrl: String?
    @DecodableNonEmptyOptional public var mediaMime: String?
    @DecodableNonEmptyOptional public var mediaFilename: String?
    @DecodableNonEmptyOptional public var mediaKind: String?
    public var mediaSizeBytes: Int?
    public var animated: Bool?
    @DecodableDefault<DecodableDefaults.NormalMediaLabel> public var mediaLabel: String

    public init(
        id: String, peerId: String, rootId: String = "", handle: String, shortTag: String = "",
        displayName: String, body: String, timestamp: String, bodySpans: [MyceliumBodySpan] = [],
        avatarDataUrl: String?, avatarColorHex: String? = nil, mediaDataUrl: String?, mediaMime: String? = nil,
        mediaFilename: String? = nil, mediaKind: String? = nil, mediaSizeBytes: Int? = nil, animated: Bool? = nil,
        mediaLabel: String = "normal"
    ) {
        self._id = .init(wrappedValue: id); self._peerId = .init(wrappedValue: peerId); self._rootId = .init(wrappedValue: rootId)
        self._handle = .init(wrappedValue: handle); self._shortTag = .init(wrappedValue: shortTag)
        self._displayName = .init(wrappedValue: displayName); self._body = .init(wrappedValue: body)
        self._timestamp = .init(wrappedValue: timestamp); self._bodySpans = .init(wrappedValue: bodySpans)
        self._avatarDataUrl = .init(wrappedValue: avatarDataUrl); self._avatarColorHex = .init(wrappedValue: avatarColorHex)
        self._mediaDataUrl = .init(wrappedValue: mediaDataUrl); self._mediaMime = .init(wrappedValue: mediaMime)
        self._mediaFilename = .init(wrappedValue: mediaFilename); self._mediaKind = .init(wrappedValue: mediaKind)
        self.mediaSizeBytes = mediaSizeBytes; self.animated = animated
        self._mediaLabel = .init(wrappedValue: mediaLabel)
    }
}

public struct MyceliumContextNote: Identifiable, Equatable, Hashable, Codable, Sendable {
    public var id: String { noteId }
    public var noteId: String
    public var postId: String
    public var body: String
    public var sourceUrl: String
    public var timestamp: String
    public var createdAtMs: UInt64
    public var isBridged: Bool
    public var myRating: String?
    public var helpfulCount: Int
    public var somewhatCount: Int
    public var notHelpfulCount: Int
    public var ratingCount: Int
    public var canRate: Bool

    enum CodingKeys: String, CodingKey {
        case noteId, id, postId, body, text, sourceUrl, timestamp, createdAtMs
        case isBridged, bridged, myRating, helpfulCount, somewhatCount, notHelpfulCount, ratingCount, canRate
    }

    public init(
        noteId: String,
        postId: String = "",
        body: String,
        sourceUrl: String = "",
        timestamp: String = "",
        createdAtMs: UInt64 = 0,
        isBridged: Bool = false,
        myRating: String? = nil,
        helpfulCount: Int = 0,
        somewhatCount: Int = 0,
        notHelpfulCount: Int = 0,
        ratingCount: Int = 0,
        canRate: Bool = true
    ) {
        self.noteId = noteId
        self.postId = postId
        self.body = body
        self.sourceUrl = sourceUrl
        self.timestamp = timestamp
        self.createdAtMs = createdAtMs
        self.isBridged = isBridged
        self.myRating = myRating
        self.helpfulCount = helpfulCount
        self.somewhatCount = somewhatCount
        self.notHelpfulCount = notHelpfulCount
        self.ratingCount = ratingCount
        self.canRate = canRate
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let rawNoteId = (try? c.decodeIfPresent(String.self, forKey: .noteId)) ?? ""
        let rawId = (try? c.decodeIfPresent(String.self, forKey: .id)) ?? ""
        self.noteId = !rawNoteId.isEmpty ? rawNoteId : rawId
        self.postId = (try? c.decodeIfPresent(String.self, forKey: .postId)) ?? ""
        let rawBody = (try? c.decodeIfPresent(String.self, forKey: .body)) ?? ""
        let rawText = (try? c.decodeIfPresent(String.self, forKey: .text)) ?? ""
        self.body = !rawBody.isEmpty ? rawBody : rawText
        self.sourceUrl = (try? c.decodeIfPresent(String.self, forKey: .sourceUrl)) ?? ""
        self.timestamp = (try? c.decodeIfPresent(String.self, forKey: .timestamp)) ?? ""
        self.createdAtMs = (try? c.decodeIfPresent(UInt64.self, forKey: .createdAtMs)) ?? 0
        self.isBridged = (try? c.decodeIfPresent(Bool.self, forKey: .isBridged))
            ?? (try? c.decodeIfPresent(Bool.self, forKey: .bridged))
            ?? false
        let rawRating = (try? c.decodeIfPresent(String.self, forKey: .myRating))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.myRating = rawRating.isEmpty ? nil : rawRating
        self.helpfulCount = (try? c.decodeIfPresent(Int.self, forKey: .helpfulCount)) ?? 0
        self.somewhatCount = (try? c.decodeIfPresent(Int.self, forKey: .somewhatCount)) ?? 0
        self.notHelpfulCount = (try? c.decodeIfPresent(Int.self, forKey: .notHelpfulCount)) ?? 0
        let total = (try? c.decodeIfPresent(Int.self, forKey: .ratingCount)) ?? 0
        self.ratingCount = max(total, self.helpfulCount + self.somewhatCount + self.notHelpfulCount)
        self.canRate = (try? c.decodeIfPresent(Bool.self, forKey: .canRate)) ?? true
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(noteId, forKey: .noteId)
        try c.encode(postId, forKey: .postId)
        try c.encode(body, forKey: .body)
        try c.encode(sourceUrl, forKey: .sourceUrl)
        try c.encode(timestamp, forKey: .timestamp)
        try c.encode(createdAtMs, forKey: .createdAtMs)
        try c.encode(isBridged, forKey: .isBridged)
        try c.encodeIfPresent(myRating, forKey: .myRating)
        try c.encode(helpfulCount, forKey: .helpfulCount)
        try c.encode(somewhatCount, forKey: .somewhatCount)
        try c.encode(notHelpfulCount, forKey: .notHelpfulCount)
        try c.encode(ratingCount, forKey: .ratingCount)
        try c.encode(canRate, forKey: .canRate)
    }
}

public struct MyceliumFeedPost: Identifiable, Equatable, Decodable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyString> public var id: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var peerId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var handle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var shortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var displayName: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var body: String
    @DecodableDefault<DecodableDefaults.RingCode> public var ring: String
    @DecodableDefault<DecodableDefaults.JustNow> public var timestamp: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var rootId: String
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumBodySpan>> public var bodySpans: [MyceliumBodySpan]
    @DecodableNonEmptyOptional public var avatarDataUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableNonEmptyOptional public var mediaDataUrl: String?
    @DecodableNonEmptyOptional public var mediaUri: String?
    @DecodableNonEmptyOptional public var mediaMime: String?
    @DecodableNonEmptyOptional public var mediaFilename: String?
    @DecodableNonEmptyOptional public var mediaKind: String?
    public var mediaSizeBytes: Int?
    @DecodableDefault<DecodableDefaults.False> public var isAuthorOnline: Bool
    @DecodableDefault<DecodableDefaults.False> public var animated: Bool
    @DecodableDefault<DecodableDefaults.False> public var isFromMe: Bool
    @DecodableDefault<DecodableDefaults.False> public var isLikedByMe: Bool
    @DecodableDefault<DecodableDefaults.False> public var isRepostedByMe: Bool
    @DecodableDefault<DecodableDefaults.True> public var isTopLevel: Bool
    @DecodableDefault<DecodableDefaults.True> public var showInForYou: Bool
    @DecodableDefault<DecodableDefaults.True> public var showInFollowing: Bool
    @DecodableDefault<DecodableDefaults.True> public var showInFriends: Bool
    @DecodableDefault<DecodableDefaults.False> public var isPureRepost: Bool
    @DecodableNonEmptyOptional public var groupId: String?
    @DecodableNonEmptyOptional public var groupTitle: String?
    @DecodableDefault<DecodableDefaults.False> public var isLocal: Bool
    @DecodableDefault<DecodableDefaults.False> public var isPseudonymous: Bool
    @DecodableNonEmptyOptional public var pseudonymPrincipalId: String?
    @DecodableNonEmptyOptional public var authorName: String?
    @DecodableDefault<DecodableDefaults.EmptyArray<String>> public var myReactions: [String]
    @DecodableDefault<DecodableDefaults.ZeroInt> public var likeCount: Int
    @DecodableDefault<DecodableDefaults.ZeroInt> public var repostCount: Int
    @DecodableDefault<DecodableDefaults.ZeroInt> public var replyCount: Int
    @DecodableNonEmptyOptional public var parentPostId: String?
    @DecodableNonEmptyOptional public var rootPostId: String?
    @DecodableNonEmptyOptional public var repostOfId: String?
    @DecodableNonEmptyOptional public var repostedByPeerId: String?
    @DecodableNonEmptyOptional public var repostedByHandle: String?
    @DecodableNonEmptyOptional public var repostedByDisplayName: String?
    public var quotedPost: MyceliumQuotedPostPreview?
    @DecodableNonEmptyOptional public var targetWallPeerId: String?
    @DecodableNonEmptyOptional public var targetWallHandle: String?
    @DecodableNonEmptyOptional public var targetWallDisplayName: String?
    @DecodableNonEmptyOptional public var mutualBanner: String?
    @DecodableDefault<DecodableDefaults.False> public var isEdited: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var editedAtMs: UInt64
    @DecodableDefault<DecodableDefaults.EmptyString> public var editedTimeLabel: String
    @DecodableDefault<DecodableDefaults.False> public var canEdit: Bool
    @DecodableDefault<DecodableDefaults.False> public var isDeleted: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var deletedAtMs: UInt64
    @DecodableDefault<DecodableDefaults.False> public var canDelete: Bool
    @DecodableDefault<DecodableDefaults.NormalMediaLabel> public var mediaLabel: String
    @DecodableNonEmptyOptional public var canonicalHandle: String?
    @DecodableNonEmptyOptional public var shareUrl: String?
    @DecodableDefault<DecodableDefaults.False> public var canAuthorContextNote: Bool
    public var contextNote: MyceliumContextNote?
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumContextNote>> public var proposedContextNotes: [MyceliumContextNote]

    enum CodingKeys: String, CodingKey {
        case id, peerId, handle, canonicalHandle, shareUrl, shortTag, displayName, authorName, body, ring, timestamp, rootId, bodySpans
        case avatarDataUrl, avatarColorHex, mediaDataUrl, mediaUri, mediaMime, mediaFilename, mediaKind, mediaSizeBytes
        case isAuthorOnline, animated, isFromMe, isLikedByMe, isRepostedByMe
        case isTopLevel, showInForYou, showInFollowing, showInFriends, isPureRepost
        case groupId, groupTitle, isLocal, isPseudonymous, pseudonymPrincipalId
        case myReactions, likeCount, repostCount, replyCount
        case parentPostId, rootPostId, repostOfId, repostedByPeerId, repostedByHandle, repostedByDisplayName
        case quotedPost, targetWallPeerId, targetWallHandle, targetWallDisplayName, mutualBanner = "foafBanner"
        case isEdited, editedAtMs, editedTimeLabel, canEdit, isDeleted, deletedAtMs, canDelete
        case mediaLabel, canAuthorContextNote, contextNote, proposedContextNotes
    }

    public init(
        id: String, peerId: String, handle: String, canonicalHandle: String? = nil, shareUrl: String? = nil, shortTag: String = "", displayName: String, authorName: String? = nil, body: String,
        ring: String = MyceliumVisibilityRingSpec.friends.code, timestamp: String = "Just now", rootId: String = "",
        bodySpans: [MyceliumBodySpan] = [], avatarDataUrl: String? = nil, avatarColorHex: String? = nil,
        mediaDataUrl: String? = nil, mediaUri: String? = nil, mediaMime: String? = nil, mediaFilename: String? = nil,
        mediaKind: String? = nil, mediaSizeBytes: Int? = nil, isAuthorOnline: Bool = false, animated: Bool = false,
        isFromMe: Bool = false, isLikedByMe: Bool = false, isRepostedByMe: Bool = false, isTopLevel: Bool = true,
        showInForYou: Bool = true, showInFollowing: Bool = true, showInFriends: Bool = true,
        groupId: String? = nil, groupTitle: String? = nil, isLocal: Bool = false, isPseudonymous: Bool = false, pseudonymPrincipalId: String? = nil,
        isPureRepost: Bool = false, myReactions: [String] = [], likeCount: Int = 0, repostCount: Int = 0, replyCount: Int = 0,
        parentPostId: String? = nil, rootPostId: String? = nil, repostOfId: String? = nil, repostedByPeerId: String? = nil,
        repostedByHandle: String? = nil, repostedByDisplayName: String? = nil, quotedPost: MyceliumQuotedPostPreview? = nil,
        targetWallPeerId: String? = nil, targetWallHandle: String? = nil, targetWallDisplayName: String? = nil,
        mutualBanner: String? = nil, isEdited: Bool = false, editedAtMs: UInt64 = 0, editedTimeLabel: String = "",
        canEdit: Bool = false, isDeleted: Bool = false, deletedAtMs: UInt64 = 0, canDelete: Bool = false,
        mediaLabel: String = "normal", canAuthorContextNote: Bool = false,
        contextNote: MyceliumContextNote? = nil, proposedContextNotes: [MyceliumContextNote] = []
    ) {
        self._id = .init(wrappedValue: id); self._peerId = .init(wrappedValue: peerId); self._handle = .init(wrappedValue: handle)
        self._canonicalHandle = .init(wrappedValue: canonicalHandle); self._shareUrl = .init(wrappedValue: shareUrl)
        self._shortTag = .init(wrappedValue: shortTag); self._displayName = .init(wrappedValue: displayName)
        self._authorName = .init(wrappedValue: authorName)
        self._body = .init(wrappedValue: body); self._ring = .init(wrappedValue: MyceliumVisibilityRingSpec.fromCode(ring).code)
        self._timestamp = .init(wrappedValue: timestamp); self._rootId = .init(wrappedValue: rootId)
        self._bodySpans = .init(wrappedValue: bodySpans); self._avatarDataUrl = .init(wrappedValue: avatarDataUrl)
        self._avatarColorHex = .init(wrappedValue: avatarColorHex); self._mediaDataUrl = .init(wrappedValue: mediaDataUrl)
        self._mediaUri = .init(wrappedValue: mediaUri); self._mediaMime = .init(wrappedValue: mediaMime)
        self._mediaFilename = .init(wrappedValue: mediaFilename); self._mediaKind = .init(wrappedValue: mediaKind)
        self.mediaSizeBytes = mediaSizeBytes; self._isAuthorOnline = .init(wrappedValue: isAuthorOnline)
        self._animated = .init(wrappedValue: animated); self._isFromMe = .init(wrappedValue: isFromMe)
        self._isLikedByMe = .init(wrappedValue: isLikedByMe); self._isRepostedByMe = .init(wrappedValue: isRepostedByMe)
        self._isTopLevel = .init(wrappedValue: isTopLevel); self._showInForYou = .init(wrappedValue: showInForYou)
        self._showInFollowing = .init(wrappedValue: showInFollowing); self._showInFriends = .init(wrappedValue: showInFriends)
        self._groupId = .init(wrappedValue: groupId); self._groupTitle = .init(wrappedValue: groupTitle)
        self._isLocal = .init(wrappedValue: isLocal); self._isPseudonymous = .init(wrappedValue: isPseudonymous)
        self._pseudonymPrincipalId = .init(wrappedValue: pseudonymPrincipalId); self._isPureRepost = .init(wrappedValue: isPureRepost)
        self._myReactions = .init(wrappedValue: myReactions); self._likeCount = .init(wrappedValue: likeCount)
        self._repostCount = .init(wrappedValue: repostCount); self._replyCount = .init(wrappedValue: replyCount)
        self._parentPostId = .init(wrappedValue: parentPostId); self._rootPostId = .init(wrappedValue: rootPostId)
        self._repostOfId = .init(wrappedValue: repostOfId); self._repostedByPeerId = .init(wrappedValue: repostedByPeerId)
        self._repostedByHandle = .init(wrappedValue: repostedByHandle); self._repostedByDisplayName = .init(wrappedValue: repostedByDisplayName)
        self.quotedPost = quotedPost; self._targetWallPeerId = .init(wrappedValue: targetWallPeerId)
        self._targetWallHandle = .init(wrappedValue: targetWallHandle); self._targetWallDisplayName = .init(wrappedValue: targetWallDisplayName)
        self._mutualBanner = .init(wrappedValue: mutualBanner); self._isEdited = .init(wrappedValue: isEdited)
        self._editedAtMs = .init(wrappedValue: editedAtMs); self._editedTimeLabel = .init(wrappedValue: editedTimeLabel)
        self._canEdit = .init(wrappedValue: canEdit); self._isDeleted = .init(wrappedValue: isDeleted)
        self._deletedAtMs = .init(wrappedValue: deletedAtMs); self._canDelete = .init(wrappedValue: canDelete)
        self._mediaLabel = .init(wrappedValue: mediaLabel); self._canAuthorContextNote = .init(wrappedValue: canAuthorContextNote)
        self.contextNote = contextNote; self._proposedContextNotes = .init(wrappedValue: proposedContextNotes)
    }

    public var canonicalPostId: String { (isPureRepost ? repostOfId : nil) ?? id }

    public var resolvedAuthorName: String {
        let trimmed = (authorName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        let disp = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        return disp.isEmpty ? handle : disp
    }

    public func matches(filter: MyceliumFeedFilter, localBoardOptedIn: Bool = true) -> Bool {
        guard isTopLevel else { return false }
        switch filter {
        case .following: return !isLocal && showInFollowing
        case .friends: return !isLocal && showInFriends
        case .local: return localBoardOptedIn && isLocal
        }
    }

    public func toQuotedPreview() -> MyceliumQuotedPostPreview {
        MyceliumQuotedPostPreview(
            id: id, peerId: peerId, rootId: rootId, handle: handle, shortTag: shortTag, displayName: displayName, body: body, timestamp: timestamp,
            bodySpans: bodySpans, avatarDataUrl: avatarDataUrl, avatarColorHex: avatarColorHex, mediaDataUrl: mediaDataUrl, mediaMime: mediaMime,
            mediaFilename: mediaFilename, mediaKind: mediaKind, mediaSizeBytes: mediaSizeBytes, animated: animated, mediaLabel: mediaLabel
        )
    }
}

public struct MyceliumThreadReplyNode: Identifiable, Equatable, Decodable, Sendable {
    public var id: String { post.id }
    public var post: MyceliumFeedPost
    public let depth: Int
}

public struct MyceliumPostThread: Equatable, Decodable, Sendable {
    public let focalPostId: String, rootPostId: String
    public var ancestors: [MyceliumFeedPost], focal: MyceliumFeedPost, replies: [MyceliumThreadReplyNode]
}

public struct MyceliumConversationParticipant: Identifiable, Equatable, Decodable, Sendable {
    public var id: String { peerId.isEmpty ? handle : peerId }
    @DecodableDefault<DecodableDefaults.EmptyString> public var peerId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var rootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var handle: String
    @DecodableNonEmptyOptional public var canonicalHandle: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var shortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var displayName: String
    @DecodableNonEmptyOptional public var avatarDataUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableDefault<DecodableDefaults.False> public var isOnline: Bool
    @DecodableDefault<DecodableDefaults.False> public var isMe: Bool

    public init(
        peerId: String = "", rootId: String = "", handle: String, canonicalHandle: String? = nil, shortTag: String = "", displayName: String = "",
        avatarDataUrl: String? = nil, avatarColorHex: String? = nil, isOnline: Bool = false, isMe: Bool = false
    ) {
        self._peerId = .init(wrappedValue: peerId); self._rootId = .init(wrappedValue: rootId)
        self._handle = .init(wrappedValue: handle); self._canonicalHandle = .init(wrappedValue: canonicalHandle)
        self._shortTag = .init(wrappedValue: shortTag)
        self._displayName = .init(wrappedValue: displayName.isEmpty ? (handle.isEmpty ? peerId : handle) : displayName)
        self._avatarDataUrl = .init(wrappedValue: avatarDataUrl); self._avatarColorHex = .init(wrappedValue: avatarColorHex)
        self._isOnline = .init(wrappedValue: isOnline); self._isMe = .init(wrappedValue: isMe)
    }
}

public struct MyceliumConversation: Identifiable, Equatable, Decodable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyString> public var id: String
    @DecodableDefault<DecodableDefaults.ConversationKind> public var kind: String
    @DecodableDefault<DecodableDefaults.ConversationKind> public var channelKind: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var title: String
    @DecodableNonEmptyOptional public var subtitle: String?
    @DecodableNonEmptyOptional public var avatarDataUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableDefault<DecodableDefaults.False> public var isOnline: Bool
    @DecodableNonEmptyOptional public var partnerPeerId: String?
    @DecodableNonEmptyOptional public var partnerRootId: String?
    @DecodableNonEmptyOptional public var partnerHandle: String?
    @DecodableNonEmptyOptional public var partnerCanonicalHandle: String?
    @DecodableNonEmptyOptional public var canonicalHandle: String?
    @DecodableNonEmptyOptional public var partnerShortTag: String?
    @DecodableNonEmptyOptional public var eventId: String?
    @DecodableNonEmptyOptional public var groupId: String?
    @DecodableDefault<DecodableDefaults.EmptyArray<String>> public var participantHandles: [String]
    @DecodableDefault<DecodableDefaults.EmptyArray<String>> public var participantPeerIds: [String]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumConversationParticipant>> public var participants: [MyceliumConversationParticipant]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumConversationParticipant>> public var goingAttendees: [MyceliumConversationParticipant]
    @DecodableDefault<DecodableDefaults.False> public var isPinned: Bool
    public var pinnedUnixS: UInt64?
    @DecodableDefault<DecodableDefaults.False> public var isArchived: Bool
    public var archivedUnixS: UInt64?
    @DecodableDefault<DecodableDefaults.EmptyString> public var lastMessagePreview: String
    @DecodableNonEmptyOptional public var lastSenderHandle: String?
    @DecodableNonEmptyOptional public var lastSenderDisplayName: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var relativeTime: String
    @DecodableDefault<DecodableDefaults.ZeroInt> public var unreadCount: Int
    @DecodableDefault<DecodableDefaults.ZeroInt> public var partnerRestrictionTier: Int

    public var resolvedLastSenderName: String? {
        if let dn = lastSenderDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines), !dn.isEmpty {
            return dn
        }
        if let h = lastSenderHandle?.trimmingCharacters(in: .whitespacesAndNewlines), !h.isEmpty {
            return h
        }
        return nil
    }

    public var resolvedChannelKind: String {
        let ck = channelKind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !ck.isEmpty { return ck }
        let k = kind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return k.isEmpty ? "dm" : k
    }

    public init(
        id: String, kind: String = "dm", channelKind: String? = nil, title: String, avatarDataUrl: String? = nil, avatarColorHex: String? = nil,
        isOnline: Bool = false, partnerPeerId: String? = nil, partnerRootId: String? = nil, partnerHandle: String? = nil,
        partnerCanonicalHandle: String? = nil, canonicalHandle: String? = nil,
        partnerShortTag: String? = nil, partnerRestrictionTier: Int = 0, unreadCount: Int = 0, eventId: String? = nil, groupId: String? = nil,
        participantHandles: [String] = [], participantPeerIds: [String] = [], participants: [MyceliumConversationParticipant] = [],
        goingAttendees: [MyceliumConversationParticipant] = [], isPinned: Bool = false, pinnedUnixS: UInt64? = nil,
        isArchived: Bool = false, archivedUnixS: UInt64? = nil, lastMessagePreview: String = "",
        lastSenderHandle: String? = nil, lastSenderDisplayName: String? = nil, relativeTime: String = ""
    ) {
        self._id = .init(wrappedValue: id); self._kind = .init(wrappedValue: kind)
        self._channelKind = .init(wrappedValue: channelKind ?? kind); self._title = .init(wrappedValue: title)
        self._subtitle = .init(); self._avatarDataUrl = .init(wrappedValue: avatarDataUrl); self._avatarColorHex = .init(wrappedValue: avatarColorHex)
        self._isOnline = .init(wrappedValue: isOnline); self._partnerPeerId = .init(wrappedValue: partnerPeerId)
        self._partnerRootId = .init(wrappedValue: partnerRootId); self._partnerHandle = .init(wrappedValue: partnerHandle)
        self._partnerCanonicalHandle = .init(wrappedValue: partnerCanonicalHandle); self._canonicalHandle = .init(wrappedValue: canonicalHandle)
        self._partnerShortTag = .init(wrappedValue: partnerShortTag)
        self._partnerRestrictionTier = .init(wrappedValue: partnerRestrictionTier)
        self._unreadCount = .init(wrappedValue: unreadCount)
        self._eventId = .init(wrappedValue: eventId)
        self._groupId = .init(wrappedValue: groupId)
        self._participantHandles = .init(wrappedValue: participantHandles); self._participantPeerIds = .init(wrappedValue: participantPeerIds)
        self._participants = .init(wrappedValue: participants); self._goingAttendees = .init(wrappedValue: goingAttendees)
        self._isPinned = .init(wrappedValue: isPinned); self.pinnedUnixS = pinnedUnixS
        self._isArchived = .init(wrappedValue: isArchived); self.archivedUnixS = archivedUnixS
        self._lastMessagePreview = .init(wrappedValue: lastMessagePreview); self._lastSenderHandle = .init(wrappedValue: lastSenderHandle)
        self._lastSenderDisplayName = .init(wrappedValue: lastSenderDisplayName); self._relativeTime = .init(wrappedValue: relativeTime)
    }
}

public struct LinkedDeviceItem: Identifiable, Codable, Equatable, Sendable {
    public var id: String { deviceId }
    public var shortId: String { String(deviceId.prefix(8)) }
    @DecodableDefault<DecodableDefaults.EmptyString> public var deviceId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var label: String
    @DecodableDefault<DecodableDefaults.False> public var isCurrent: Bool
    @DecodableDefault<DecodableDefaults.False> public var online: Bool
    @DecodableDefault<DecodableDefaults.ZeroInt64> public var addedAtMs: Int64
    @DecodableDefault<DecodableDefaults.False> public var canRevoke: Bool
    @DecodableDefault<DecodableDefaults.False> public var revoked: Bool

    enum CodingKeys: String, CodingKey {
        case deviceId, label, isCurrent, online, addedAtMs = "addedHlcMs", canRevoke, revoked
    }

    public init(deviceId: String, shortId: String = "", label: String = "", isCurrent: Bool = false, online: Bool = false, addedAtMs: Int64 = 0, canRevoke: Bool = false, revoked: Bool = false) {
        self._deviceId = .init(wrappedValue: deviceId); self._label = .init(wrappedValue: label)
        self._isCurrent = .init(wrappedValue: isCurrent); self._online = .init(wrappedValue: online)
        self._addedAtMs = .init(wrappedValue: addedAtMs); self._canRevoke = .init(wrappedValue: canRevoke)
        self._revoked = .init(wrappedValue: revoked)
    }
}

public struct MyceliumPrivacySettings: Equatable, Decodable, Sendable {
    @DecodableDefault<DecodableDefaults.True> public var deliveryReceiptsEnabled: Bool
    @DecodableDefault<DecodableDefaults.True> public var readReceiptsEnabled: Bool
    public init(readReceiptsEnabled: Bool = true) {
        self._deliveryReceiptsEnabled = .init(wrappedValue: true)
        self._readReceiptsEnabled = .init(wrappedValue: readReceiptsEnabled)
    }
}

public struct MyceliumEmojiPreferences: Equatable, Decodable, Sendable {
    public static let skinToneHands: [String] = ["🖐️", "🖐🏻", "🖐🏼", "🖐🏽", "🖐🏾", "🖐🏿"]
    public static let defaultQuickReactions: [String] = ["❤️", "👍", "👎", "😂", "😮", "😢"]

    @DecodableDefault<DecodableDefaults.EmojiSex> public var sex: String
    @DecodableDefault<DecodableDefaults.ZeroInt> public var skinToneIndex: Int
    @DecodableDefault<DecodableDefaults.SkinToneHand> public var skinToneHand: String
    @DecodableDefault<DecodableDefaults.QuickReactions> public var quickReactions: [String]
    @DecodableDefault<DecodableDefaults.ZeroInt> public var variantSlot: Int

    public init(
        sex: String = "neither", skinToneIndex: Int = 0, skinToneHand: String = "🖐️",
        quickReactions: [String] = MyceliumEmojiPreferences.defaultQuickReactions, variantSlot: Int = 0
    ) {
        let clamped = max(0, min(5, skinToneIndex))
        self._sex = .init(wrappedValue: sex); self._skinToneIndex = .init(wrappedValue: clamped)
        self._skinToneHand = .init(wrappedValue: skinToneHand.isEmpty ? Self.skinToneHands[clamped] : skinToneHand)
        self._quickReactions = .init(wrappedValue: quickReactions.isEmpty ? Self.defaultQuickReactions : quickReactions)
        self._variantSlot = .init(wrappedValue: variantSlot)
    }
}

public struct MyceliumEmojiCategory: Identifiable, Equatable, Decodable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyString> public var id: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var label: String
    @DecodableDefault<DecodableDefaults.SmileIcon> public var icon: String
    @DecodableDefault<DecodableDefaults.EmptyArray<String>> public var emojis: [String]

    public init(id: String, label: String, icon: String, emojis: [String]) {
        self._id = .init(wrappedValue: id); self._label = .init(wrappedValue: label)
        self._icon = .init(wrappedValue: icon); self._emojis = .init(wrappedValue: emojis)
    }
}

public struct MyceliumMessageRecipientReceipt: Identifiable, Codable, Hashable, Sendable {
    public var id: String { "\(rootId.isEmpty ? (peerId.isEmpty ? handle : peerId) : rootId):\(status):\(timestampMs)" }
    @DecodableDefault<DecodableDefaults.EmptyString> public var rootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var peerId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var handle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var shortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var displayName: String
    @DecodableNonEmptyOptional public var avatarDataUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableDefault<DecodableDefaults.SentStatus> public var status: String
    @DecodableDefault<DecodableDefaults.ZeroInt64> public var timestampMs: Int64
}

public struct MyceliumChatMessage: Identifiable, Equatable, Decodable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyString> public var id: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var channel: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var senderPeerId: String
    @DecodableNonEmptyOptional public var senderRootId: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var senderHandle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var senderShortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var senderDisplayName: String
    @DecodableNonEmptyOptional public var senderAvatarDataUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableDefault<DecodableDefaults.False> public var isFromMe: Bool
    @DecodableDefault<DecodableDefaults.EmptyString> public var body: String
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumBodySpan>> public var bodySpans: [MyceliumBodySpan]
    @DecodableDefault<DecodableDefaults.JustNow> public var relativeTime: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var spacetimeTimeLabel: String
    @DecodableNonEmptyOptional public var deliveryStatus: String?
    @DecodableDefault<DecodableDefaults.ZeroInt64> public var timestampMs: Int64
    public var displayTimestampMs: UInt64?
    public var statusTimestampMs: Int64?
    public var sentTimestampMs: Int64?
    public var receivedTimestampMs: Int64?
    public var readTimestampMs: Int64?
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumMessageRecipientReceipt>> public var recipientReceipts: [MyceliumMessageRecipientReceipt]
    @DecodableNonEmptyOptional public var replyToId: String?
    @DecodableDefault<DecodableDefaults.False> public var replyAuthorIsMe: Bool
    @DecodableNonEmptyOptional public var replySenderDisplayName: String?
    @DecodableNonEmptyOptional public var replySenderHandle: String?
    @DecodableNonEmptyOptional public var replySenderPeerId: String?
    @DecodableNonEmptyOptional public var replyPreviewText: String?
    @DecodableDefault<DecodableDefaults.False> public var replyIsDeleted: Bool
    @DecodableDefault<DecodableDefaults.EmptyDict<String, Int>> public var reactions: [String: Int]
    @DecodableDefault<DecodableDefaults.EmptyArray<String>> public var myReactions: [String]
    public var sharedPost: MyceliumQuotedPostPreview?
    @DecodableNonEmptyOptional public var mediaUri: String?
    @DecodableNonEmptyOptional public var mediaDataUrl: String?
    @DecodableNonEmptyOptional public var mediaMime: String?
    @DecodableNonEmptyOptional public var mediaFilename: String?
    @DecodableNonEmptyOptional public var mediaKind: String?
    public var mediaSizeBytes: Int?
    public var animated: Bool?
    @DecodableDefault<DecodableDefaults.False> public var isEdited: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var editedAtMs: UInt64
    @DecodableDefault<DecodableDefaults.EmptyString> public var editedTimeLabel: String
    @DecodableDefault<DecodableDefaults.False> public var canEdit: Bool
    @DecodableDefault<DecodableDefaults.False> public var isDeleted: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var deletedAtMs: UInt64
    @DecodableDefault<DecodableDefaults.False> public var canDelete: Bool
    @DecodableDefault<DecodableDefaults.NormalMediaLabel> public var mediaLabel: String
    @DecodableNonEmptyOptional public var canonicalHandle: String?

    enum CodingKeys: String, CodingKey {
        case id, channel, senderPeerId, senderRootId, senderHandle, canonicalHandle, senderShortTag, senderDisplayName
        case senderAvatarDataUrl = "avatarDataUrl", avatarColorHex, isFromMe, body, bodySpans, relativeTime
        case spacetimeTimeLabel, deliveryStatus, timestampMs, displayTimestampMs, statusTimestampMs
        case sentTimestampMs, receivedTimestampMs, readTimestampMs, recipientReceipts
        case replyToId, replyAuthorIsMe, replySenderDisplayName, replySenderHandle, replySenderPeerId, replyPreviewText, replyIsDeleted
        case reactions, myReactions, sharedPost, mediaUri, mediaDataUrl, mediaMime, mediaFilename, mediaKind, mediaSizeBytes, animated
        case isEdited, editedAtMs, editedTimeLabel, canEdit, isDeleted, deletedAtMs, canDelete, mediaLabel
    }

    public init(
        id: String,
        channel: String,
        senderPeerId: String = "",
        senderRootId: String? = nil,
        senderHandle: String = "",
        canonicalHandle: String? = nil,
        senderShortTag: String = "",
        senderDisplayName: String = "",
        senderAvatarDataUrl: String? = nil,
        avatarColorHex: String? = nil,
        isFromMe: Bool = true,
        body: String = "",
        bodySpans: [MyceliumBodySpan] = [],
        relativeTime: String = "Just now",
        spacetimeTimeLabel: String = "",
        deliveryStatus: String? = "sending",
        timestampMs: Int64 = 0,
        displayTimestampMs: UInt64? = nil,
        replyToId: String? = nil,
        replyAuthorIsMe: Bool = false,
        replySenderDisplayName: String? = nil,
        replySenderHandle: String? = nil,
        replySenderPeerId: String? = nil,
        replyPreviewText: String? = nil,
        replyIsDeleted: Bool = false,
        sharedPost: MyceliumQuotedPostPreview? = nil,
        mediaDataUrl: String? = nil,
        mediaMime: String? = nil,
        mediaFilename: String? = nil,
        mediaKind: String? = nil,
        mediaSizeBytes: Int? = nil
    ) {
        self._id = .init(wrappedValue: id)
        self._channel = .init(wrappedValue: channel)
        self._senderPeerId = .init(wrappedValue: senderPeerId)
        self._senderRootId = .init(wrappedValue: senderRootId)
        self._senderHandle = .init(wrappedValue: senderHandle)
        self._canonicalHandle = .init(wrappedValue: canonicalHandle)
        self._senderShortTag = .init(wrappedValue: senderShortTag)
        self._senderDisplayName = .init(wrappedValue: senderDisplayName)
        self._senderAvatarDataUrl = .init(wrappedValue: senderAvatarDataUrl)
        self._avatarColorHex = .init(wrappedValue: avatarColorHex)
        self._isFromMe = .init(wrappedValue: isFromMe)
        self._body = .init(wrappedValue: body)
        self._bodySpans = .init(wrappedValue: bodySpans)
        self._relativeTime = .init(wrappedValue: relativeTime)
        self._spacetimeTimeLabel = .init(wrappedValue: spacetimeTimeLabel)
        self._deliveryStatus = .init(wrappedValue: deliveryStatus)
        self._timestampMs = .init(wrappedValue: timestampMs)
        self.displayTimestampMs = displayTimestampMs
        self.statusTimestampMs = nil
        self.sentTimestampMs = timestampMs > 0 ? timestampMs : nil
        self.receivedTimestampMs = nil
        self.readTimestampMs = nil
        self._recipientReceipts = .init()
        self._replyToId = .init(wrappedValue: replyToId)
        self._replyAuthorIsMe = .init(wrappedValue: replyAuthorIsMe)
        self._replySenderDisplayName = .init(wrappedValue: replySenderDisplayName)
        self._replySenderHandle = .init(wrappedValue: replySenderHandle)
        self._replySenderPeerId = .init(wrappedValue: replySenderPeerId)
        self._replyPreviewText = .init(wrappedValue: replyPreviewText)
        self._replyIsDeleted = .init(wrappedValue: replyIsDeleted)
        self._reactions = .init()
        self._myReactions = .init()
        self.sharedPost = sharedPost
        self._mediaUri = .init()
        self._mediaDataUrl = .init(wrappedValue: mediaDataUrl)
        self._mediaMime = .init(wrappedValue: mediaMime)
        self._mediaFilename = .init(wrappedValue: mediaFilename)
        self._mediaKind = .init(wrappedValue: mediaKind)
        self.mediaSizeBytes = mediaSizeBytes
        self.animated = nil
        self._isEdited = .init()
        self._editedAtMs = .init()
        self._editedTimeLabel = .init()
        self._canEdit = .init(wrappedValue: isFromMe)
        self._isDeleted = .init()
        self._deletedAtMs = .init()
        self._canDelete = .init(wrappedValue: isFromMe)
        self._mediaLabel = .init()
    }
}

public struct MyceliumUploadedMedia: Equatable, Sendable {
    public let uri: String, mime: String, kind: String, filename: String, sizeBytes: Int, dataUrl: String?, animated: Bool
}

public struct MyceliumPendingAttachment: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let data: Data, filename: String, mime: String, kind: String // "image" | "video" | "file"
    public var sizeBytes: Int { data.count }
    public init(id: UUID = UUID(), data: Data, filename: String, mime: String, kind: String) {
        self.id = id; self.data = data; self.filename = filename; self.mime = mime; self.kind = kind
    }
}

public enum EventRsvpChoice: String, CaseIterable, Codable, Equatable, Sendable {
    case going = "going", maybe = "maybe", notGoing = "not_going"
    public var pillLabel: String { self == .going ? "Going" : (self == .maybe ? "Maybe" : "Not going") }
    public static func fromWire(_ raw: String?) -> EventRsvpChoice? {
        EventRsvpChoice(rawValue: (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
    }
}

public struct MyceliumPotluckNote: Identifiable, Equatable, Decodable, Sendable {
    public var id: String { "\(peerId ?? handle ?? displayName)-\(item)" }
    @DecodableNonEmptyOptional public var peerId: String?
    @DecodableNonEmptyOptional public var handle: String?
    @DecodableDefault<DecodableDefaults.GuestName> public var displayName: String
    @DecodableNonEmptyOptional public var avatarDataUrl: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var item: String
}

public struct MyceliumEventAttendee: Codable, Hashable, Identifiable, Sendable {
    public var id: String { !peerId.isEmpty ? peerId : (!rootId.isEmpty ? rootId : handle) }
    @DecodableDefault<DecodableDefaults.EmptyString> public var peerId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var rootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var handle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var shortTag: String
    @DecodableDefault<DecodableDefaults.GuestName> public var displayName: String
    @DecodableNonEmptyOptional public var avatarDataUrl: String?
    @DecodableNonEmptyOptional public var avatarColorHex: String?
    @DecodableDefault<DecodableDefaults.InvitedStatus> public var status: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var statusLabel: String
    @DecodableDefault<DecodableDefaults.False> public var inviteDelivered: Bool
    @DecodableNonEmptyOptional public var deliveryStatus: String?
    @DecodableDefault<DecodableDefaults.False> public var canInvite: Bool
    @DecodableDefault<DecodableDefaults.False> public var isHost: Bool
    @DecodableDefault<DecodableDefaults.False> public var isMe: Bool
    @DecodableDefault<DecodableDefaults.False> public var isOnline: Bool
    @DecodableDefault<DecodableDefaults.False> public var checkedIn: Bool
    public var checkedInAtMs: UInt64?
    @DecodableNonEmptyOptional public var bringingItem: String?

    public func toConversationParticipant() -> MyceliumConversationParticipant {
        MyceliumConversationParticipant(
            peerId: peerId, rootId: rootId, handle: handle, shortTag: shortTag, displayName: displayName,
            avatarDataUrl: avatarDataUrl, avatarColorHex: avatarColorHex, isOnline: isOnline, isMe: isMe
        )
    }
}

public struct MyceliumEventItem: Identifiable, Equatable, Decodable, Sendable {
    public var id: String { eventId }
    @DecodableDefault<DecodableDefaults.EmptyString> public var eventId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var title: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var description: String
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumBodySpan>> public var descriptionSpans: [MyceliumBodySpan]
    public var startsUnixS: UInt64?
    public var endsUnixS: UInt64?
    @DecodableDefault<DecodableDefaults.EventStartsLabel> public var startsLabel: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var hostPeerId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var hostRootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var hostHandle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var hostDisplayName: String
    @DecodableDefault<DecodableDefaults.False> public var isHost: Bool
    @DecodableDefault<DecodableDefaults.LossyNil<EventRsvpChoice>> public var myRsvp: EventRsvpChoice?
    @DecodableDefault<DecodableDefaults.False> public var showRsvpChoices: Bool
    @DecodableDefault<DecodableDefaults.RsvpDeadlineMode> public var rsvpDeadlineMode: String
    @DecodableDefault<DecodableDefaults.ZeroInt> public var rsvpDeadlineModeCode: Int
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var rsvpDeadlineOffsetS: UInt64
    public var rsvpDeadlineUnixS: UInt64?
    public var rsvpDeadlineMs: UInt64?
    @DecodableDefault<DecodableDefaults.False> public var deadlinePassed: Bool
    @DecodableDefault<DecodableDefaults.False> public var canRsvpMaybe: Bool
    @DecodableDefault<DecodableDefaults.False> public var canInvite: Bool
    @DecodableDefault<DecodableDefaults.False> public var isEventChatMember: Bool
    @DecodableDefault<DecodableDefaults.ZeroInt> public var goingCount: Int
    @DecodableDefault<DecodableDefaults.ZeroInt> public var maybeCount: Int
    @DecodableDefault<DecodableDefaults.ZeroInt> public var notGoingCount: Int
    @DecodableDefault<DecodableDefaults.ZeroInt> public var invitedCount: Int
    @DecodableDefault<DecodableDefaults.EmptyArray<String>> public var goingHandles: [String]
    @DecodableDefault<DecodableDefaults.EmptyArray<String>> public var maybeHandles: [String]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumEventAttendee>> public var attendees: [MyceliumEventAttendee]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumEventAttendee>> public var goingAttendees: [MyceliumEventAttendee]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumEventAttendee>> public var maybeAttendees: [MyceliumEventAttendee]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumEventAttendee>> public var notGoingAttendees: [MyceliumEventAttendee]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumEventAttendee>> public var invitedAttendees: [MyceliumEventAttendee]
    @DecodableNonEmptyOptional public var revealedVenue: String?
    @DecodableNonEmptyOptional public var conversationId: String?
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumPotluckNote>> public var potluckItems: [MyceliumPotluckNote]
    @DecodableDefault<DecodableDefaults.False> public var isEdited: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var editedAtMs: UInt64
    @DecodableDefault<DecodableDefaults.EmptyString> public var editedTimeLabel: String
    @DecodableDefault<DecodableDefaults.False> public var canEdit: Bool
    @DecodableDefault<DecodableDefaults.False> public var isDeleted: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var deletedAtMs: UInt64
    @DecodableDefault<DecodableDefaults.False> public var canDelete: Bool
    @DecodableNonEmptyOptional public var parentGroupId: String?
    @DecodableNonEmptyOptional public var parentGroupTitle: String?
    @DecodableDefault<DecodableDefaults.False> public var isLocal: Bool
    @DecodableDefault<DecodableDefaults.RingCode> public var ring: String
    @DecodableDefault<DecodableDefaults.False> public var checkinEnabled: Bool
    @DecodableDefault<DecodableDefaults.False> public var myCheckedIn: Bool
    @DecodableDefault<DecodableDefaults.ZeroInt> public var checkedInCount: Int
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumEventAttendee>> public var checkedInAttendees: [MyceliumEventAttendee]
    @DecodableNonEmptyOptional public var shareUrl: String?
    @DecodableNonEmptyOptional public var canonicalHandle: String?
}

// MARK: - Groups & AirShare Codable Models

public struct MyceliumGroupJoinPolicy: Codable, Equatable, Hashable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyString> public var kind: String
    public var maxDelegationDepth: Int?

    public init(kind: String = "steward_invite_only", maxDelegationDepth: Int? = nil) {
        self._kind = .init(wrappedValue: kind)
        self.maxDelegationDepth = maxDelegationDepth
    }

    public var displayLabel: String {
        switch kind.lowercased() {
        case "member_vouched": return "Members can invite"
        case "local_proximity_open": return "Nearby open"
        default: return "Admin invite only"
        }
    }
}

public struct MyceliumGroupMember: Identifiable, Codable, Equatable, Hashable, Sendable {
    public var id: String { rootId.isEmpty ? handle : rootId }
    @DecodableDefault<DecodableDefaults.EmptyString> public var rootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var displayName: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var handle: String
    @DecodableNonEmptyOptional public var canonicalHandle: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var role: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var vouchedByRootId: String

    public init(rootId: String, displayName: String, handle: String, canonicalHandle: String? = nil, role: String = "member", vouchedByRootId: String = "") {
        self._rootId = .init(wrappedValue: rootId)
        self._displayName = .init(wrappedValue: displayName)
        self._handle = .init(wrappedValue: handle)
        self._canonicalHandle = .init(wrappedValue: canonicalHandle)
        self._role = .init(wrappedValue: role)
        self._vouchedByRootId = .init(wrappedValue: vouchedByRootId)
    }

    public var isFounder: Bool { role.lowercased() == "founder" }
    public var isStewardOrFounder: Bool {
        let r = role.lowercased()
        return r == "founder" || r == "steward"
    }
    public var displayRoleLabel: String {
        MyceliumGroupSummary.displayRoleLabel(role)
    }
}

public struct MyceliumGroupSummary: Identifiable, Codable, Equatable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyString> public var id: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var title: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var description: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var founderRootId: String
    public var joinPolicy: MyceliumGroupJoinPolicy
    @DecodableDefault<DecodableDefaults.True> public var chatEnabled: Bool
    @DecodableDefault<DecodableDefaults.EmptyString> public var myRole: String
    @DecodableDefault<DecodableDefaults.ZeroInt> public var memberCount: Int
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumGroupMember>> public var members: [MyceliumGroupMember]
    @DecodableNonEmptyOptional public var channelId: String?

    enum CodingKeys: String, CodingKey {
        case id, title, description, founderRootId, joinPolicy, chatEnabled, myRole, memberCount, members, channelId
    }

    public init(
        id: String = "",
        title: String = "",
        description: String = "",
        founderRootId: String = "",
        joinPolicy: MyceliumGroupJoinPolicy = MyceliumGroupJoinPolicy(),
        chatEnabled: Bool = true,
        myRole: String = "member",
        memberCount: Int = 0,
        members: [MyceliumGroupMember] = [],
        channelId: String? = nil
    ) {
        self._id = .init(wrappedValue: id)
        self._title = .init(wrappedValue: title)
        self._description = .init(wrappedValue: description)
        self._founderRootId = .init(wrappedValue: founderRootId)
        self.joinPolicy = joinPolicy
        self._chatEnabled = .init(wrappedValue: chatEnabled)
        self._myRole = .init(wrappedValue: myRole)
        self._memberCount = .init(wrappedValue: memberCount)
        self._members = .init(wrappedValue: members)
        self._channelId = .init(wrappedValue: channelId)
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self._id = try c.decode(DecodableDefault<DecodableDefaults.EmptyString>.self, forKey: .id)
        self._title = try c.decode(DecodableDefault<DecodableDefaults.EmptyString>.self, forKey: .title)
        self._description = try c.decode(DecodableDefault<DecodableDefaults.EmptyString>.self, forKey: .description)
        self._founderRootId = try c.decode(DecodableDefault<DecodableDefaults.EmptyString>.self, forKey: .founderRootId)
        self.joinPolicy = (try? c.decodeIfPresent(MyceliumGroupJoinPolicy.self, forKey: .joinPolicy)) ?? MyceliumGroupJoinPolicy()
        self._chatEnabled = try c.decode(DecodableDefault<DecodableDefaults.True>.self, forKey: .chatEnabled)
        self._myRole = try c.decode(DecodableDefault<DecodableDefaults.EmptyString>.self, forKey: .myRole)
        self._memberCount = try c.decode(DecodableDefault<DecodableDefaults.ZeroInt>.self, forKey: .memberCount)
        self._members = try c.decode(DecodableDefault<DecodableDefaults.EmptyArray<MyceliumGroupMember>>.self, forKey: .members)
        self._channelId = try c.decode(DecodableNonEmptyOptional.self, forKey: .channelId)
    }

    public var isStewardOrFounder: Bool {
        let r = myRole.lowercased()
        return r == "founder" || r == "steward"
    }

    public var isFounder: Bool { myRole.lowercased() == "founder" }

    public var canInviteOrVouch: Bool {
        switch joinPolicy.kind.lowercased() {
        case "steward_invite_only": return isStewardOrFounder
        default: return true
        }
    }

    public var displayMyRoleLabel: String {
        Self.displayRoleLabel(myRole)
    }

    public static func displayRoleLabel(_ rawRole: String) -> String {
        switch rawRole.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "steward": return "Admin"
        case "founder": return "Founder"
        case "member": return "Member"
        case "": return "Member"
        default: return rawRole.capitalized
        }
    }
}

public struct PendingGroupInductionItem: Identifiable, Equatable, Decodable, Sendable {
    public var id: String { !inductionId.isEmpty ? inductionId : "\(groupId):\(candidateRootId)" }
    @DecodableDefault<DecodableDefaults.EmptyString> public var inductionId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var groupId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var groupTitle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var groupDescription: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var inductorRootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var inductorHandle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var inductorDisplayName: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var inductorInitials: String
    @DecodableNonEmptyOptional public var inductorAvatarColorHex: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var candidateRootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var candidateHandle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var candidateDisplayName: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var candidateInitials: String
    @DecodableNonEmptyOptional public var candidateAvatarColorHex: String?
    @DecodableDefault<DecodableDefaults.EmptyString> public var role: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var note: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var status: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var direction: String
    @DecodableDefault<DecodableDefaults.False> public var isInbound: Bool
    @DecodableDefault<DecodableDefaults.False> public var canAccept: Bool
    @DecodableDefault<DecodableDefaults.False> public var canDecline: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var createdAtMs: UInt64
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var createdUnixS: UInt64

    public var resolvedInductorName: String {
        let dn = inductorDisplayName.trimmingCharacters(in: .whitespacesAndNewlines)
        return !dn.isEmpty ? dn : (inductorHandle.isEmpty ? "A friend" : inductorHandle)
    }

    public var resolvedCandidateName: String {
        let dn = candidateDisplayName.trimmingCharacters(in: .whitespacesAndNewlines)
        return !dn.isEmpty ? dn : (candidateHandle.isEmpty ? "Friend" : candidateHandle)
    }
}

public struct MyceliumAirShareBearerHint: Codable, Equatable, Hashable, Sendable {
    public var kind: String
    public var addr: String?
    public var serviceIdHex: String?
    public var peerToken: String?
    public var ssid: String?
    public var passphrase: String?
    public var gatewayAddr: String?
    public var psm: Int?
    public var bleId: UInt64?

    public init(
        kind: String,
        addr: String? = nil,
        serviceIdHex: String? = nil,
        peerToken: String? = nil,
        ssid: String? = nil,
        passphrase: String? = nil,
        gatewayAddr: String? = nil,
        psm: Int? = nil,
        bleId: UInt64? = nil
    ) {
        self.kind = kind
        self.addr = addr
        self.serviceIdHex = serviceIdHex
        self.peerToken = peerToken
        self.ssid = ssid
        self.passphrase = passphrase
        self.gatewayAddr = gatewayAddr
        self.psm = psm
        self.bleId = bleId
    }

    public func toDictionary() -> [String: Any] {
        var dict: [String: Any] = ["kind": kind]
        if let addr, !addr.isEmpty { dict["addr"] = addr }
        if let serviceIdHex, !serviceIdHex.isEmpty { dict["serviceIdHex"] = serviceIdHex }
        if let peerToken, !peerToken.isEmpty { dict["peerToken"] = peerToken }
        if let ssid, !ssid.isEmpty { dict["ssid"] = ssid }
        if let passphrase, !passphrase.isEmpty { dict["passphrase"] = passphrase }
        if let gatewayAddr, !gatewayAddr.isEmpty { dict["gatewayAddr"] = gatewayAddr }
        if let psm { dict["psm"] = psm }
        if let bleId { dict["bleId"] = bleId }
        return dict
    }
}

public struct MyceliumAirShareOfferItem: Identifiable, Codable, Equatable, Hashable, Sendable {
    public var id: String { cid.isEmpty ? titleHint : cid }
    @DecodableDefault<DecodableDefaults.EmptyString> public var cid: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var baoRoot: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var mime: String
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var byteLen: UInt64
    @DecodableDefault<DecodableDefaults.EmptyString> public var titleHint: String

    public init(cid: String = "", baoRoot: String = "", mime: String = "", byteLen: UInt64 = 0, titleHint: String = "") {
        self._cid = .init(wrappedValue: cid)
        self._baoRoot = .init(wrappedValue: baoRoot)
        self._mime = .init(wrappedValue: mime)
        self._byteLen = .init(wrappedValue: byteLen)
        self._titleHint = .init(wrappedValue: titleHint)
    }
}

public struct MyceliumAirShareReceiveWindow: Codable, Equatable, Sendable {
    @DecodableDefault<DecodableDefaults.False> public var active: Bool
    @DecodableDefault<DecodableDefaults.EmptyString> public var sessionId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var sasCode: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var qrUri: String
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var expiresAtUnixS: UInt64
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumAirShareBearerHint>> public var bearerHints: [MyceliumAirShareBearerHint]

    public init(
        active: Bool = false,
        sessionId: String = "",
        sasCode: String = "",
        qrUri: String = "",
        expiresAtUnixS: UInt64 = 0,
        bearerHints: [MyceliumAirShareBearerHint] = []
    ) {
        self._active = .init(wrappedValue: active)
        self._sessionId = .init(wrappedValue: sessionId)
        self._sasCode = .init(wrappedValue: sasCode)
        self._qrUri = .init(wrappedValue: qrUri)
        self._expiresAtUnixS = .init(wrappedValue: expiresAtUnixS)
        self._bearerHints = .init(wrappedValue: bearerHints)
    }
}

public struct MyceliumAirSharePendingOffer: Identifiable, Codable, Equatable, Sendable {
    public var id: String { transferId }
    @DecodableDefault<DecodableDefaults.EmptyString> public var transferId: String
    @DecodableDefault<DecodableDefaults.ZeroInt> public var itemCount: Int
    @DecodableDefault<DecodableDefaults.EmptyArray<String>> public var mimeTypes: [String]
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var totalBytes: UInt64
    @DecodableDefault<DecodableDefaults.EmptyString> public var sasCode: String
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumAirShareOfferItem>> public var items: [MyceliumAirShareOfferItem]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumAirShareBearerHint>> public var preferredBearers: [MyceliumAirShareBearerHint]
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var expiresAtUnixS: UInt64

    public init(
        transferId: String = "",
        itemCount: Int = 0,
        mimeTypes: [String] = [],
        totalBytes: UInt64 = 0,
        sasCode: String = "",
        items: [MyceliumAirShareOfferItem] = [],
        preferredBearers: [MyceliumAirShareBearerHint] = [],
        expiresAtUnixS: UInt64 = 0
    ) {
        self._transferId = .init(wrappedValue: transferId)
        self._itemCount = .init(wrappedValue: itemCount)
        self._mimeTypes = .init(wrappedValue: mimeTypes)
        self._totalBytes = .init(wrappedValue: totalBytes)
        self._sasCode = .init(wrappedValue: sasCode)
        self._items = .init(wrappedValue: items)
        self._preferredBearers = .init(wrappedValue: preferredBearers)
        self._expiresAtUnixS = .init(wrappedValue: expiresAtUnixS)
    }
}

public struct MyceliumAirShareTransferProgress: Identifiable, Codable, Equatable, Sendable {
    public var id: String { transferId }
    @DecodableDefault<DecodableDefaults.EmptyString> public var transferId: String
    @DecodableNonEmptyOptional public var direction: String?
    @DecodableNonEmptyOptional public var sasCode: String?
    public var receivedChunks: UInt32
    public var totalChunks: UInt32
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var receivedBytes: UInt64
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var totalBytes: UInt64
    @DecodableDefault<DecodableDefaults.False> public var completed: Bool

    enum CodingKeys: String, CodingKey {
        case transferId, direction, sasCode, receivedChunks, totalChunks, receivedBytes, totalBytes, completed
    }

    public init(
        transferId: String = "",
        direction: String? = nil,
        sasCode: String? = nil,
        receivedChunks: UInt32 = 0,
        totalChunks: UInt32 = 0,
        receivedBytes: UInt64 = 0,
        totalBytes: UInt64 = 0,
        completed: Bool = false
    ) {
        self._transferId = .init(wrappedValue: transferId)
        self._direction = .init(wrappedValue: direction)
        self._sasCode = .init(wrappedValue: sasCode)
        self.receivedChunks = receivedChunks
        self.totalChunks = totalChunks
        self._receivedBytes = .init(wrappedValue: receivedBytes)
        self._totalBytes = .init(wrappedValue: totalBytes)
        self._completed = .init(wrappedValue: completed)
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self._transferId = try c.decode(DecodableDefault<DecodableDefaults.EmptyString>.self, forKey: .transferId)
        self._direction = try c.decode(DecodableNonEmptyOptional.self, forKey: .direction)
        self._sasCode = try c.decode(DecodableNonEmptyOptional.self, forKey: .sasCode)
        self.receivedChunks = (try? c.decodeIfPresent(UInt32.self, forKey: .receivedChunks)) ?? 0
        self.totalChunks = (try? c.decodeIfPresent(UInt32.self, forKey: .totalChunks)) ?? 0
        self._receivedBytes = try c.decode(DecodableDefault<DecodableDefaults.ZeroUInt64>.self, forKey: .receivedBytes)
        self._totalBytes = try c.decode(DecodableDefault<DecodableDefaults.ZeroUInt64>.self, forKey: .totalBytes)
        self._completed = try c.decode(DecodableDefault<DecodableDefaults.False>.self, forKey: .completed)
    }

    public var fractionCompleted: Double {
        if totalBytes > 0 { return min(1.0, Double(receivedBytes) / Double(totalBytes)) }
        if totalChunks > 0 { return min(1.0, Double(receivedChunks) / Double(totalChunks)) }
        return completed ? 1.0 : 0.0
    }
}

public typealias MyceliumAirShareOffer = MyceliumAirSharePendingOffer

public struct MyceliumAirShareNearbyReceiver: Identifiable, Codable, Equatable, Hashable, Sendable {
    public var id: String { sessionId.isEmpty ? qrUri : sessionId }
    @DecodableDefault<DecodableDefaults.EmptyString> public var sessionId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var sasCode: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var qrUri: String
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var expiresAtUnixS: UInt64

    public init(
        sessionId: String = "",
        sasCode: String = "",
        qrUri: String = "",
        expiresAtUnixS: UInt64 = 0
    ) {
        self._sessionId = .init(wrappedValue: sessionId)
        self._sasCode = .init(wrappedValue: sasCode)
        self._qrUri = .init(wrappedValue: qrUri)
        self._expiresAtUnixS = .init(wrappedValue: expiresAtUnixS)
    }
}

public struct MyceliumAirShareCompletedItem: Identifiable, Codable, Equatable, Hashable, Sendable {
    public var id: String { "\(transferId):\(cid)" }
    @DecodableDefault<DecodableDefaults.EmptyString> public var transferId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var cid: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var titleHint: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var mime: String
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var byteLen: UInt64
    @DecodableDefault<DecodableDefaults.EmptyString> public var sasCode: String
    public var textPreview: String?

    public init(
        transferId: String = "",
        cid: String = "",
        titleHint: String = "",
        mime: String = "",
        byteLen: UInt64 = 0,
        sasCode: String = "",
        textPreview: String? = nil
    ) {
        self._transferId = .init(wrappedValue: transferId)
        self._cid = .init(wrappedValue: cid)
        self._titleHint = .init(wrappedValue: titleHint)
        self._mime = .init(wrappedValue: mime)
        self._byteLen = .init(wrappedValue: byteLen)
        self._sasCode = .init(wrappedValue: sasCode)
        self.textPreview = textPreview
    }
}

public struct MyceliumAirShareState: Codable, Equatable, Sendable {
    @DecodableDefault<DecodableDefaults.False> public var active: Bool
    public var receiveWindow: MyceliumAirShareReceiveWindow?
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumAirSharePendingOffer>> public var pendingOffers: [MyceliumAirSharePendingOffer]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumAirShareTransferProgress>> public var activeTransfers: [MyceliumAirShareTransferProgress]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumAirShareNearbyReceiver>> public var nearbyReceivers: [MyceliumAirShareNearbyReceiver]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumAirShareCompletedItem>> public var completedItems: [MyceliumAirShareCompletedItem]

    public init(
        active: Bool = false,
        receiveWindow: MyceliumAirShareReceiveWindow? = nil,
        pendingOffers: [MyceliumAirSharePendingOffer] = [],
        activeTransfers: [MyceliumAirShareTransferProgress] = [],
        nearbyReceivers: [MyceliumAirShareNearbyReceiver] = [],
        completedItems: [MyceliumAirShareCompletedItem] = []
    ) {
        self._active = .init(wrappedValue: active)
        self.receiveWindow = receiveWindow
        self._pendingOffers = .init(wrappedValue: pendingOffers)
        self._activeTransfers = .init(wrappedValue: activeTransfers)
        self._nearbyReceivers = .init(wrappedValue: nearbyReceivers)
        self._completedItems = .init(wrappedValue: completedItems)
    }
}

public struct MyceliumSearchResults: Equatable, Decodable, Sendable {
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumFriend>> public var friends: [MyceliumFriend]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumFeedPost>> public var posts: [MyceliumFeedPost]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumEventItem>> public var events: [MyceliumEventItem]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumChatMessage>> public var messages: [MyceliumChatMessage]
    @DecodableDefault<DecodableDefaults.EmptyArray<MyceliumConversation>> public var conversations: [MyceliumConversation]
    public var isEmpty: Bool { friends.isEmpty && posts.isEmpty && events.isEmpty && messages.isEmpty && conversations.isEmpty }
    public init() {}
}

public struct QrMatrixPayload: Equatable, Sendable {
    public let version: Int, size: Int, quietZone: Int, darkModules: [Bool]
    public func isDark(row: Int, col: Int) -> Bool {
        row >= 0 && row < size && col >= 0 && col < size ? darkModules[row * size + col] : false
    }
}

private struct PeersPayload: Decodable {
    let entries: [MyceliumFriend]
    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let dict = try? c.decode([String: MyceliumFriend].self) {
            entries = dict.map { k, v in v.id.isEmpty ? { var copy = v; copy.id = k; return copy }() : v }
        } else {
            entries = (try? c.decode([MyceliumFriend].self)) ?? []
        }
    }
}

// MARK: - Safety, Blocked Accounts & Community Review Codable Models

public struct MyceliumBlockedAccount: Identifiable, Codable, Equatable, Hashable, Sendable {
    public var id: String { rootId.isEmpty ? handle : rootId }
    @DecodableDefault<DecodableDefaults.EmptyString> public var rootId: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var handle: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var shortTag: String
    @DecodableDefault<DecodableDefaults.EmptyString> public var displayName: String
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var blockedAtMs: UInt64
    @DecodableDefault<DecodableDefaults.True> public var isBlocked: Bool
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var unblockedAtMs: UInt64
    @DecodableDefault<DecodableDefaults.ZeroUInt64> public var reblockAvailableAtMs: UInt64

    public init(
        rootId: String,
        handle: String = "",
        shortTag: String = "",
        displayName: String = "",
        blockedAtMs: UInt64 = 0,
        isBlocked: Bool = true,
        unblockedAtMs: UInt64 = 0,
        reblockAvailableAtMs: UInt64 = 0
    ) {
        self._rootId = .init(wrappedValue: rootId)
        self._handle = .init(wrappedValue: handle)
        self._shortTag = .init(wrappedValue: shortTag)
        self._displayName = .init(wrappedValue: displayName)
        self._blockedAtMs = .init(wrappedValue: blockedAtMs)
        self._isBlocked = .init(wrappedValue: isBlocked)
        self._unblockedAtMs = .init(wrappedValue: unblockedAtMs)
        self._reblockAvailableAtMs = .init(wrappedValue: reblockAvailableAtMs)
    }

    public func cooldownRemainingMs(nowMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000)) -> UInt64 {
        reblockAvailableAtMs > nowMs ? (reblockAvailableAtMs - nowMs) : 0
    }

    public func formattedCooldownLabel(nowMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000)) -> String? {
        let remMs = cooldownRemainingMs(nowMs: nowMs)
        guard remMs > 0 else { return nil }
        let totalMinutes = max(1, Int((remMs + 59_999) / 60_000))
        let hours = totalMinutes / 60
        let mins = totalMinutes % 60
        if hours > 0 && mins > 0 {
            return "\(hours)h \(mins)m remaining in 48h cooldown"
        } else if hours > 0 {
            return "\(hours)h remaining in 48h cooldown"
        } else {
            return "\(mins)m remaining in 48h cooldown"
        }
    }
}

public struct MyceliumTribunalPriorItem: Identifiable, Equatable, Hashable, Decodable, Sendable {
    public var id: String { caseId.isEmpty ? "\(category):\(excerpt)" : caseId }
    public var caseId: String
    public var category: String
    public var reachTier: Int
    public var timestampLabel: String
    public var excerpt: String

    enum CodingKeys: String, CodingKey {
        case caseId, id, category, reachTier, sentenceTier, timestampLabel, timestamp, verdictAtMs, excerpt, summary
    }

    public init(caseId: String = "", category: String = "", reachTier: Int = 1, timestampLabel: String = "", excerpt: String = "") {
        self.caseId = caseId
        self.category = category
        self.reachTier = reachTier
        self.timestampLabel = timestampLabel
        self.excerpt = excerpt
    }

    public init(from decoder: Decoder) throws {
        if let single = try? decoder.singleValueContainer(), let text = try? single.decode(String.self) {
            self.caseId = ""
            self.category = ""
            self.reachTier = 1
            self.timestampLabel = ""
            self.excerpt = text
            return
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let cid = (try? c.decodeIfPresent(String.self, forKey: .caseId)) ?? ""
        let rawId = (try? c.decodeIfPresent(String.self, forKey: .id)) ?? ""
        self.caseId = !cid.isEmpty ? cid : rawId
        self.category = (try? c.decodeIfPresent(String.self, forKey: .category)) ?? ""
        self.reachTier = (try? c.decodeIfPresent(Int.self, forKey: .reachTier))
            ?? (try? c.decodeIfPresent(Int.self, forKey: .sentenceTier))
            ?? 1
        let explicitTs = (try? c.decodeIfPresent(String.self, forKey: .timestampLabel))
            ?? (try? c.decodeIfPresent(String.self, forKey: .timestamp))
            ?? ""
        if !explicitTs.isEmpty {
            self.timestampLabel = explicitTs
        } else if let verdictMs = try? c.decodeIfPresent(UInt64.self, forKey: .verdictAtMs), verdictMs > 0 {
            let fmt = DateFormatter()
            fmt.dateStyle = .medium
            fmt.timeStyle = .none
            self.timestampLabel = fmt.string(from: Date(timeIntervalSince1970: TimeInterval(verdictMs) / 1000.0))
        } else {
            self.timestampLabel = ""
        }
        self.excerpt = (try? c.decodeIfPresent(String.self, forKey: .excerpt))
            ?? (try? c.decodeIfPresent(String.self, forKey: .summary))
            ?? ""
    }
}

public struct MyceliumTribunalPriorSummary: Equatable, Hashable, Decodable, Sendable {
    public var priorCount: Int
    public var categories: [String]
    public var highestReachTier: Int
    public var summaryText: String
    public var records: [MyceliumTribunalPriorItem]

    enum CodingKeys: String, CodingKey {
        case priorCount, totalPriorIndictments, effectivePriorStrikes, indictmentCount, count
        case categories, priorCategories
        case highestReachTier, highestTier, maxReachTier
        case summaryText, summary, text, label
        case records, excerpts, priorIndictments, items
    }

    public init(
        priorCount: Int = 0,
        categories: [String] = [],
        highestReachTier: Int = 0,
        summaryText: String = "",
        records: [MyceliumTribunalPriorItem] = []
    ) {
        self.priorCount = priorCount
        self.categories = categories
        self.highestReachTier = highestReachTier
        self.summaryText = summaryText
        self.records = records
    }

    public init(from decoder: Decoder) throws {
        if let single = try? decoder.singleValueContainer(), let text = try? single.decode(String.self) {
            self.priorCount = 0
            self.categories = []
            self.highestReachTier = 0
            self.summaryText = text
            self.records = []
            return
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let recs = (try? c.decodeIfPresent([MyceliumTribunalPriorItem].self, forKey: .records))
            ?? (try? c.decodeIfPresent([MyceliumTribunalPriorItem].self, forKey: .excerpts))
            ?? (try? c.decodeIfPresent([MyceliumTribunalPriorItem].self, forKey: .priorIndictments))
            ?? (try? c.decodeIfPresent([MyceliumTribunalPriorItem].self, forKey: .items))
            ?? []
        self.records = recs
        let decodedCount = (try? c.decodeIfPresent(Int.self, forKey: .priorCount))
            ?? (try? c.decodeIfPresent(Int.self, forKey: .totalPriorIndictments))
            ?? (try? c.decodeIfPresent(Int.self, forKey: .effectivePriorStrikes))
            ?? (try? c.decodeIfPresent(Int.self, forKey: .indictmentCount))
            ?? (try? c.decodeIfPresent(Int.self, forKey: .count))
        self.priorCount = decodedCount ?? recs.count
        let explicitCats = (try? c.decodeIfPresent([String].self, forKey: .categories))
            ?? (try? c.decodeIfPresent([String].self, forKey: .priorCategories))
            ?? []
        if !explicitCats.isEmpty {
            self.categories = explicitCats
        } else {
            var derivedCats: [String] = []
            for r in recs where !r.category.isEmpty && !derivedCats.contains(r.category) {
                derivedCats.append(r.category)
            }
            self.categories = derivedCats
        }
        self.highestReachTier = (try? c.decodeIfPresent(Int.self, forKey: .highestReachTier))
            ?? (try? c.decodeIfPresent(Int.self, forKey: .highestTier))
            ?? (try? c.decodeIfPresent(Int.self, forKey: .maxReachTier))
            ?? (recs.map(\.reachTier).max() ?? 0)
        self.summaryText = (try? c.decodeIfPresent(String.self, forKey: .summaryText))
            ?? (try? c.decodeIfPresent(String.self, forKey: .summary))
            ?? (try? c.decodeIfPresent(String.self, forKey: .text))
            ?? (try? c.decodeIfPresent(String.self, forKey: .label))
            ?? ""
    }
}

public struct MyceliumTribunalTranscriptItem: Identifiable, Equatable, Hashable, Decodable, Sendable {
    public var id: String
    public var speakerLabel: String
    public var isRespondent: Bool
    public var isTarget: Bool
    public var body: String
    public var timestampLabel: String
    public var isWithheld: Bool
    public var mediaLabel: String
    public var mediaDataUrl: String?
    public var mediaMime: String?
    public var mediaKind: String?
    public var mediaFilename: String?

    enum CodingKeys: String, CodingKey {
        case id, entityId, speakerLabel, speaker, authorLabel, participantLabel, actorLabel, role
        case isRespondent, isTarget, isReported, isFlagged
        case body, scrubbedText, text, placeholder, timestampLabel, timestamp, hlcPhysicalMs
        case isWithheld, withheld, isAbsenceStub, omittedMedia, kind
        case mediaLabel, mediaDataUrl, mediaMime, mediaKind, mediaFilename
    }

    public init(
        id: String,
        speakerLabel: String,
        isRespondent: Bool = false,
        isTarget: Bool = false,
        body: String = "",
        timestampLabel: String = "",
        isWithheld: Bool = false,
        mediaLabel: String = "normal",
        mediaDataUrl: String? = nil,
        mediaMime: String? = nil,
        mediaKind: String? = nil,
        mediaFilename: String? = nil
    ) {
        self.id = id
        self.speakerLabel = speakerLabel
        self.isRespondent = isRespondent
        self.isTarget = isTarget
        self.body = body
        self.timestampLabel = timestampLabel
        self.isWithheld = isWithheld
        self.mediaLabel = mediaLabel
        self.mediaDataUrl = mediaDataUrl
        self.mediaMime = mediaMime
        self.mediaKind = mediaKind
        self.mediaFilename = mediaFilename
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let rawId = (try? c.decodeIfPresent(String.self, forKey: .id)) ?? ""
        let entityId = (try? c.decodeIfPresent(String.self, forKey: .entityId)) ?? ""
        let rawBody = (try? c.decodeIfPresent(String.self, forKey: .body))
            ?? (try? c.decodeIfPresent(String.self, forKey: .scrubbedText))
            ?? (try? c.decodeIfPresent(String.self, forKey: .text))
            ?? (try? c.decodeIfPresent(String.self, forKey: .placeholder))
            ?? ""
        let rawSpeaker = (try? c.decodeIfPresent(String.self, forKey: .speakerLabel))
            ?? (try? c.decodeIfPresent(String.self, forKey: .speaker))
            ?? (try? c.decodeIfPresent(String.self, forKey: .authorLabel))
            ?? (try? c.decodeIfPresent(String.self, forKey: .participantLabel))
            ?? (try? c.decodeIfPresent(String.self, forKey: .actorLabel))
            ?? (try? c.decodeIfPresent(String.self, forKey: .role))
            ?? ""
        let explicitResp = (try? c.decodeIfPresent(Bool.self, forKey: .isRespondent))
        let inferredResp = explicitResp ?? (rawSpeaker.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "respondent")
        let cleanSpeaker: String = {
            let trimmed = rawSpeaker.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix("@") {
                return inferredResp ? "Respondent" : "Participant A"
            }
            return trimmed
        }()
        self.isRespondent = inferredResp
        self.speakerLabel = cleanSpeaker
        self.isTarget = (try? c.decodeIfPresent(Bool.self, forKey: .isTarget))
            ?? (try? c.decodeIfPresent(Bool.self, forKey: .isReported))
            ?? (try? c.decodeIfPresent(Bool.self, forKey: .isFlagged))
            ?? false
        self.body = rawBody
        let explicitTs = (try? c.decodeIfPresent(String.self, forKey: .timestampLabel))
            ?? (try? c.decodeIfPresent(String.self, forKey: .timestamp))
            ?? ""
        if !explicitTs.isEmpty {
            self.timestampLabel = explicitTs
        } else if let hlcMs = try? c.decodeIfPresent(UInt64.self, forKey: .hlcPhysicalMs), hlcMs > 0 {
            let fmt = DateFormatter()
            fmt.dateStyle = .short
            fmt.timeStyle = .short
            self.timestampLabel = fmt.string(from: Date(timeIntervalSince1970: TimeInterval(hlcMs) / 1000.0))
        } else {
            self.timestampLabel = ""
        }
        let rawMediaLabel = ((try? c.decodeIfPresent(String.self, forKey: .mediaLabel)) ?? "normal")
            .trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let rawKind = ((try? c.decodeIfPresent(String.self, forKey: .kind)) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let hasOmittedMedia = c.contains(.omittedMedia) && ((try? c.decodeNil(forKey: .omittedMedia)) == false)
        let withheldFlag = (try? c.decodeIfPresent(Bool.self, forKey: .isWithheld))
            ?? (try? c.decodeIfPresent(Bool.self, forKey: .withheld))
            ?? (try? c.decodeIfPresent(Bool.self, forKey: .isAbsenceStub))
            ?? false
        let resolvedWithheld = withheldFlag
            || hasOmittedMedia
            || rawMediaLabel == "withheld"
            || rawKind.contains("withheld")
            || rawKind.contains("absence")
        self.isWithheld = resolvedWithheld
        self.mediaLabel = resolvedWithheld ? "withheld" : (rawMediaLabel.isEmpty ? "normal" : rawMediaLabel)
        self.mediaDataUrl = resolvedWithheld ? nil : (try? c.decodeIfPresent(String.self, forKey: .mediaDataUrl))
        self.mediaMime = try? c.decodeIfPresent(String.self, forKey: .mediaMime)
        self.mediaKind = try? c.decodeIfPresent(String.self, forKey: .mediaKind)
        self.mediaFilename = try? c.decodeIfPresent(String.self, forKey: .mediaFilename)
        self.id = !rawId.isEmpty ? rawId : (!entityId.isEmpty ? entityId : "\(cleanSpeaker):\(self.timestampLabel):\(rawBody.prefix(24))")
    }
}

public enum TribunalCasePhase: Equatable, Sendable {
    case blindFactFinding
    case sentencing(priorSummary: MyceliumTribunalPriorSummary?)
    case submitted
}

public struct MyceliumTribunalCase: Identifiable, Equatable, Decodable, Sendable {
    public var id: String { caseId }
    public var caseId: String
    public var primaryCategory: String
    public var categories: [String]
    public var reportCount: Int
    public var casePhase: TribunalCasePhase
    public var phase1Choice: String?
    public var transcript: [MyceliumTribunalTranscriptItem]

    public var phase: Int {
        switch casePhase {
        case .blindFactFinding: return 1
        case .sentencing: return 2
        case .submitted: return 3
        }
    }

    public var completed: Bool {
        if case .submitted = casePhase { return true }
        return false
    }

    public var unlockedPriorSummary: MyceliumTribunalPriorSummary? {
        if case .sentencing(let summary) = casePhase { return summary }
        return nil
    }

    enum CodingKeys: String, CodingKey {
        case caseId, id, primaryEntityId, category, primaryCategory, categories, categoryDistribution
        case reportCount, phase, myPhase1Choice, phase1Choice, phase1Locked, requiresPhase2, completed, phase2Committed
        case transcript, entries, evidence, messages, priorSummary
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let cid = (try? c.decodeIfPresent(String.self, forKey: .caseId)) ?? ""
        let rawId = (try? c.decodeIfPresent(String.self, forKey: .id)) ?? ""
        self.caseId = !cid.isEmpty ? cid : rawId
        let cat = (try? c.decodeIfPresent(String.self, forKey: .primaryCategory))
            ?? (try? c.decodeIfPresent(String.self, forKey: .category))
            ?? ""
        var cats = (try? c.decodeIfPresent([String].self, forKey: .categories)) ?? []
        if let dist = try? c.decodeIfPresent([String: Int].self, forKey: .categoryDistribution), cats.isEmpty {
            cats = dist.sorted { $0.value > $1.value }.map(\.key)
        }
        if cats.isEmpty && !cat.isEmpty { cats = [cat] }
        self.categories = cats
        self.primaryCategory = !cat.isEmpty ? cat : (cats.first ?? "conduct")
        self.reportCount = (try? c.decodeIfPresent(Int.self, forKey: .reportCount)) ?? 0
        let decodedPhase = (try? c.decodeIfPresent(Int.self, forKey: .phase)) ?? 1
        let rawChoice = ((try? c.decodeIfPresent(String.self, forKey: .myPhase1Choice))
            ?? (try? c.decodeIfPresent(String.self, forKey: .phase1Choice)))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        let locked = (try? c.decodeIfPresent(Bool.self, forKey: .phase1Locked)) ?? false
        self.phase1Choice = (rawChoice?.isEmpty == false) ? rawChoice : nil
        let isCompleted = (try? c.decodeIfPresent(Bool.self, forKey: .completed))
            ?? (try? c.decodeIfPresent(Bool.self, forKey: .phase2Committed))
            ?? false
        // Bifurcated Rule 404(b) Blind Gate: Phase 2 unlocks ONLY when `decodedPhase >= 2` or
        // Phase 1 is irreversibly locked with `"indict"`. Never retain `priorSummary` in Phase 1.
        let isPhase2 = decodedPhase >= 2 || (locked && rawChoice == "indict")
        if isCompleted {
            self.casePhase = .submitted
        } else if isPhase2 {
            let summary = try? c.decodeIfPresent(MyceliumTribunalPriorSummary.self, forKey: .priorSummary)
            self.casePhase = .sentencing(priorSummary: summary)
        } else {
            self.casePhase = .blindFactFinding
        }
        let primaryEntityId = ((try? c.decodeIfPresent(String.self, forKey: .primaryEntityId)) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        var decodedTranscript = (try? c.decodeIfPresent([MyceliumTribunalTranscriptItem].self, forKey: .transcript))
            ?? (try? c.decodeIfPresent([MyceliumTribunalTranscriptItem].self, forKey: .entries))
            ?? (try? c.decodeIfPresent([MyceliumTribunalTranscriptItem].self, forKey: .evidence))
            ?? (try? c.decodeIfPresent([MyceliumTribunalTranscriptItem].self, forKey: .messages))
            ?? []
        if !primaryEntityId.isEmpty && !decodedTranscript.contains(where: \.isTarget) {
            for idx in decodedTranscript.indices where decodedTranscript[idx].id == primaryEntityId {
                decodedTranscript[idx].isTarget = true
            }
        }
        self.transcript = decodedTranscript
    }
}

public struct MyceliumAccountReviewNotice: Identifiable, Equatable, Decodable, Sendable {
    public var id: String { caseId }
    public var caseId: String
    public var status: String
    public var categories: [String]
    public var reachTier: Int
    public var expiresAtMs: UInt64
    public var summary: String
    public var withheldCount: Int
    public var transcript: [MyceliumTribunalTranscriptItem]

    private struct CategoryCountEntry: Decodable {
        var category: String?
        var count: Int?
    }

    enum CodingKeys: String, CodingKey {
        case caseId, id, dossierId, primaryEntityId, status, verdict
        case category, categories, categoryDistribution, categoryCounts
        case reachTier, sentenceTier, expiresAtMs
        case summary, description, withheldCount, absenceStubCount, absenceCommitments
        case transcript, entries, evidence
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let cid = (try? c.decodeIfPresent(String.self, forKey: .caseId))
            ?? (try? c.decodeIfPresent(String.self, forKey: .dossierId))
            ?? (try? c.decodeIfPresent(String.self, forKey: .id))
            ?? UUID().uuidString
        self.caseId = cid
        self.status = (try? c.decodeIfPresent(String.self, forKey: .status))
            ?? (try? c.decodeIfPresent(String.self, forKey: .verdict))
            ?? "under_review"
        var cats = (try? c.decodeIfPresent([String].self, forKey: .categories)) ?? []
        if let dist = try? c.decodeIfPresent([String: Int].self, forKey: .categoryDistribution), cats.isEmpty {
            cats = dist.sorted { $0.value > $1.value }.map(\.key)
        }
        if let counts = try? c.decodeIfPresent([CategoryCountEntry].self, forKey: .categoryCounts), cats.isEmpty {
            cats = counts
                .sorted { ($0.count ?? 0) > ($1.count ?? 0) }
                .compactMap { ($0.category ?? "").trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
        }
        if let single = try? c.decodeIfPresent(String.self, forKey: .category), !single.isEmpty, cats.isEmpty {
            cats = [single]
        }
        self.categories = cats
        self.reachTier = (try? c.decodeIfPresent(Int.self, forKey: .reachTier))
            ?? (try? c.decodeIfPresent(Int.self, forKey: .sentenceTier))
            ?? 0
        self.expiresAtMs = (try? c.decodeIfPresent(UInt64.self, forKey: .expiresAtMs)) ?? 0
        self.summary = (try? c.decodeIfPresent(String.self, forKey: .summary))
            ?? (try? c.decodeIfPresent(String.self, forKey: .description))
            ?? ""
        let primaryEntityId = ((try? c.decodeIfPresent(String.self, forKey: .primaryEntityId)) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        var decodedTranscript = (try? c.decodeIfPresent([MyceliumTribunalTranscriptItem].self, forKey: .transcript))
            ?? (try? c.decodeIfPresent([MyceliumTribunalTranscriptItem].self, forKey: .entries))
            ?? (try? c.decodeIfPresent([MyceliumTribunalTranscriptItem].self, forKey: .evidence))
            ?? []
        if !primaryEntityId.isEmpty && !decodedTranscript.contains(where: \.isTarget) {
            for idx in decodedTranscript.indices where decodedTranscript[idx].id == primaryEntityId {
                decodedTranscript[idx].isTarget = true
            }
        }
        self.transcript = decodedTranscript
        let explicitWithheld = (try? c.decodeIfPresent(Int.self, forKey: .withheldCount))
            ?? (try? c.decodeIfPresent(Int.self, forKey: .absenceStubCount))
        let absenceCommitmentsCount = ((try? c.decodeIfPresent([String].self, forKey: .absenceCommitments)) ?? []).count
        self.withheldCount = explicitWithheld ?? max(absenceCommitmentsCount, decodedTranscript.filter(\.isWithheld).count)
    }
}

public struct MyceliumTribunalInbox: Equatable, Decodable, Sendable {
    public var accountNotices: [MyceliumAccountReviewNotice]
    public var pendingReviews: [MyceliumTribunalCase]

    enum CodingKeys: String, CodingKey {
        case accountNotices, notices, discoveryNotices, myNotices, respondentCases
        case pendingBallots, pendingReviews, cases, pendingCases, reviews, inbox
    }

    public init(accountNotices: [MyceliumAccountReviewNotice] = [], pendingReviews: [MyceliumTribunalCase] = []) {
        self.accountNotices = accountNotices
        self.pendingReviews = pendingReviews
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.accountNotices = (try? c.decodeIfPresent([MyceliumAccountReviewNotice].self, forKey: .accountNotices))
            ?? (try? c.decodeIfPresent([MyceliumAccountReviewNotice].self, forKey: .notices))
            ?? (try? c.decodeIfPresent([MyceliumAccountReviewNotice].self, forKey: .discoveryNotices))
            ?? (try? c.decodeIfPresent([MyceliumAccountReviewNotice].self, forKey: .myNotices))
            ?? (try? c.decodeIfPresent([MyceliumAccountReviewNotice].self, forKey: .respondentCases))
            ?? []
        self.pendingReviews = ((try? c.decodeIfPresent([MyceliumTribunalCase].self, forKey: .pendingBallots))
            ?? (try? c.decodeIfPresent([MyceliumTribunalCase].self, forKey: .pendingReviews))
            ?? (try? c.decodeIfPresent([MyceliumTribunalCase].self, forKey: .cases))
            ?? (try? c.decodeIfPresent([MyceliumTribunalCase].self, forKey: .pendingCases))
            ?? (try? c.decodeIfPresent([MyceliumTribunalCase].self, forKey: .reviews))
            ?? (try? c.decodeIfPresent([MyceliumTribunalCase].self, forKey: .inbox))
            ?? []).filter { !$0.completed }
    }
}

public struct MyceliumReportSubmitOutcome: Equatable, Sendable {
    public let ok: Bool
    public let crisisSupport: Bool
    public let errorMessage: String?
}

public struct MyceliumPhase1VoteOutcome: Equatable, Sendable {
    public let ok: Bool
    public let unlockedPhase2: Bool
    public let priorSummary: MyceliumTribunalPriorSummary?
    public let errorMessage: String?
}

private struct InitialStatePayload: Decodable {
    var localHandle: String?, canonicalHandle: String?, localCanonicalHandle: String?, shareUrl: String?, appInstallerUrl: String?, appVersion: String?
    var localPeerId: String?, localRootId: String?, rootId: String?, localProfile: MyceliumUserProfile?
    var deviceId: String?, deviceEpoch: Int64?, linkedDevices: [LinkedDeviceItem]?
    var relayAddrs: [String]?, connectedPeers: [MyceliumFriend]?, peers: PeersPayload?
    var followedAuthors: [MyceliumFriend]?, mutedHandles: [String]?, mutedRootIds: [String]?
    var blockedRootIds: [String]?, blockedAccounts: [MyceliumBlockedAccount]?
    var reviewOptedIn: Bool?, pendingReviewCount: Int?
    var myReachRestrictionTier: Int?, myRestrictionExpiresAtMs: UInt64?
    var posts: [MyceliumFeedPost]?, conversations: [MyceliumConversation]?, archivedConversations: [MyceliumConversation]?
    var chatMessages: [MyceliumChatMessage]?, gatherings: [MyceliumEventItem]?, introductions: [MyceliumFriendIntroduction]?
    var pendingFriendInvites: [PendingFriendInviteItem]?, pendingGroupInductions: [PendingGroupInductionItem]?
    var groups: [MyceliumGroupSummary]?, localBoardOptedIn: Bool?, localDefaultPseudonymous: Bool?, airshare: MyceliumAirShareState?
    var privacySettings: MyceliumPrivacySettings?, emojiPreferences: MyceliumEmojiPreferences?
}

private struct RuntimeEventDto: Decodable, Sendable {
    var type: String?, dedupeKey: String?, category: String?, title: String?, body: String?
    var conversationId: String?, postId: String?, eventId: String?, targetPeerId: String?
}

private struct PollEventsPayload: Decodable, Sendable { var ok: Bool?, events: [RuntimeEventDto]? }

// MARK: - Low-Level Panic-Safe C-FFI Bridge (`mycelium_apple_ffi.h`)

public enum MyceliumFFIBridge {
    @inline(__always)
    private static func consumeCString(_ rawPtr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr = rawPtr else { return "{\"ok\":false,\"error\":\"Something went wrong. Please try again.\"}" }
        defer { mycelium_apple_string_free(ptr) }
        return String(cString: ptr)
    }

    public static func initNode(dataDir: String, handle: String, capabilities: AppleHardwareCapabilities, udpBindAddr: String = "0.0.0.0:0") -> [String: Any] {
        let jsonStr = dataDir.withCString { dirPtr in
            handle.withCString { hPtr in
                udpBindAddr.withCString { bPtr in
                    consumeCString(mycelium_apple_init_node(dirPtr, hPtr, capabilities.platformCode, capabilities.osMajor, capabilities.isSimulator, capabilities.hasSecureEnclave, capabilities.hasAppAttest, bPtr))
                }
            }
        }
        return parseJsonObject(jsonStr)
    }

    public static func dispatchIpcData(windowLabel: String, command: String, payload: [String: Any] = [:]) -> Data {
        let payloadData = (try? JSONSerialization.data(withJSONObject: payload)) ?? Data("{}".utf8)
        let payloadString = String(data: payloadData, encoding: .utf8) ?? "{}"
        return Data(windowLabel.withCString { w in
            command.withCString { c in payloadString.withCString { p in consumeCString(mycelium_apple_dispatch_ipc(w, c, p)) } }
        }.utf8)
    }

    public static func dispatchIpc(windowLabel: String, command: String, payload: [String: Any] = [:]) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: dispatchIpcData(windowLabel: windowLabel, command: command, payload: payload)) as? [String: Any])
            ?? ["ok": false, "error": "Something went wrong. Please try again."]
    }

    private static func decodeEventsPayload(_ rawJson: String) -> [RuntimeEventDto] {
        let data = Data(rawJson.utf8)
        if let wrapped = try? JSONDecoder().decode(PollEventsPayload.self, from: data), wrapped.ok == true { return wrapped.events ?? [] }
        return (try? JSONDecoder().decode([RuntimeEventDto].self, from: data)) ?? []
    }

    fileprivate static func pollEventsTyped(maxEvents: Int = 32) -> [RuntimeEventDto] {
        decodeEventsPayload(consumeCString(mycelium_apple_poll_events(max(1, min(128, maxEvents)))))
    }

    fileprivate static func waitEventsTyped(maxEvents: Int = 32, timeoutMs: UInt64 = 30_000) -> [RuntimeEventDto] {
        decodeEventsPayload(consumeCString(mycelium_apple_wait_events(max(1, min(128, maxEvents)), timeoutMs)))
    }

    public static func encodeQrMatrix(_ text: String) -> QrMatrixPayload? {
        let obj = parseJsonObject(text.withCString { consumeCString(mycelium_apple_encode_qr_matrix($0)) })
        guard (obj["ok"] as? Bool) == true, let size = obj["size"] as? Int, let version = obj["version"] as? Int,
              let bits = obj["modules"] as? String, bits.count == size * size else { return nil }
        return QrMatrixPayload(version: version, size: size, quietZone: (obj["quietZone"] as? Int) ?? 4, darkModules: bits.utf8.map { $0 == UInt8(ascii: "1") })
    }

    public static func decodeQrLuminance(baseAddress: UnsafePointer<UInt8>, bufferLength: Int, width: Int, height: Int, rowStride: Int) -> String? {
        guard bufferLength > 0, width > 0, height > 0, rowStride >= width else { return nil }
        let obj = parseJsonObject(consumeCString(mycelium_apple_decode_qr_luminance(baseAddress, bufferLength, width, height, rowStride)))
        guard (obj["ok"] as? Bool) == true, (obj["decoded"] as? Bool) == true, let text = obj["text"] as? String, !text.isEmpty else { return nil }
        return text
    }

    public static func classifySecurity(capabilities: AppleHardwareCapabilities) -> [String: Any] {
        parseJsonObject(consumeCString(mycelium_apple_classify_security(capabilities.platformCode, capabilities.osMajor, capabilities.isSimulator, capabilities.hasSecureEnclave, capabilities.hasAppAttest)))
    }

    public static func encodeSonicPcm(uri: String) -> Data? {
        let obj = parseJsonObject(uri.withCString { consumeCString(mycelium_apple_encode_sonic_pcm($0)) })
        guard (obj["ok"] as? Bool) == true, let b64 = obj["pcm16LeBase64"] as? String else { return nil }
        return Data(base64Encoded: b64)
    }

    public static func decodeSonicPcm(samples: [Int16], sampleRateHz: UInt32 = 48_000) -> String? {
        guard !samples.isEmpty else { return nil }
        let jsonStr = samples.withUnsafeBufferPointer { buf -> String in
            guard let base = buf.baseAddress else { return "{}" }
            return consumeCString(mycelium_apple_decode_sonic_pcm(base, buf.count, sampleRateHz))
        }
        let obj = parseJsonObject(jsonStr)
        guard (obj["ok"] as? Bool) == true, (obj["decoded"] as? Bool) == true, let text = obj["text"] as? String, !text.isEmpty else { return nil }
        return text
    }

    public static func isEligibleInterface(_ name: String) -> Bool { name.withCString { mycelium_apple_is_eligible_interface($0) } }

    public static func enableBleBearer() -> [String: Any] {
        parseJsonObject(consumeCString(mycelium_apple_enable_ble_bearer()))
    }

    public static func injectBlePacket(bleLinkIdHex: String, packet: Data = Data()) -> [String: Any] {
        let jsonStr = bleLinkIdHex.withCString { hexPtr in
            packet.withUnsafeBytes { rawBuf -> String in
                let base = rawBuf.bindMemory(to: UInt8.self).baseAddress
                return consumeCString(mycelium_apple_inject_ble_packet(hexPtr, base, rawBuf.count))
            }
        }
        return parseJsonObject(jsonStr)
    }

    public static func drainBlePackets(maxPackets: Int = 16) -> [[String: Any]] {
        let obj = parseJsonObject(consumeCString(mycelium_apple_drain_ble_packets(max(1, min(64, maxPackets)))))
        return (obj["packets"] as? [[String: Any]]) ?? []
    }

    @discardableResult
    public static func notifyBlePeerDisconnected(bleLinkIdHex: String) -> Bool {
        bleLinkIdHex.withCString { mycelium_apple_notify_ble_peer_disconnected($0) }
    }

    @discardableResult
    public static func notifyBleBearerReset() -> Bool {
        mycelium_apple_notify_ble_bearer_reset()
    }

    public static func peripheralCommand(op: String, payload: [String: Any] = [:]) -> [String: Any] {
        let payloadData = (try? JSONSerialization.data(withJSONObject: payload)) ?? Data("{}".utf8)
        let payloadString = String(data: payloadData, encoding: .utf8) ?? "{}"
        let jsonStr = op.withCString { opPtr in
            payloadString.withCString { payloadPtr in
                consumeCString(mycelium_peripheral_command_json(opPtr, payloadPtr))
            }
        }
        return parseJsonObject(jsonStr)
    }

    @inline(__always)
    public static func jsonUInt64(_ dict: [String: Any], _ key: String) -> UInt64? {
        (dict[key] as? NSNumber)?.uint64Value
    }

    @inline(__always)
    public static func jsonUInt16(_ dict: [String: Any], _ key: String) -> UInt16? {
        (dict[key] as? NSNumber)?.uint16Value
    }

    @inline(__always)
    public static func jsonBool(_ dict: [String: Any], _ key: String, default fallback: Bool = false) -> Bool {
        if let b = dict[key] as? Bool { return b }
        return (dict[key] as? NSNumber)?.boolValue ?? fallback
    }

    @inline(__always)
    public static func jsonFloat(_ dict: [String: Any], _ key: String, default fallback: Float = 0.0) -> Float {
        (dict[key] as? NSNumber)?.floatValue ?? fallback
    }

    private static func parseJsonObject(_ raw: String) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any]) ?? ["ok": false, "error": "Something went wrong. Please try again."]
    }
}

// MARK: - Thin MainActor Presenter Store

@MainActor
public final class MyceliumStore: NSObject, ObservableObject, UNUserNotificationCenterDelegate {
    @Published public var isNodeReady = false
    @Published public var hasCompletedOnboarding: Bool
    @Published public var appearanceMode: MyceliumAppearanceMode {
        didSet { UserDefaults.standard.set(appearanceMode.rawValue, forKey: "mycelium.appearance") }
    }
    @Published public var showNotificationCategoriesSheet = false
    @Published public var notificationCategoryStates: [String: Bool] = [:]
    @Published public var navStack = NavBackStack(root: .home)
    @Published public var isSearchActive = false
    @Published public var searchQuery = ""
    @Published public var homeRelayAddr = ""
    @Published public var profile = MyceliumUserProfile()
    @Published public var localPeerId = ""
    @Published public var localRootId = ""
    @Published public var rootId = ""
    @Published public var deviceId = ""
    @Published public var deviceEpoch: Int64 = 0
    @Published public var linkedDevices: [LinkedDeviceItem] = []
    @Published public var lastRestoreError: String? = nil
    @Published public var localWallNotes: [MyceliumWallNote] = []
    @Published public var friends: [MyceliumFriend] = []
    @Published public var introductions: [MyceliumFriendIntroduction] = []
    @Published public var pendingFriendInvites: [PendingFriendInviteItem] = []
    @Published public var pendingGroupInductions: [PendingGroupInductionItem] = []
    @Published public var friendsSubcategory: MyceliumFriendsSubcategory = .all
    @Published public var friendsSection: MyceliumFriendsTopSection = .friends
    @Published public var groups: [MyceliumGroupSummary] = []
    @Published public var localBoardOptedIn: Bool = true
    @Published public var localDefaultPseudonymous: Bool = true
    @Published public var airshareState = MyceliumAirShareState()
    @Published public var airshareQrMatrix: QrMatrixPayload?
    @Published public var pendingAirShareQrUri: String?
    @Published public var posts: [MyceliumFeedPost] = []
    @Published public var conversations: [MyceliumConversation] = []
    @Published public var archivedConversations: [MyceliumConversation] = []
    @Published public var draftConversation: MyceliumConversation?
    @Published public var selectedConversationId = "" {
        didSet {
            if oldValue != selectedConversationId {
                visibleUpToTimestampMs = nil
                focusDebounceTask?.cancel()
            }
            syncUiFocusState()
        }
    }
    @Published public var chatMessages: [MyceliumChatMessage] = []
    @Published public var events: [MyceliumEventItem] = []
    @Published public var focusedEventId: String? = nil
    @Published public var mutedHandles: Set<String> = []
    @Published public var mutedRootIds: Set<String> = []
    @Published public var blockedRootIds: Set<String> = []
    @Published public var blockedAccounts: [MyceliumBlockedAccount] = []
    @Published public var reviewOptedIn: Bool = false
    @Published public var pendingReviewCount: Int = 0
    @Published public var myReachRestrictionTier: Int = 0
    @Published public var myRestrictionExpiresAtMs: UInt64 = 0
    @Published public var showCommunityReviewSheet: Bool = false
    @Published public var tribunalInbox = MyceliumTribunalInbox()
    @Published public var privacySettings = MyceliumPrivacySettings()
    @Published public var emojiPreferences = MyceliumEmojiPreferences()
    @Published public var searchResults = MyceliumSearchResults()
    @Published public var activeTab: MyceliumNavTab = .home {
        didSet { if oldValue != activeTab { syncUiFocusState() } }
    }
    @Published public var selectedProfileId = "local"
    @Published public var selectedFriendProfileId: String? = nil
    @Published public var transientProfilePreviews: [String: MyceliumFriend] = [:]
    @Published public var activeThreadPostId: String?
    @Published public var activeThread: MyceliumPostThread?
    @Published public var threadCacheByPostId: [String: MyceliumPostThread] = [:]
    @Published public var failedThreadPostIds: Set<String> = []
    @Published public var modalDismissEpoch: Int = 0
    @Published public var lightboxMediaUrl: String?
    @Published public var toastMessage: String?
    @Published public var currentInviteUri = ""
    @Published public var currentInviteQr: QrMatrixPayload?
    @Published public var inviteShareUrl = ""
    @Published public var appInstallerUrl = ""
    @Published public var runtimeAppVersion = ""
    @Published public var localBleLinkIdHex = ""
    @Published public var pendingDeferredInviteUri: String?
    @Published public var calmDeviceProtectionStatus = "Protected by your device"
    @Published public var lastFriendConnectedName: String?
    @Published public var lastConnectedFriendId: String?
    @Published public var lastPairError: String? = nil
    @Published public var lastCheckinError: String? = nil
    @Published public var unlockingVenueEventIds: Set<String> = []

    private static let deferredInviteDefaultsKey = "mycelium.deferredInviteUri"
    private static let nonUiBackgroundEventTypes: Set<String> = ["backup_shard_stored", "backup_parcel_stored", "content_parcel_stored"]
    private let bridgeQueue = DispatchQueue(label: "org.mycelium.apple.ffi", qos: .userInitiated)
    private let eventWaiterQueue = DispatchQueue(label: "net.mycelium.ffi.event-waiter", qos: .utility)
    private var pendingPostUri: String?, pendingInviteUri: String?, pendingAirShareUri: String?
    private var pollingTask: Task<Void, Never>?, inFlightRefreshTask: Task<Void, Never>?
    private var focusDebounceTask: Task<Void, Never>?
    private var bleDrainTask: Task<Void, Never>?
    private var bleDrainBurstEpoch: UInt64 = 0
    private var bleLifecycleSyncTask: Task<Void, Never>?
    private var bleLifecycleSyncDirty: Bool = false
    private var airShareReceiveExpiryTask: Task<Void, Never>?
    private var activeProximitySessionCount: Int = 0
    private var accountSessionEpoch: UInt64 = 0
    private var refreshEpoch: UInt64 = 0
    private var searchEpoch: UInt64 = 0
    private var threadEpoch: UInt64 = 0
    private var inviteTicketEpoch: UInt64 = 0
    private var isAccountTransitionInFlight: Bool = false
    private var perAccountMutationTasks: [UUID: Task<Void, Never>] = [:]
    private var inFlightOptimisticMessages: [String: MyceliumChatMessage] = [:]
    private var refreshPendingAfterInFlight = false, pendingForegroundRefresh = false, appForegroundActive = true
    private var visibleUpToTimestampMs: Int64? = nil
    private var isSyncingNavState = false
    private var lastEncodedAirShareQrUri = ""
    private var airShareQrEncodeEpoch: UInt64 = 0

    public override init() {
        self.appearanceMode = MyceliumAppearanceMode.fromStored(UserDefaults.standard.string(forKey: "mycelium.appearance"))
        var initialCategories: [String: Bool] = [:]
        for spec in MyceliumNotificationCategorySpec.allCategories {
            let key = MyceliumNotificationCategorySpec.defaultsKey(for: spec.id)
            initialCategories[spec.id] = UserDefaults.standard.object(forKey: key) == nil ? true : UserDefaults.standard.bool(forKey: key)
        }
        self.notificationCategoryStates = initialCategories
        self.hasCompletedOnboarding = false
        let storedDeferred = UserDefaults.standard.string(forKey: Self.deferredInviteDefaultsKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.pendingDeferredInviteUri = storedDeferred.isEmpty ? nil : storedDeferred
        super.init()
        UNUserNotificationCenter.current().delegate = self
        configureBleMeshCallbacks()
    }

    public var canNavigateBack: Bool { navStack.canPop }
    public var backButtonLabel: String { navStack.backButtonLabel }
    public var activeChannelId: String? { selectedConversationId.isEmpty ? nil : selectedConversationId }
    public var unreadMessagesTotal: Int { conversations.reduce(0) { $0 + max(0, $1.unreadCount) } }
    public var pendingFriendsBadgeTotal: Int {
        pendingIntroductionCount + pendingInboundFriendInviteCount + pendingInboundGroupInductionCount
    }
    public var resolvedAppVersion: String {
        !runtimeAppVersion.isEmpty
            ? runtimeAppVersion
            : (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0.4")
    }
    public var activePostThreadIdFromNav: String? {
        if case .postThread(let postId) = navStack.current { return postId }
        return nil
    }
    public func dismissAllModals() {
        showNotificationCategoriesSheet = false
        showCommunityReviewSheet = false
        lightboxMediaUrl = nil
        modalDismissEpoch += 1
    }

    private func setPendingDeferredInviteUri(_ uri: String?) {
        let clean = (uri ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.isEmpty {
            pendingDeferredInviteUri = nil
            UserDefaults.standard.removeObject(forKey: Self.deferredInviteDefaultsKey)
        } else {
            pendingDeferredInviteUri = clean
            UserDefaults.standard.set(clean, forKey: Self.deferredInviteDefaultsKey)
        }
    }

    public func composedViralInviteShareText() -> String {
        let primaryLink = !inviteShareUrl.isEmpty
            ? inviteShareUrl
            : (!(profile.shareUrl ?? "").isEmpty ? (profile.shareUrl ?? "") : currentInviteUri)
        let name = profile.displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        var parts: [String] = []
        if !primaryLink.isEmpty {
            let lead = name.isEmpty ? "Connect with me on Mycelium:" : "Connect with \(name) on Mycelium:"
            parts.append("\(lead)\n\(primaryLink)")
        } else {
            parts.append(name.isEmpty ? "Join me on Mycelium." : "Connect with \(name) on Mycelium.")
        }
        let installer = appInstallerUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        if !installer.isEmpty && !primaryLink.contains(installer) {
            parts.append("Get Mycelium: \(installer)")
        }
        return parts.joined(separator: "\n\n")
    }

    public func composedEventShareText(for event: MyceliumEventItem) -> String {
        let timeText = formatLocalEventTime(startsUnixS: event.startsUnixS, fallback: event.startsLabel)
        var lines: [String] = ["\(event.title) · \(timeText)"]
        let desc = event.description.trimmingCharacters(in: .whitespacesAndNewlines)
        if !desc.isEmpty {
            lines.append(desc)
        }
        let shareTarget = (event.shareUrl?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 }
            ?? (!inviteShareUrl.isEmpty ? inviteShareUrl : (currentInviteUri.isEmpty ? nil : currentInviteUri))
        if let shareTarget {
            lines.append(shareTarget)
        }
        let installer = appInstallerUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        if !installer.isEmpty && !(shareTarget?.contains(installer) ?? false) {
            lines.append("Get Mycelium: \(installer)")
        }
        return lines.joined(separator: "\n\n")
    }

    // MARK: - BLE Proximity Mesh Wiring & Event-Driven Adaptive Drain

    private func configureBleMeshCallbacks() {
        let bleMesh = AppleBleProximityMeshManager.shared
        bleMesh.onPeerDiscovered = { [weak self] peerHex in
            guard let self, self.isNodeReady else { return }
            Task { @MainActor [weak self] in
                guard let self else { return }
                _ = await self.runOnBridgeQueue {
                    MyceliumFFIBridge.injectBlePacket(bleLinkIdHex: peerHex, packet: Data())
                }
                self.triggerBleDrainBurst()
            }
        }
        bleMesh.onInboundPacket = { [weak self] peerHex, packet in
            guard let self, self.isNodeReady, !packet.isEmpty else { return }
            Task { @MainActor [weak self] in
                guard let self else { return }
                _ = await self.runOnBridgeQueue {
                    MyceliumFFIBridge.injectBlePacket(bleLinkIdHex: peerHex, packet: packet)
                }
                self.triggerBleDrainBurst()
            }
        }
        bleMesh.onPeerDisconnected = { [weak self] peerHex in
            guard let self else { return }
            Task { @MainActor [weak self] in
                guard let self else { return }
                _ = await self.runOnBridgeQueue {
                    MyceliumFFIBridge.notifyBlePeerDisconnected(bleLinkIdHex: peerHex)
                }
                if !AppleBleProximityMeshManager.shared.hasConnectedPeers {
                    self.bleDrainTask?.cancel()
                    self.bleDrainTask = nil
                }
            }
        }
        bleMesh.onBearerReset = { [weak self] in
            guard let self else { return }
            self.bleDrainTask?.cancel()
            self.bleDrainTask = nil
            Task { @MainActor [weak self] in
                guard let self else { return }
                _ = await self.runOnBridgeQueue {
                    MyceliumFFIBridge.notifyBleBearerReset()
                }
            }
        }
        bleMesh.onConnectedPeersChanged = { [weak self] count in
            guard let self else { return }
            if count <= 0 {
                // Zero polling wakeups when zero BLE peers are connected.
                self.bleDrainTask?.cancel()
                self.bleDrainTask = nil
            } else {
                self.triggerBleDrainBurst()
            }
        }
    }

    private func advanceRefreshEpoch() {
        refreshEpoch &+= 1
        threadEpoch &+= 1
    }

    private func spawnAccountScopedTask(_ work: @escaping @MainActor (MyceliumStore, UInt64) async -> Void) {
        let taskId = UUID()
        let capturedAccountEpoch = accountSessionEpoch
        let task = Task { @MainActor [weak self] in
            defer { self?.perAccountMutationTasks.removeValue(forKey: taskId) }
            guard let self, self.accountSessionEpoch == capturedAccountEpoch else { return }
            await work(self, capturedAccountEpoch)
        }
        perAccountMutationTasks[taskId] = task
    }

    public func setProximityDiscoveryActive(_ active: Bool) {
        if active {
            activeProximitySessionCount += 1
        } else {
            activeProximitySessionCount = max(0, activeProximitySessionCount - 1)
        }
        requestBleProximityMeshSync()
    }

    private func requestBleProximityMeshSync() {
        bleLifecycleSyncDirty = true
        guard bleLifecycleSyncTask == nil else { return }
        bleLifecycleSyncTask = Task { @MainActor [weak self] in
            defer { self?.bleLifecycleSyncTask = nil }
            while let self, self.bleLifecycleSyncDirty, !Task.isCancelled {
                self.bleLifecycleSyncDirty = false
                await self.performSingleBleLifecycleSyncPass()
            }
        }
    }

    public func syncBleProximityMeshLifecycle() async {
        requestBleProximityMeshSync()
        if let task = bleLifecycleSyncTask {
            await task.value
        }
    }

    private func performSingleBleLifecycleSyncPass() async {
        let capturedAccountEpoch = accountSessionEpoch
        guard isNodeReady, hasCompletedOnboarding else {
            bleDrainTask?.cancel()
            bleDrainTask = nil
            if AppleBleProximityMeshManager.shared.isRunning {
                AppleBleProximityMeshManager.shared.stop()
            }
            return
        }
        let shouldRunBle = localBoardOptedIn || activeProximitySessionCount > 0
        if !shouldRunBle {
            bleDrainTask?.cancel()
            bleDrainTask = nil
            if AppleBleProximityMeshManager.shared.isRunning {
                AppleBleProximityMeshManager.shared.stop()
            }
            return
        }
        if localBleLinkIdHex.isEmpty {
            let bearer = await runOnBridgeQueue { MyceliumFFIBridge.enableBleBearer() }
            guard !Task.isCancelled, accountSessionEpoch == capturedAccountEpoch else { return }
            if (bearer["ok"] as? Bool) == true,
               let hex = (bearer["bleLinkIdHex"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
               hex.count == 16 {
                localBleLinkIdHex = hex
                if currentInviteUri.isEmpty,
                   let uri = (bearer["uri"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !uri.isEmpty {
                    currentInviteUri = uri
                }
            }
        }
        // Re-evaluate target state after awaiting `enableBleBearer()` so rapid toggles converge deterministically.
        let stillShouldRunBle = isNodeReady && hasCompletedOnboarding && (localBoardOptedIn || activeProximitySessionCount > 0)
        guard stillShouldRunBle else {
            bleDrainTask?.cancel()
            bleDrainTask = nil
            if AppleBleProximityMeshManager.shared.isRunning {
                AppleBleProximityMeshManager.shared.stop()
            }
            return
        }
        guard localBleLinkIdHex.count == 16 else { return }
        let highPower = activeProximitySessionCount > 0
        _ = AppleBleProximityMeshManager.shared.start(localBleLinkIdHex: localBleLinkIdHex, highPower: highPower)
        AppleBleProximityMeshManager.shared.setHighPowerDiscovery(highPower)
        if AppleBleProximityMeshManager.shared.hasConnectedPeers {
            triggerBleDrainBurst()
        }
    }

    /// Event-driven adaptive BLE outbound packet pump:
    /// - Runs a fast `40ms` burst ONLY while packets or active BLE links are flowing.
    /// - Guarantees strictly `0` polling wakeups whenever zero BLE peers are connected.
    public func triggerBleDrainBurst() {
        let bleMesh = AppleBleProximityMeshManager.shared
        guard isNodeReady, bleMesh.isRunning, bleMesh.hasConnectedPeers else {
            bleDrainTask?.cancel()
            bleDrainTask = nil
            return
        }
        bleDrainBurstEpoch &+= 1
        guard bleDrainTask == nil else { return }

        bleDrainTask = Task { @MainActor [weak self] in
            defer { self?.bleDrainTask = nil }
            var idleTicks = 0
            while !Task.isCancelled {
                guard let self,
                      self.isNodeReady,
                      AppleBleProximityMeshManager.shared.isRunning,
                      AppleBleProximityMeshManager.shared.hasConnectedPeers else {
                    break
                }
                let epochSnapshot = self.bleDrainBurstEpoch
                let drained = await self.runOnBridgeQueue {
                    MyceliumFFIBridge.drainBlePackets(maxPackets: 32)
                }
                guard !Task.isCancelled,
                      AppleBleProximityMeshManager.shared.isRunning,
                      AppleBleProximityMeshManager.shared.hasConnectedPeers else {
                    break
                }

                var sentAny = false
                for item in drained {
                    guard let peerHex = (item["bleLinkIdHex"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                          peerHex.count == 16,
                          let b64 = item["dataBase64"] as? String,
                          !b64.isEmpty,
                          let payload = Data(base64Encoded: b64) else {
                        continue
                    }
                    AppleBleProximityMeshManager.shared.sendDatagram(toPeerHex: peerHex, datagram: payload)
                    sentAny = true
                }

                if sentAny || self.bleDrainBurstEpoch != epochSnapshot {
                    idleTicks = 0
                    try? await Task.sleep(nanoseconds: 40_000_000)
                } else {
                    idleTicks += 1
                    let sleepNs: UInt64
                    if idleTicks <= 25 {
                        sleepNs = 40_000_000 // 40ms active burst window (~1.0s)
                    } else if idleTicks <= 35 {
                        sleepNs = 250_000_000
                    } else {
                        sleepNs = 1_000_000_000
                    }
                    try? await Task.sleep(nanoseconds: sleepNs)
                }
            }
        }
    }

    public func isNotificationCategoryEnabled(_ categoryId: String) -> Bool {
        let clean = categoryId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return true }
        if let cached = notificationCategoryStates[clean] { return cached }
        let key = MyceliumNotificationCategorySpec.defaultsKey(for: clean)
        return UserDefaults.standard.object(forKey: key) == nil ? true : UserDefaults.standard.bool(forKey: key)
    }

    public func setNotificationCategoryEnabled(_ categoryId: String, enabled: Bool) {
        let clean = categoryId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        notificationCategoryStates[clean] = enabled
        UserDefaults.standard.set(enabled, forKey: MyceliumNotificationCategorySpec.defaultsKey(for: clean))
    }

    public var visiblePosts: [MyceliumFeedPost] { posts.filter(\.isTopLevel) }
    public var pendingIntroductionCount: Int { introductions.filter { $0.isPending && !$0.isIntroducer }.count }
    public var pendingInboundFriendInviteCount: Int { pendingFriendInvites.filter(\.isInbound).count }
    public var pendingInboundGroupInductionCount: Int { pendingGroupInductions.filter(\.isInbound).count }
    public var allConversations: [MyceliumConversation] { conversations + archivedConversations }
    public var selectedConversation: MyceliumConversation? { conversation(for: selectedConversationId) }
    public func conversation(for id: String) -> MyceliumConversation? {
        guard !id.isEmpty else { return nil }
        return conversations.first(where: { $0.id == id })
            ?? archivedConversations.first(where: { $0.id == id })
            ?? (draftConversation?.id == id ? draftConversation : nil)
    }
    public func friendProfile(for id: String) -> MyceliumFriend? {
        friends.first(where: { $0.id == id || (!$0.rootId.isEmpty && $0.rootId == id) })
            ?? transientProfilePreviews[id]
    }

    private static func ipcError(_ resp: [String: Any], fallback: String) -> String {
        let err = (resp["error"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return err.isEmpty ? fallback : err
    }

    private func dispatchIpc(_ command: String, window: String = "main-shell", payload: [String: Any] = [:]) async -> [String: Any] {
        let resp = await runOnBridgeQueue { MyceliumFFIBridge.dispatchIpc(windowLabel: window, command: command, payload: payload) }
        if AppleBleProximityMeshManager.shared.hasConnectedPeers && command != "initial_state" {
            triggerBleDrainBurst()
        }
        return resp
    }

    private func dispatchIpcData(_ command: String, window: String = "main-shell", payload: [String: Any] = [:]) async -> Data {
        let data = await runOnBridgeQueue { MyceliumFFIBridge.dispatchIpcData(windowLabel: window, command: command, payload: payload) }
        if AppleBleProximityMeshManager.shared.hasConnectedPeers && command != "initial_state" {
            triggerBleDrainBurst()
        }
        return data
    }

    public func showToast(_ msg: String) {
        let clean = msg.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        toastMessage = clean
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 2_600_000_000)
            if self.toastMessage == clean { self.toastMessage = nil }
        }
    }

    // MARK: - Notifications (`UNUserNotificationCenter`)

    public func requestNotificationAuthorizationIfNeeded() {
        let replyAction = UNTextInputNotificationAction(
            identifier: MyceliumNotificationCategorySpec.inlineReplyActionId,
            title: "Reply",
            options: [],
            textInputButtonTitle: "Send",
            textInputPlaceholder: "Write a reply..."
        )
        let categories = Set(MyceliumNotificationCategorySpec.allCategories.map { spec in
            UNNotificationCategory(
                identifier: spec.id,
                actions: spec.supportsInlineReply ? [replyAction] : [],
                intentIdentifiers: [],
                options: []
            )
        })
        let center = UNUserNotificationCenter.current()
        center.setNotificationCategories(categories)
        center.requestAuthorization(options: [.alert, .sound, .badge, .providesAppNotificationSettings]) { _, _ in }
    }

    nonisolated public func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification, withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .sound, .badge])
    }

    nonisolated public func userNotificationCenter(_ center: UNUserNotificationCenter, openSettingsFor notification: UNNotification?) {
        Task { @MainActor in
            self.showNotificationCategoriesSheet = true
        }
    }

    nonisolated public func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse, withCompletionHandler completionHandler: @escaping () -> Void) {
        let content = response.notification.request.content
        let info = content.userInfo
        let conversationId = info["conversationId"] as? String ?? ""
        let postId = info["postId"] as? String ?? ""
        let eventId = info["eventId"] as? String ?? ""
        let rawCategory = (info["category"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let category = rawCategory.isEmpty ? content.categoryIdentifier : rawCategory
        let targetPeerId = info["targetPeerId"] as? String ?? ""

        if let textResponse = response as? UNTextInputNotificationResponse,
           response.actionIdentifier == MyceliumNotificationCategorySpec.inlineReplyActionId,
           !conversationId.isEmpty {
            let replyText = textResponse.userText.trimmingCharacters(in: .whitespacesAndNewlines)
            if !replyText.isEmpty {
                Task { @MainActor in
                    await self.sendChatMessage(channel: conversationId, body: replyText)
                    completionHandler()
                }
                return
            }
        }

        Task { @MainActor in
            self.routeNotificationTap(
                category: category,
                conversationId: conversationId,
                postId: postId,
                eventId: eventId,
                targetPeerId: targetPeerId
            )
            completionHandler()
        }
    }

    private func routeNotificationTap(
        category: String,
        conversationId: String,
        postId: String,
        eventId: String,
        targetPeerId: String
    ) {
        guard MyceliumNotificationCategorySpec.allCategories.contains(where: { $0.id == category }) else { return }
        dismissAllModals()
        isSearchActive = false; searchQuery = ""; searchResults = MyceliumSearchResults()

        let cleanConv = conversationId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanPost = postId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanEvent = eventId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanPeer = targetPeerId.trimmingCharacters(in: .whitespacesAndNewlines)

        switch category {
        case "direct_message", "group_message", "event_message", "chat_reaction":
            navStack.openDeepLink(tab: .messages, route: cleanConv.isEmpty ? nil : .chatThread(conversationId: cleanConv))
        case "event_invite", "event_update", "event_rsvp", "event_address_unlocked":
            if !cleanEvent.isEmpty { navStack.openDeepLink(tab: .events, route: .eventFocus(eventId: cleanEvent)) }
            else if !cleanConv.isEmpty { navStack.openDeepLink(tab: .messages, route: .chatThread(conversationId: cleanConv)) }
            else { navStack.openDeepLink(tab: .events) }
        case "mention":
            if !cleanPost.isEmpty { navStack.openDeepLink(tab: .home, route: .postThread(postId: cleanPost)) }
            else if !cleanConv.isEmpty { navStack.openDeepLink(tab: .messages, route: .chatThread(conversationId: cleanConv)) }
            else if !cleanEvent.isEmpty { navStack.openDeepLink(tab: .events, route: .eventFocus(eventId: cleanEvent)) }
            else if !cleanPeer.isEmpty { openProfileDeepLinkRoute(cleanPeer) }
            else { navStack.openDeepLink(tab: .home) }
        case "post_reply", "post_reaction", "post_repost":
            navStack.openDeepLink(tab: .home, route: cleanPost.isEmpty ? nil : .postThread(postId: cleanPost))
        case "wall_note":
            openProfileDeepLinkRoute(cleanPeer.isEmpty ? "local" : cleanPeer)
        case "friend_introduction":
            friendsSection = .friends
            friendsSubcategory = .introductions
            navStack.openDeepLink(tab: .friends)
        case "new_friend":
            friendsSection = .friends
            if !cleanPeer.isEmpty { openProfileDeepLinkRoute(cleanPeer) } else { navStack.openDeepLink(tab: .friends) }
        case "group_invite":
            friendsSection = .groups
            navStack.openDeepLink(tab: .friends)
        case "airshare_offer":
            navStack.openDeepLink(tab: .home)
            NotificationCenter.default.post(name: .myceliumOpenAirShareSheet, object: nil)
        case "community_review":
            navStack.openDeepLink(tab: .profile)
            showCommunityReviewSheet = true
        default:
            return
        }
        applyNavStackToState(preserveDraftConversation: false)
    }

    private func openProfileDeepLinkRoute(_ rawPeerId: String) {
        let clean = rawPeerId.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.isEmpty || clean == "local" || (!localPeerId.isEmpty && clean == localPeerId) || (!localRootId.isEmpty && clean == localRootId) {
            navStack.openDeepLink(tab: .profile)
            return
        }
        if let match = friends.first(where: { $0.id == clean || (!$0.rootId.isEmpty && $0.rootId == clean) }) {
            navStack.openDeepLink(tab: .friends, route: .userProfile(peerId: match.id))
            return
        }
        if transientProfilePreviews[clean] == nil {
            transientProfilePreviews[clean] = MyceliumFriend(
                id: clean, handle: "@author", shortTag: String(clean.prefix(4)), displayName: "Profile",
                isOnline: false, isFollowing: false, isFriend: false, rootId: clean
            )
        }
        navStack.openDeepLink(tab: .home, route: .userProfile(peerId: clean))
    }

    private func scheduleRustNotification(_ ev: RuntimeEventDto) {
        guard let dedupeKey = ev.dedupeKey, !dedupeKey.isEmpty,
              let title = ev.title, !title.isEmpty, let body = ev.body, !body.isEmpty else { return }
        let category = (ev.category ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard isNotificationCategoryEnabled(category) else { return }
        let content = UNMutableNotificationContent()
        content.title = title; content.body = body; content.sound = .default
        if !category.isEmpty {
            content.categoryIdentifier = category
        }
        content.userInfo = ["category": category, "conversationId": ev.conversationId ?? "", "postId": ev.postId ?? "", "eventId": ev.eventId ?? "", "targetPeerId": ev.targetPeerId ?? ""]
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: dedupeKey, content: content, trigger: nil))
    }

    // MARK: - Canonical Navigation Graph Actions

    public func selectTab(_ nextTab: MyceliumNavTab) {
        navStack.selectTab(nextTab)
        searchEpoch &+= 1
        isSearchActive = false
        searchQuery = ""
        searchResults = MyceliumSearchResults()
        applyNavStackToState(preserveDraftConversation: false)
    }

    public func openSearch() {
        isSearchActive = true
        navStack.push(.search)
        applyNavStackToState()
    }

    public func closeSearch() {
        searchEpoch &+= 1
        isSearchActive = false
        searchQuery = ""
        searchResults = MyceliumSearchResults()
        navStack.popMatching { $0 == .search }
        applyNavStackToState()
    }

    public func updateSearchQuery(_ query: String) {
        searchEpoch &+= 1
        searchQuery = query
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            searchResults = MyceliumSearchResults()
            if case .search = navStack.current {
                isSearchActive = true
            }
        } else {
            isSearchActive = true
            if case .search = navStack.current {
                // Already on search route
            } else {
                navStack.push(.search)
                applyNavStackToState()
            }
        }
    }

    public func openConversation(channelId: String) {
        let clean = channelId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else {
            selectTab(.messages)
            return
        }
        if let idx = conversations.firstIndex(where: { $0.id == clean }), conversations[idx].unreadCount > 0 {
            conversations[idx].unreadCount = 0
        }
        navStack.push(.chatThread(conversationId: clean))
        applyNavStackToState(preserveDraftConversation: true)
    }

    public func navigateBack() {
        guard navStack.canPop else { return }
        navStack.pop()
        applyNavStackToState(preserveDraftConversation: true)
    }

    private func pruneTransientProfilePreviews() {
        let activeProfileIds = Set(navStack.routes.compactMap { route -> String? in
            if case .userProfile(let pid) = route { return pid }
            return nil
        })
        transientProfilePreviews = transientProfilePreviews.filter { key, value in
            activeProfileIds.contains(key)
                && !friends.contains(where: { $0.id == key || (!value.rootId.isEmpty && $0.rootId == value.rootId) })
        }
    }

    private func pruneDraftConversationIfUnused() {
        guard let draft = draftConversation else { return }
        let stillOnStack = navStack.routes.contains { route in
            if case .chatThread(let id) = route { return id == draft.id }
            return false
        }
        if !stillOnStack { draftConversation = nil }
    }

    private func pruneThreadCache() {
        let activePostIds = Set(navStack.routes.compactMap { route -> String? in
            if case .postThread(let pid) = route { return pid }
            return nil
        })
        threadCacheByPostId = threadCacheByPostId.filter { activePostIds.contains($0.key) }
        failedThreadPostIds = failedThreadPostIds.intersection(activePostIds)
    }

    private func applyNavStackToState(preserveDraftConversation: Bool = true) {
        guard !isSyncingNavState else { return }
        isSyncingNavState = true
        defer { isSyncingNavState = false }

        let targetRoute = navStack.current
        let resolvedTab = navStack.activeTab
        if activeTab != resolvedTab { activeTab = resolvedTab }

        let underlyingBaseRoute: NavRoute = {
            if case .postThread = targetRoute {
                return navStack.routes.dropLast().reversed().first(where: {
                    if case .postThread = $0 { return false }
                    return true
                }) ?? .tab(resolvedTab)
            }
            return targetRoute
        }()

        if case .search = underlyingBaseRoute {
            isSearchActive = true
        } else {
            isSearchActive = false
        }

        if case .chatThread(let baseConvId) = underlyingBaseRoute {
            if selectedConversationId != baseConvId {
                selectedConversationId = baseConvId
            }
        } else if !preserveDraftConversation {
            if !selectedConversationId.isEmpty { selectedConversationId = "" }
        }

        switch targetRoute {
        case .tab(let tab):
            activeThreadPostId = nil
            activeThread = nil
            if tab == .profile {
                selectedProfileId = "local"
                selectedFriendProfileId = nil
            } else if tab == .friends {
                selectedFriendProfileId = nil
            } else if tab == .messages {
                if !preserveDraftConversation { draftConversation = nil }
                if !selectedConversationId.isEmpty { selectedConversationId = "" }
            }
        case .chatThread(let conversationId):
            activeThreadPostId = nil
            activeThread = nil
            if selectedConversationId != conversationId {
                selectedConversationId = conversationId
            }
        case .postThread(let postId):
            let previousThreadId = activeThreadPostId
            activeThreadPostId = postId
            if let cached = threadCacheByPostId[postId] {
                activeThread = cached
            } else if let existing = posts.first(where: { $0.id == postId }) {
                let seed = MyceliumPostThread(focalPostId: postId, rootPostId: existing.rootPostId ?? postId, ancestors: [], focal: existing, replies: [])
                threadCacheByPostId[postId] = seed
                activeThread = seed
            } else if let wall = localWallNotes.first(where: { $0.id == postId })
                ?? friends.lazy.flatMap(\.wallNotes).first(where: { $0.id == postId }) {
                let focal = wall.toFeedPost()
                let seed = MyceliumPostThread(focalPostId: postId, rootPostId: focal.rootPostId ?? postId, ancestors: [], focal: focal, replies: [])
                threadCacheByPostId[postId] = seed
                activeThread = seed
            } else {
                activeThread = nil
            }
            if case .userProfile(let peerId) = underlyingBaseRoute {
                if peerId == "local" {
                    selectedProfileId = "local"
                    selectedFriendProfileId = nil
                } else {
                    selectedFriendProfileId = peerId
                }
            }
            if previousThreadId != postId || activeThread == nil {
                failedThreadPostIds.remove(postId)
                Task { await loadThread(postId: postId) }
            }
        case .userProfile(let peerId):
            activeThreadPostId = nil
            activeThread = nil
            if peerId == "local" {
                selectedProfileId = "local"
                selectedFriendProfileId = nil
            } else {
                selectedFriendProfileId = peerId
            }
        case .search:
            activeThreadPostId = nil
            activeThread = nil
        case .eventFocus(let eventId):
            activeThreadPostId = nil
            activeThread = nil
            focusedEventId = eventId
        }

        if !preserveDraftConversation {
            draftConversation = nil
        } else {
            pruneDraftConversationIfUnused()
        }
        pruneTransientProfilePreviews()
        pruneThreadCache()
        syncUiFocusState()
    }

    // MARK: - Focus State, Boot & Event Polling

    public func setVisibleUpToTimestampMs(_ timestampMs: Int64?, forConversation convId: String) {
        guard convId == selectedConversationId else { return }
        let normalized = timestampMs.flatMap { $0 > 0 ? $0 : nil }
        guard normalized != visibleUpToTimestampMs else { return }
        visibleUpToTimestampMs = normalized
        focusDebounceTask?.cancel()
        focusDebounceTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 120_000_000)
            guard !Task.isCancelled else { return }
            self?.syncUiFocusState()
        }
    }

    public func updatePrivacySettings(readReceiptsEnabled: Bool) async {
        let capturedAccountEpoch = accountSessionEpoch
        let prev = privacySettings
        advanceRefreshEpoch()
        privacySettings = MyceliumPrivacySettings(readReceiptsEnabled: readReceiptsEnabled)
        let resp = await dispatchIpc("privacy_settings_update", payload: ["deliveryReceiptsEnabled": true, "readReceiptsEnabled": readReceiptsEnabled])
        guard accountSessionEpoch == capturedAccountEpoch else { return }
        if (resp["ok"] as? Bool) == true {
            if let ps = resp["privacySettings"] as? [String: Any] {
                privacySettings = MyceliumPrivacySettings(readReceiptsEnabled: (ps["readReceiptsEnabled"] as? Bool) ?? readReceiptsEnabled)
            }
        } else {
            advanceRefreshEpoch()
            privacySettings = prev
            showToast(Self.ipcError(resp, fallback: "Couldn't update privacy settings."))
        }
    }

    public func updateEmojiPreferences(sex: String, skinToneIndex: Int) async {
        let capturedAccountEpoch = accountSessionEpoch
        let cleanSex = sex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let resolvedSex = (cleanSex == "male" || cleanSex == "female" || cleanSex == "neither") ? cleanSex : "neither"
        let clampedIdx = max(0, min(5, skinToneIndex))
        let prev = emojiPreferences
        advanceRefreshEpoch()
        emojiPreferences = MyceliumEmojiPreferences(
            sex: resolvedSex, skinToneIndex: clampedIdx,
            skinToneHand: MyceliumEmojiPreferences.skinToneHands[clampedIdx],
            quickReactions: prev.quickReactions, variantSlot: prev.variantSlot
        )
        let data = await dispatchIpcData("emoji_preferences_update", payload: ["sex": resolvedSex, "skinToneIndex": clampedIdx])
        guard accountSessionEpoch == capturedAccountEpoch else { return }
        struct EmojiPrefsResponse: Decodable { var ok: Bool?, error: String?, emojiPreferences: MyceliumEmojiPreferences? }
        guard let decoded = try? JSONDecoder().decode(EmojiPrefsResponse.self, from: data),
              decoded.ok != false else {
            advanceRefreshEpoch()
            emojiPreferences = prev
            let err = ((try? JSONDecoder().decode(EmojiPrefsResponse.self, from: data))?.error ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            showToast(err.isEmpty ? "Couldn't update emoji preferences." : err)
            return
        }
        if let updated = decoded.emojiPreferences { emojiPreferences = updated }
        await refreshFromRuntime()
    }

    public func loadEmojiCatalog(query: String = "") async -> [MyceliumEmojiCategory] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let data = await dispatchIpcData("emoji_catalog", payload: trimmed.isEmpty ? [:] : ["query": trimmed])
        struct EmojiCatalogResponse: Decodable {
            var ok: Bool?, categories: [MyceliumEmojiCategory]?
            var preferences: MyceliumEmojiPreferences?, emojiPreferences: MyceliumEmojiPreferences?
        }
        if let decoded = try? JSONDecoder().decode(EmojiCatalogResponse.self, from: data) {
            if let prefs = decoded.preferences ?? decoded.emojiPreferences { emojiPreferences = prefs }
            return decoded.categories ?? []
        }
        return []
    }

    private func syncUiFocusState() {
        guard isNodeReady else { return }
        let fg = appForegroundActive
        let convId: String? = {
            if fg, case .chatThread(let id) = navStack.current, !id.isEmpty { return id }
            return nil
        }()
        let payload: [String: Any] = [
            "appInForeground": fg,
            "activeConversationId": convId ?? NSNull(),
            "visibleUpToTimestampMs": (convId != nil ? visibleUpToTimestampMs : nil) ?? NSNull(),
        ]
        Task { _ = await dispatchIpc("ui_focus_state", payload: payload) }
    }

    public func setAppForeground(_ isForeground: Bool) {
        appForegroundActive = isForeground
        AppleBleProximityMeshManager.shared.setForegroundVisibility(
            isForeground,
            triggerImpulse: activeProximitySessionCount > 0
        )
        syncUiFocusState()
        guard isForeground, isNodeReady else { return }
        pendingForegroundRefresh = false
        Task {
            _ = await dispatchIpc("mesh_update_endpoints", payload: ["ips": AppleEndpointMonitor.enumerateNonVpnInterfaceAddresses()])
            await refreshFromRuntime()
        }
    }

    private func extractHomeRelay(from resp: [String: Any]) -> String {
        if let direct = (resp["homeRelayAddr"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !direct.isEmpty { return direct }
        return ((resp["relayAddrs"] as? [String]) ?? [])
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first(where: { !$0.isEmpty }) ?? ""
    }

    private func drainPendingDeepLinks() async {
        if let queued = pendingPostUri { pendingPostUri = nil; await openPostDeepLink(queued) }
        if hasCompletedOnboarding && isNodeReady {
            let deferred = pendingDeferredInviteUri ?? pendingInviteUri
            if let deferred, !deferred.isEmpty {
                setPendingDeferredInviteUri(nil)
                pendingInviteUri = nil
                if await connectWithFriendCode(deferred) {
                    showToast("Connected with \(lastFriendConnectedName ?? "your friend")!")
                } else if let err = lastPairError, !err.isEmpty {
                    showToast(err)
                }
            }
        }
        if let queuedAir = pendingAirShareUri {
            pendingAirShareUri = nil
            pendingAirShareQrUri = queuedAir
            NotificationCenter.default.post(name: .myceliumOpenAirShareSheet, object: nil)
        }
    }

    private func pushInitialLocalEndpoints() async {
        let localIps = AppleEndpointMonitor.enumerateNonVpnInterfaceAddresses()
        guard !localIps.isEmpty else { return }
        _ = await dispatchIpc("mesh_update_endpoints", payload: [
            "ips": localIps,
            "localIps": localIps,
        ])
    }

    private func resetPerAccountUiAndBleState() {
        accountSessionEpoch &+= 1
        advanceRefreshEpoch()
        searchEpoch &+= 1
        inviteTicketEpoch &+= 1
        airShareQrEncodeEpoch &+= 1

        pollingTask?.cancel()
        pollingTask = nil
        inFlightRefreshTask?.cancel()
        inFlightRefreshTask = nil
        refreshPendingAfterInFlight = false
        pendingForegroundRefresh = false
        focusDebounceTask?.cancel()
        focusDebounceTask = nil
        bleDrainTask?.cancel()
        bleDrainTask = nil
        bleLifecycleSyncDirty = false
        bleLifecycleSyncTask?.cancel()
        bleLifecycleSyncTask = nil
        airShareReceiveExpiryTask?.cancel()
        airShareReceiveExpiryTask = nil
        for task in perAccountMutationTasks.values {
            task.cancel()
        }
        perAccountMutationTasks.removeAll()
        inFlightOptimisticMessages.removeAll()

        activeProximitySessionCount = 0
        if AppleBleProximityMeshManager.shared.isRunning {
            AppleBleProximityMeshManager.shared.stop()
        }
        AppleProximityAirShareManager.shared.stopProximity()
        AppleProximityAirShareManager.shared.disconnectEphemeralHotspotIfNeeded()
        localBleLinkIdHex = ""

        profile = MyceliumUserProfile()
        localPeerId = ""
        localRootId = ""
        rootId = ""
        deviceId = ""
        deviceEpoch = 0
        linkedDevices.removeAll()
        homeRelayAddr = ""
        lastRestoreError = nil
        localWallNotes.removeAll()
        friends.removeAll()
        introductions.removeAll()
        pendingFriendInvites.removeAll()
        pendingGroupInductions.removeAll()
        friendsSubcategory = .all
        friendsSection = .friends
        groups.removeAll()
        localBoardOptedIn = true
        localDefaultPseudonymous = true

        posts.removeAll()
        conversations.removeAll()
        archivedConversations.removeAll()
        draftConversation = nil
        chatMessages.removeAll()
        events.removeAll()
        focusedEventId = nil
        unlockingVenueEventIds.removeAll()

        mutedHandles.removeAll()
        mutedRootIds.removeAll()
        blockedRootIds.removeAll()
        blockedAccounts.removeAll()
        reviewOptedIn = false
        pendingReviewCount = 0
        myReachRestrictionTier = 0
        myRestrictionExpiresAtMs = 0
        tribunalInbox = MyceliumTribunalInbox()
        privacySettings = MyceliumPrivacySettings()
        emojiPreferences = MyceliumEmojiPreferences()

        threadCacheByPostId.removeAll()
        failedThreadPostIds.removeAll()
        activeThreadPostId = nil
        activeThread = nil
        transientProfilePreviews.removeAll()
        currentInviteUri = ""
        currentInviteQr = nil
        inviteShareUrl = ""
        visibleUpToTimestampMs = nil
        selectedConversationId = ""
        selectedFriendProfileId = nil
        selectedProfileId = "local"
        isSearchActive = false
        searchQuery = ""
        searchResults = MyceliumSearchResults()
        airshareState = MyceliumAirShareState()
        pendingAirShareQrUri = nil
        syncAirShareQrMatrix(for: nil)

        toastMessage = nil
        lastFriendConnectedName = nil
        lastConnectedFriendId = nil
        lastPairError = nil
        lastCheckinError = nil

        dismissAllModals()
        navStack = NavBackStack(root: .home)
        applyNavStackToState(preserveDraftConversation: false)
        let notifCenter = UNUserNotificationCenter.current()
        notifCenter.removeAllDeliveredNotifications()
        notifCenter.removeAllPendingNotificationRequests()
    }

    public func bootNodeSilently() async {
        let caps = await ApplePolymorphicEnclave.shared.probeAndEnsureDeviceIdentity()
        calmDeviceProtectionStatus = caps.calmAccountSafetyDescription
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first ?? FileManager.default.temporaryDirectory
        let vaultDir = appSupport.appendingPathComponent("MyceliumVault", isDirectory: true).path
        let initResult = await runOnBridgeQueue { MyceliumFFIBridge.initNode(dataDir: vaultDir, handle: "", capabilities: caps) }
        guard (initResult["ok"] as? Bool) == true else { return }

        let status: [String: Any]
        if let initState = initResult["state"] as? String, !initState.isEmpty {
            status = initResult
        } else {
            status = await runOnBridgeQueue {
                MyceliumFFIBridge.dispatchIpc(windowLabel: "main-shell", command: "node_lifecycle_status")
            }
        }
        let statusRelay = extractHomeRelay(from: status)
        if !statusRelay.isEmpty { homeRelayAddr = statusRelay }
        let active = (status["state"] as? String) == "active"
            || (status["needsOnboarding"] as? Bool) == false
        hasCompletedOnboarding = active
        guard active else {
            isNodeReady = false
            return
        }
        isNodeReady = true
        syncUiFocusState()
        await pushInitialLocalEndpoints()
        await refreshFromRuntime()
        await syncBleProximityMeshLifecycle()
        Task { [weak self] in
            await self?.refreshInviteTicket()
        }
        startBackgroundRefreshPolling()
        requestNotificationAuthorizationIfNeeded()
        await drainPendingDeepLinks()
    }

    public func notifyNetworkHandover(localIps: [String]) async {
        guard isNodeReady else { return }
        _ = await dispatchIpc("mesh_update_endpoints", payload: [
            "ips": localIps,
            "localIps": localIps,
            "forceHandover": true,
        ])
    }

    private func startBackgroundRefreshPolling() {
        pollingTask?.cancel()
        pollingTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self, !Task.isCancelled, self.isNodeReady else { break }
                let timeoutMs: UInt64 = self.appForegroundActive ? 15_000 : 60_000
                let waitStart = ProcessInfo.processInfo.systemUptime
                let events = await self.runOnEventWaiterQueue {
                    MyceliumFFIBridge.waitEventsTyped(maxEvents: 32, timeoutMs: timeoutMs)
                }
                let elapsedSecs = ProcessInfo.processInfo.systemUptime - waitStart
                guard !Task.isCancelled else { break }
                if events.isEmpty {
                    if elapsedSecs < 0.020 {
                        try? await Task.sleep(nanoseconds: 250_000_000)
                    }
                    continue
                }
                if AppleBleProximityMeshManager.shared.hasConnectedPeers {
                    self.triggerBleDrainBurst()
                }
                var needsRefresh = false
                var needsAirShareRefresh = false
                for ev in events {
                    let type = (ev.type ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    if type == "notification_dispatch" {
                        if self.hasCompletedOnboarding { self.scheduleRustNotification(ev) }
                    } else if type == "airshare_updated" {
                        needsAirShareRefresh = true
                    } else if type == "chat_receipt" || type == "chat_reacted" || (!type.isEmpty && !Self.nonUiBackgroundEventTypes.contains(type)) {
                        needsRefresh = true
                    }
                }
                if needsAirShareRefresh {
                    if self.appForegroundActive {
                        _ = await self.airshareStatus()
                    } else {
                        self.pendingForegroundRefresh = true
                    }
                }
                if needsRefresh {
                    if self.appForegroundActive {
                        self.pendingForegroundRefresh = false
                        await self.refreshFromRuntime()
                    } else {
                        self.pendingForegroundRefresh = true
                    }
                }
            }
        }
    }

    /// Extract a canonical `myc://...` URI from either a direct `myc://` link, a web URL with
    /// `#pair/v1/...`, `#post/v1/...`, or `#airshare/v1/...` fragment, or pasted invite copy.
    public static func extractCanonicalMyceliumUri(from rawInput: String) -> String? {
        let tokens = rawInput
            .components(separatedBy: .whitespacesAndNewlines)
            .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "<>()[]\"'")) }
            .filter { !$0.isEmpty }
        let candidates = tokens.isEmpty ? [rawInput.trimmingCharacters(in: .whitespacesAndNewlines)] : tokens
        for token in candidates {
            if token.hasPrefix("myc://pair/") || token.hasPrefix("myc://post/v1/") || token.hasPrefix("myc://airshare/v1/") {
                return token
            }
            if let hashRange = token.range(of: "#pair/v1/") {
                let tail = String(token[hashRange.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
                if !tail.isEmpty { return "myc://pair/v1/\(tail)" }
            }
            if let hashRange = token.range(of: "#pair/") {
                let tail = String(token[hashRange.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
                if !tail.isEmpty { return "myc://pair/\(tail)" }
            }
            if let hashRange = token.range(of: "#post/v1/") {
                let tail = String(token[hashRange.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
                if !tail.isEmpty { return "myc://post/v1/\(tail)" }
            }
            if let hashRange = token.range(of: "#airshare/v1/") {
                let tail = String(token[hashRange.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
                if !tail.isEmpty { return "myc://airshare/v1/\(tail)" }
            }
        }
        return nil
    }

    public func handleIncomingUrl(_ url: URL) async {
        let raw = Self.extractCanonicalMyceliumUri(from: url.absoluteString)
            ?? url.absoluteString.trimmingCharacters(in: .whitespacesAndNewlines)
        if raw.hasPrefix("myc://post/v1/") {
            if !isNodeReady || !hasCompletedOnboarding { pendingPostUri = raw }
            else { dismissAllModals(); await openPostDeepLink(raw) }
        } else if raw.hasPrefix("myc://pair/") {
            if !hasCompletedOnboarding || !isNodeReady {
                setPendingDeferredInviteUri(raw)
                pendingInviteUri = raw
            } else {
                dismissAllModals()
                if await connectWithFriendCode(raw) {
                    showToast("Connected with \(lastFriendConnectedName ?? "your friend")!")
                } else {
                    showToast(lastPairError ?? "Could not connect with invite link.")
                }
            }
        } else if raw.hasPrefix("myc://airshare/v1/") {
            if !isNodeReady || !hasCompletedOnboarding { pendingAirShareUri = raw }
            else {
                dismissAllModals()
                pendingAirShareQrUri = raw
                NotificationCenter.default.post(name: .myceliumOpenAirShareSheet, object: nil)
            }
        }
    }

    // MARK: - Onboarding, Profile & Vault

    @discardableResult
    public func completeOnboarding(displayName: String, handle: String, bio: String, reviewOptIn: Bool = true, markOnboarded: Bool = true) async -> Bool {
        guard !isAccountTransitionInFlight else {
            lastRestoreError = "Account setup is already in progress."
            return false
        }
        let cleanName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty else { return false }
        isAccountTransitionInFlight = true
        defer { isAccountTransitionInFlight = false }

        let trimmedHandle = handle.trimmingCharacters(in: .whitespacesAndNewlines)
        let slug = cleanName.lowercased().replacingOccurrences(of: " ", with: "").filter { $0.isLetter || $0.isNumber }
        let finalHandle = trimmedHandle.isEmpty ? "@\(slug.isEmpty ? "friend" : slug)" : (trimmedHandle.hasPrefix("@") ? trimmedHandle : "@\(trimmedHandle)")
        let cleanBio = bio.trimmingCharacters(in: .whitespacesAndNewlines)
        let resp = await dispatchIpc("account_create", payload: ["displayName": cleanName, "handle": finalHandle, "bio": cleanBio, "reviewOptIn": reviewOptIn])
        guard (resp["ok"] as? Bool) == true else {
            lastRestoreError = Self.ipcError(resp, fallback: "Couldn't create account. Check your handle and try again.")
            return false
        }
        resetPerAccountUiAndBleState()
        let status = await dispatchIpc("node_lifecycle_status")
        let statusRelay = extractHomeRelay(from: status)
        if !statusRelay.isEmpty { homeRelayAddr = statusRelay }
        profile.displayName = cleanName
        let respHandle = (resp["handle"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        profile.handle = respHandle.isEmpty ? finalHandle : respHandle
        profile.bio = cleanBio
        isNodeReady = true; syncUiFocusState()
        await pushInitialLocalEndpoints()
        await refreshFromRuntime(); await refreshInviteTicket(); startBackgroundRefreshPolling()
        if markOnboarded {
            hasCompletedOnboarding = true
            await syncBleProximityMeshLifecycle()
            requestNotificationAuthorizationIfNeeded()
            await drainPendingDeepLinks()
        }
        return true
    }

    public func finishOnboarding() {
        hasCompletedOnboarding = true
        requestNotificationAuthorizationIfNeeded()
        spawnAccountScopedTask { store, _ in
            await store.syncBleProximityMeshLifecycle()
            await store.drainPendingDeepLinks()
        }
    }

    public func updateProfileDetails(displayName: String, bio: String) async {
        let capturedAccountEpoch = accountSessionEpoch
        let cleanName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty else { return }
        let cleanBio = bio.trimmingCharacters(in: .whitespacesAndNewlines)
        let prevName = profile.displayName
        let prevBio = profile.bio
        let prevPosts = posts
        let myRoot = localRootId.isEmpty ? profile.rootId : localRootId
        advanceRefreshEpoch()
        profile.displayName = cleanName; profile.bio = cleanBio
        posts = posts.map { post in
            var updated = post
            if updated.isFromMe || (!myRoot.isEmpty && updated.rootId.caseInsensitiveCompare(myRoot) == .orderedSame) {
                updated.displayName = cleanName
            }
            return updated
        }
        let resp = await dispatchIpc("profile_update", payload: ["displayName": cleanName, "handle": profile.handle.isEmpty ? "@me" : profile.handle, "bio": cleanBio])
        guard accountSessionEpoch == capturedAccountEpoch else { return }
        if (resp["ok"] as? Bool) == true {
            showToast("Profile updated")
            await refreshFromRuntime()
        } else {
            advanceRefreshEpoch()
            profile.displayName = prevName
            profile.bio = prevBio
            posts = prevPosts
            showToast(Self.ipcError(resp, fallback: "Couldn't update profile."))
        }
    }

    public func updateProfileMedia(avatarData: Data?, bannerData: Data?) async {
        var payload: [String: Any] = ["displayName": profile.displayName.isEmpty ? "Me" : profile.displayName, "handle": profile.handle.isEmpty ? "@me" : profile.handle, "bio": profile.bio]
        if let avatar = avatarData { payload["avatarBase64"] = avatar.base64EncodedString() }
        if let banner = bannerData { payload["bannerBase64"] = banner.base64EncodedString() }
        let resp = await dispatchIpc("profile_update", payload: payload)
        if (resp["ok"] as? Bool) == true {
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't update profile photo."))
        }
    }

    public func saveHomeRelay(_ addr: String, silent: Bool = false) async {
        let trimmed = addr.trimmingCharacters(in: .whitespacesAndNewlines)
        let resp = await dispatchIpc("mesh_update_endpoints", payload: ["relayAddrs": trimmed.isEmpty ? [] : [trimmed]])
        let ok = (resp["ok"] as? Bool) == true
        if ok { homeRelayAddr = trimmed }
        if !silent {
            showToast(ok ? (trimmed.isEmpty ? "Home relay cleared" : "Home relay saved") : Self.ipcError(resp, fallback: "Invalid relay address"))
        }
    }

    public static var defaultDeviceLabel: String {
        #if os(macOS)
        return "Mac"
        #elseif canImport(UIKit)
        return UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
        #else
        return "Mycelium Device"
        #endif
    }

    public func fetchRecoveryCodeAuthorized() async -> String? {
        guard await ApplePolymorphicEnclave.shared.confirmOwnerPresence() else { return nil }
        let existing = await dispatchIpc("profile_recovery_code_get", window: "vault-admin")
        if let code = existing["recoveryCode"] as? String, !code.isEmpty { return code }
        let resp = await dispatchIpc("profile_backup_publish", window: "vault-admin", payload: ["rotateCode": false])
        return resp["recoveryCode"] as? String
    }

    public func restoreProfileBackup(recoveryCode: String, deviceLabel: String, customRelay: String = "") async -> Bool {
        guard !isAccountTransitionInFlight else {
            lastRestoreError = "Account sign-in is already in progress."
            return false
        }
        let cleanCode = recoveryCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanCode.isEmpty else {
            lastRestoreError = "Enter your Recovery Key to sign in."
            return false
        }
        isAccountTransitionInFlight = true
        defer { isAccountTransitionInFlight = false }

        let trimmedLabel = deviceLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedLabel = trimmedLabel.isEmpty ? Self.defaultDeviceLabel : trimmedLabel
        let cleanRelay = customRelay.trimmingCharacters(in: .whitespacesAndNewlines)
        lastRestoreError = nil
        var payload: [String: Any] = ["recoveryCode": cleanCode, "deviceLabel": resolvedLabel]
        if !cleanRelay.isEmpty { payload["relayAddrs"] = [cleanRelay] }
        let resp = await dispatchIpc(isNodeReady ? "profile_backup_restore" : "account_recover", window: "vault-admin", payload: payload)
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            resetPerAccountUiAndBleState()
            if !cleanRelay.isEmpty {
                homeRelayAddr = cleanRelay
            }
            let status = await dispatchIpc("node_lifecycle_status")
            let statusRelay = extractHomeRelay(from: status)
            if !statusRelay.isEmpty { homeRelayAddr = statusRelay }
            isNodeReady = true; syncUiFocusState()
            await pushInitialLocalEndpoints()
            await refreshFromRuntime(); await refreshInviteTicket(); startBackgroundRefreshPolling(); finishOnboarding()
        } else {
            lastRestoreError = Self.ipcError(resp, fallback: "Couldn't sign in with that Recovery Key. Check for typos and try again.")
        }
        return ok
    }

    public func restoreFromRecoveryCode(_ code: String) async -> Bool {
        await restoreProfileBackup(recoveryCode: code, deviceLabel: Self.defaultDeviceLabel)
    }

    public func exportAccountBackup(passphrase: String) async -> (result: MyceliumBackupExportResult?, error: String?) {
        let trimmed = passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return (nil, "Enter a password to protect your backup file.")
        }
        let resp = await dispatchIpc(
            "account_backup_export",
            window: "vault-admin",
            payload: ["passphrase": passphrase]
        )
        guard (resp["ok"] as? Bool) == true,
              let b64 = resp["backupBase64"] as? String,
              let data = Data(base64Encoded: b64),
              !data.isEmpty else {
            return (nil, Self.ipcError(resp, fallback: "Couldn't export backup file. Please try again."))
        }
        let rawName = (resp["filename"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let filename = rawName.isEmpty ? "mycelium-backup.mycbak" : rawName
        return (MyceliumBackupExportResult(filename: filename, data: data), nil)
    }

    public func importAccountBackup(passphrase: String, data: Data, customRelay: String = "") async -> (ok: Bool, error: String?) {
        guard !isAccountTransitionInFlight else {
            let msg = "Another account transition is already in progress."
            lastRestoreError = msg
            return (false, msg)
        }
        guard !data.isEmpty else {
            let msg = "Selected backup file is empty."
            lastRestoreError = msg
            return (false, msg)
        }
        let trimmed = passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            let msg = "Enter the password for this backup file."
            lastRestoreError = msg
            return (false, msg)
        }
        isAccountTransitionInFlight = true
        defer { isAccountTransitionInFlight = false }

        let cleanRelay = customRelay.trimmingCharacters(in: .whitespacesAndNewlines)
        lastRestoreError = nil
        var payload: [String: Any] = [
            "passphrase": passphrase,
            "backupBase64": data.base64EncodedString(),
        ]
        if !cleanRelay.isEmpty {
            payload["relayAddrs"] = [cleanRelay]
        }
        let resp = await dispatchIpc(
            "account_backup_import",
            window: "vault-admin",
            payload: payload
        )
        guard (resp["ok"] as? Bool) == true else {
            let msg = Self.ipcError(resp, fallback: "Couldn't open that backup file. Check your password and try again.")
            lastRestoreError = msg
            return (false, msg)
        }
        resetPerAccountUiAndBleState()
        if !cleanRelay.isEmpty {
            homeRelayAddr = cleanRelay
        }
        let status = await dispatchIpc("node_lifecycle_status")
        let statusRelay = extractHomeRelay(from: status)
        if !statusRelay.isEmpty { homeRelayAddr = statusRelay }
        isNodeReady = true
        syncUiFocusState()
        await pushInitialLocalEndpoints()
        await refreshFromRuntime()
        spawnAccountScopedTask { store, _ in
            await store.refreshInviteTicket()
        }
        startBackgroundRefreshPolling()
        requestNotificationAuthorizationIfNeeded()
        finishOnboarding()
        await drainPendingDeepLinks()
        showToast("Account backup imported")
        return (true, nil)
    }

    @discardableResult
    public func revokeLinkedDevice(deviceId: String) async -> Bool {
        let cleanId = deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return false }
        let resp = await dispatchIpc("device_revoke", window: "vault-admin", payload: ["deviceId": cleanId])
        let ok = (resp["ok"] as? Bool) == true
        if ok { showToast("Device removed"); await refreshFromRuntime() }
        else { showToast(Self.ipcError(resp, fallback: "Couldn't remove that device.")) }
        return ok
    }

    // MARK: - Feed, Threads (`feed_thread`), Repost/Quote, & Share

    public func mediaUploadScrub(
        data: Data, filename: String = "photo.jpg", mime: String? = nil, allowAnyFile: Bool = false
    ) async -> MyceliumUploadedMedia? {
        guard data.count <= MyceliumMediaHelpers.maxRawMediaBytes else {
            showToast("File is too large (max 64 MB)."); return nil
        }
        let cleanName = filename.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedInputName = cleanName.isEmpty ? "upload.bin" : cleanName
        var payload: [String: Any] = ["filename": resolvedInputName, "dataBase64": data.base64EncodedString(), "allowAnyFile": allowAnyFile]
        if let mime, !mime.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            payload["mime"] = mime.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let resp = await dispatchIpc("media_upload_scrub", payload: payload)
        guard (resp["ok"] as? Bool) == true, let uri = resp["mediaUri"] as? String, !uri.isEmpty else {
            showToast(Self.ipcError(resp, fallback: "Couldn't process that attachment."))
            return nil
        }
        let resolvedMime = (resp["mediaMime"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? mime ?? "image/webp"
        let lowerMime = resolvedMime.lowercased()
        let resolvedKind = (resp["mediaKind"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? (lowerMime.hasPrefix("video/") ? "video" : (lowerMime.hasPrefix("image/") ? "image" : "file"))
        return MyceliumUploadedMedia(
            uri: uri, mime: resolvedMime, kind: resolvedKind,
            filename: (resp["mediaFilename"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? resolvedInputName,
            sizeBytes: (resp["mediaSizeBytes"] as? Int) ?? data.count,
            dataUrl: (resp["mediaDataUrl"] as? String).flatMap { $0.isEmpty ? nil : $0 },
            animated: (resp["animated"] as? Bool) ?? false
        )
    }

    public func uploadMediaData(
        _ data: Data, filename: String = "photo.jpg", mime: String? = nil, allowAnyFile: Bool = false
    ) async -> (uri: String, mime: String)? {
        guard let uploaded = await mediaUploadScrub(data: data, filename: filename, mime: mime, allowAnyFile: allowAnyFile) else { return nil }
        return (uploaded.uri, uploaded.mime)
    }

    public func publishPost(
        body: String, ring: String = MyceliumVisibilityRingSpec.defaultRing.code, photoData: Data? = nil,
        mediaFilename: String = "photo.jpg", mediaMime: String? = nil, repostOfId: String? = nil,
        groupId: String? = nil
    ) async {
        let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty || photoData != nil || repostOfId != nil else { return }
        var uploaded: MyceliumUploadedMedia? = nil
        if let d = photoData {
            uploaded = await mediaUploadScrub(data: d, filename: mediaFilename, mime: mediaMime, allowAnyFile: false)
            if uploaded == nil { return }
        }
        var payload: [String: Any] = ["body": trimmed, "ring": ring]
        if let uploaded {
            payload["mediaUri"] = uploaded.uri; payload["mediaMime"] = uploaded.mime
            if !uploaded.filename.isEmpty { payload["mediaFilename"] = uploaded.filename }
        }
        if let repostOfId, !repostOfId.isEmpty { payload["repostOfId"] = repostOfId }
        if let groupId, !groupId.isEmpty { payload["groupId"] = groupId }
        let resp = await dispatchIpc("feed_publish", payload: payload)
        guard (resp["ok"] as? Bool) == true else {
            showToast(Self.ipcError(resp, fallback: "Couldn't publish post.")); return
        }
        showToast(repostOfId != nil ? "Quote posted!" : "Posted!")
        await refreshFromRuntime()
    }

    public func toggleLike(postId: String) {
        let matchedPost = posts.first(where: { $0.id == postId })
        let targetId = matchedPost?.canonicalPostId ?? postId
        let current = matchedPost?.isLikedByMe
            ?? posts.first(where: { $0.id == targetId })?.isLikedByMe
            ?? localWallNotes.first(where: { $0.id == targetId })?.isLikedByMe
            ?? friends.lazy.flatMap(\.wallNotes).first(where: { $0.id == targetId })?.isLikedByMe
            ?? (activeThread?.focal.id == targetId ? activeThread?.focal.isLikedByMe : nil)
            ?? activeThread?.replies.first(where: { $0.post.id == targetId })?.post.isLikedByMe
            ?? activeThread?.ancestors.first(where: { $0.id == targetId })?.isLikedByMe ?? false
        let desired = !current, delta = desired ? 1 : -1
        func applyLikeState(liked: Bool, countDelta: Int) {
            func applyToPost(_ post: inout MyceliumFeedPost) -> Bool {
                guard post.id == targetId || (post.isPureRepost && post.repostOfId == targetId) else { return false }
                post.isLikedByMe = liked; post.likeCount = max(0, post.likeCount + countDelta); return true
            }
            func applyToWall(_ note: inout MyceliumWallNote) {
                guard note.id == targetId else { return }
                note.isLikedByMe = liked; note.likeCount = max(0, note.likeCount + countDelta)
                var myRx = note.myReactions.filter { $0 != "❤️" && $0 != "❤" }
                if liked { myRx.append("❤️") }
                note.myReactions = myRx; note.reactions["❤️"] = note.likeCount
            }
            func applyToThread(_ t: inout MyceliumPostThread) -> Bool {
                var changed = applyToPost(&t.focal)
                for i in t.ancestors.indices { changed = applyToPost(&t.ancestors[i]) || changed }
                for i in t.replies.indices { changed = applyToPost(&t.replies[i].post) || changed }
                return changed
            }
            for idx in posts.indices { _ = applyToPost(&posts[idx]) }
            for idx in localWallNotes.indices { applyToWall(&localWallNotes[idx]) }
            for fIdx in friends.indices { for wIdx in friends[fIdx].wallNotes.indices { applyToWall(&friends[fIdx].wallNotes[wIdx]) } }
            if var t = activeThread, applyToThread(&t) { activeThread = t; threadCacheByPostId[t.focalPostId] = t }
            for (key, var cached) in threadCacheByPostId where key != activeThread?.focalPostId {
                if applyToThread(&cached) { threadCacheByPostId[key] = cached }
            }
        }
        advanceRefreshEpoch()
        applyLikeState(liked: desired, countDelta: delta)
        spawnAccountScopedTask { store, capturedEpoch in
            let resp = await store.dispatchIpc("feed_react", payload: ["postId": targetId, "emoji": "❤️", "added": desired])
            guard store.accountSessionEpoch == capturedEpoch else { return }
            guard (resp["ok"] as? Bool) == true else {
                store.advanceRefreshEpoch()
                applyLikeState(liked: !desired, countDelta: -delta)
                store.showToast(Self.ipcError(resp, fallback: "Couldn't update like."))
                return
            }
            await store.refreshFromRuntime()
        }
    }

    public func repostPost(_ post: MyceliumFeedPost) {
        if post.isRepostedByMe { unrepostPost(post); return }
        mutateRepostStateOptimistically(post: post, desired: true)
    }

    public func unrepostPost(_ post: MyceliumFeedPost) {
        mutateRepostStateOptimistically(post: post, desired: false)
    }

    private func mutateRepostStateOptimistically(post: MyceliumFeedPost, desired: Bool) {
        let targetId = post.canonicalPostId
        guard !targetId.isEmpty else { return }
        let delta = desired ? 1 : -1

        func applyRepost(isReposted: Bool, countDelta: Int) {
            func mutatePost(_ p: inout MyceliumFeedPost) -> Bool {
                guard p.id == targetId || (p.isPureRepost && p.repostOfId == targetId) else { return false }
                p.isRepostedByMe = isReposted
                p.repostCount = max(0, p.repostCount + countDelta)
                return true
            }
            func mutateWall(_ n: inout MyceliumWallNote) {
                guard n.id == targetId else { return }
                n.isRepostedByMe = isReposted
                n.repostCount = max(0, n.repostCount + countDelta)
            }
            func mutateThread(_ t: inout MyceliumPostThread) -> Bool {
                var changed = mutatePost(&t.focal)
                for idx in t.ancestors.indices { changed = mutatePost(&t.ancestors[idx]) || changed }
                for idx in t.replies.indices { changed = mutatePost(&t.replies[idx].post) || changed }
                return changed
            }
            for idx in posts.indices { _ = mutatePost(&posts[idx]) }
            for idx in localWallNotes.indices { mutateWall(&localWallNotes[idx]) }
            for fIdx in friends.indices {
                for wIdx in friends[fIdx].wallNotes.indices { mutateWall(&friends[fIdx].wallNotes[wIdx]) }
            }
            if var t = activeThread, mutateThread(&t) {
                activeThread = t
                threadCacheByPostId[t.focalPostId] = t
            }
            for (key, var cached) in threadCacheByPostId where key != activeThread?.focalPostId {
                if mutateThread(&cached) { threadCacheByPostId[key] = cached }
            }
        }

        // <16ms synchronous mutation prior to FFI round-trip
        advanceRefreshEpoch()
        applyRepost(isReposted: desired, countDelta: delta)
        let command = desired ? "feed_repost" : "feed_unrepost"
        spawnAccountScopedTask { store, capturedEpoch in
            let resp = await store.dispatchIpc(command, payload: ["postId": targetId])
            guard store.accountSessionEpoch == capturedEpoch else { return }
            guard (resp["ok"] as? Bool) == true else {
                store.advanceRefreshEpoch()
                applyRepost(isReposted: !desired, countDelta: -delta)
                store.showToast(Self.ipcError(resp, fallback: desired ? "Couldn't repost." : "Couldn't remove repost."))
                return
            }
            store.showToast(desired ? "Reposted" : "Removed repost")
            await store.refreshFromRuntime()
        }
    }

    public func openPostThread(_ post: MyceliumFeedPost) {
        let targetId = post.canonicalPostId
        guard !targetId.isEmpty else { return }
        let seed = MyceliumPostThread(focalPostId: targetId, rootPostId: post.rootPostId ?? targetId, ancestors: [], focal: post, replies: [])
        threadCacheByPostId[targetId] = seed
        failedThreadPostIds.remove(targetId)
        navStack.push(.postThread(postId: targetId))
        applyNavStackToState()
    }

    public func openPostThread(postId: String, seedPost: MyceliumFeedPost? = nil) {
        let cleanId = postId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return }
        if let seedPost {
            let seed = MyceliumPostThread(
                focalPostId: cleanId,
                rootPostId: seedPost.rootPostId ?? cleanId,
                ancestors: [],
                focal: seedPost,
                replies: []
            )
            threadCacheByPostId[cleanId] = seed
        } else if let existing = posts.first(where: { $0.id == cleanId }) {
            openPostThread(existing)
            return
        } else if let wall = localWallNotes.first(where: { $0.id == cleanId })
            ?? friends.lazy.flatMap(\.wallNotes).first(where: { $0.id == cleanId }) {
            openPostThread(wall.toFeedPost())
            return
        }
        failedThreadPostIds.remove(cleanId)
        navStack.push(.postThread(postId: cleanId))
        applyNavStackToState()
    }

    public func openPostThreadById(_ postId: String) {
        let cleanId = postId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return }
        if let existing = posts.first(where: { $0.id == cleanId }) { openPostThread(existing); return }
        if let wall = localWallNotes.first(where: { $0.id == cleanId })
            ?? friends.lazy.flatMap(\.wallNotes).first(where: { $0.id == cleanId }) {
            openPostThread(wall.toFeedPost())
            return
        }
        failedThreadPostIds.remove(cleanId)
        navStack.push(.postThread(postId: cleanId))
        applyNavStackToState()
    }

    public func loadThread(postId: String) async {
        let capturedAccountEpoch = accountSessionEpoch
        let capturedThreadEpoch = threadEpoch
        let data = await runOnBridgeQueue { MyceliumFFIBridge.dispatchIpcData(windowLabel: "main-shell", command: "feed_thread", payload: ["postId": postId]) }
        guard !Task.isCancelled,
              accountSessionEpoch == capturedAccountEpoch,
              threadEpoch == capturedThreadEpoch else {
            return
        }
        let stillOnStack = navStack.routes.contains { route in
            if case .postThread(let pid) = route { return pid == postId }
            return false
        }
        guard let decoded = try? JSONDecoder().decode(MyceliumPostThread.self, from: data) else {
            if stillOnStack && threadCacheByPostId[postId] == nil {
                failedThreadPostIds.insert(postId)
            }
            return
        }
        failedThreadPostIds.remove(postId)
        if stillOnStack {
            threadCacheByPostId[postId] = decoded
        }
        if activeThreadPostId == postId {
            activeThread = decoded
        }
    }

    public func closePostThread() {
        if case .postThread = navStack.current {
            navigateBack()
        }
    }

    public func publishComment(
        postId: String,
        parentPostId: String? = nil,
        rootPostId: String? = nil,
        body: String,
        photoData: Data? = nil,
        mediaFilename: String = "photo.jpg",
        mediaMime: String? = nil
    ) async {
        let clean = body.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty || photoData != nil else { return }
        var uploaded: MyceliumUploadedMedia? = nil
        if let d = photoData {
            uploaded = await mediaUploadScrub(data: d, filename: mediaFilename, mime: mediaMime, allowAnyFile: false)
            if uploaded == nil { return }
        }
        var payload: [String: Any] = ["postId": postId, "parentPostId": (parentPostId?.isEmpty == false) ? parentPostId! : postId, "rootPostId": (rootPostId?.isEmpty == false) ? rootPostId! : postId, "body": clean]
        if let uploaded {
            payload["mediaUri"] = uploaded.uri
            payload["mediaMime"] = uploaded.mime
            if !uploaded.filename.isEmpty { payload["mediaFilename"] = uploaded.filename }
        }
        let resp = await dispatchIpc("feed_comment", payload: payload)
        guard (resp["ok"] as? Bool) == true else {
            showToast(Self.ipcError(resp, fallback: "Couldn't publish reply."))
            return
        }
        await refreshFromRuntime()
    }

    @discardableResult
    public func editFeedPost(postId: String, body: String) async -> Bool {
        let cleanId = postId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty, !trimmed.isEmpty else { return false }
        let resp = await dispatchIpc("feed_edit", payload: ["postId": cleanId, "body": trimmed])
        let ok = (resp["ok"] as? Bool) == true
        if ok { showToast("Updated"); await refreshFromRuntime() }
        else { showToast(Self.ipcError(resp, fallback: "Couldn't save changes.")) }
        return ok
    }

    @discardableResult
    public func deleteFeedPost(postId: String) async -> Bool {
        let cleanId = postId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return false }
        let resp = await dispatchIpc("feed_delete", payload: ["postId": cleanId])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            threadCacheByPostId.removeValue(forKey: cleanId)
            failedThreadPostIds.remove(cleanId)
            navStack.popMatching { if case .postThread(let id) = $0 { return id == cleanId }; return false }
            applyNavStackToState()
            showToast("Deleted"); await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't delete post."))
        }
        return ok
    }

    public func mintPostDeepLink(postId: String) async -> String {
        let resp = await runOnBridgeQueue { MyceliumFFIBridge.dispatchIpc(windowLabel: "main-shell", command: "post_link_mint", payload: ["postId": postId]) }
        return (resp["uri"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "myc://post/v1/\(postId)"
    }

    public func openPostDeepLink(_ uri: String) async {
        let cleanUri = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleanUri.hasPrefix("myc://post/v1/") else { return }
        let data = await runOnBridgeQueue { MyceliumFFIBridge.dispatchIpcData(windowLabel: "main-shell", command: "post_link_open", payload: ["uri": cleanUri]) }
        struct DeepLinkResp: Decodable { let post: MyceliumFeedPost? }
        if let post = (try? JSONDecoder().decode(DeepLinkResp.self, from: data))?.post {
            dismissAllModals()
            isSearchActive = false
            searchQuery = ""
            searchResults = MyceliumSearchResults()
            let targetId = post.canonicalPostId
            let seed = MyceliumPostThread(focalPostId: targetId, rootPostId: post.rootPostId ?? targetId, ancestors: [], focal: post, replies: [])
            threadCacheByPostId[targetId] = seed
            failedThreadPostIds.remove(targetId)
            navStack.openDeepLink(tab: .home, route: .postThread(postId: targetId))
            applyNavStackToState(preserveDraftConversation: false)
        }
        else { showToast("Couldn't open shared post link.") }
    }

    // MARK: - Conversations, Messages, Friends, Search, Events, Pairing

    public func togglePinConversation(_ conversationId: String) {
        let cleanId = conversationId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return }
        let prevConversations = conversations
        advanceRefreshEpoch()
        if let idx = conversations.firstIndex(where: { $0.id == cleanId }) {
            conversations[idx].isPinned.toggle()
            conversations[idx].pinnedUnixS = conversations[idx].isPinned ? UInt64(Date().timeIntervalSince1970) : nil
            let pinned = conversations.filter(\.isPinned)
            let unpinned = conversations.filter { !$0.isPinned }
            conversations = pinned + unpinned
        }
        spawnAccountScopedTask { store, capturedEpoch in
            let resp = await store.dispatchIpc("conversation_pin_toggle", payload: ["conversationId": cleanId])
            guard store.accountSessionEpoch == capturedEpoch else { return }
            guard (resp["ok"] as? Bool) == true else {
                store.advanceRefreshEpoch()
                store.conversations = prevConversations
                store.showToast(Self.ipcError(resp, fallback: "Couldn't update conversation pin."))
                return
            }
            await store.refreshFromRuntime()
        }
    }

    public func toggleArchiveConversation(conversationId: String) async {
        let cleanId = conversationId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return }
        let wasArchived = archivedConversations.contains(where: { $0.id == cleanId })
        let resp = await dispatchIpc("conversation_archive_toggle", payload: ["conversationId": cleanId])
        if (resp["ok"] as? Bool) == true {
            let isNowArchived = (resp["isArchived"] as? Bool) ?? !wasArchived
            showToast(isNowArchived ? "Conversation archived" : "Conversation unarchived")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't update conversation."))
        }
    }

    public func deleteConversation(conversationId: String) async {
        let cleanId = conversationId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return }
        let resp = await dispatchIpc("conversation_delete", payload: ["conversationId": cleanId])
        if (resp["ok"] as? Bool) == true {
            if draftConversation?.id == cleanId { draftConversation = nil }
            navStack.popMatching { if case .chatThread(let id) = $0 { return id == cleanId }; return false }
            if selectedConversationId == cleanId { selectedConversationId = "" }
            applyNavStackToState(); showToast("Conversation deleted"); await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't delete conversation."))
        }
    }

    public func openDirectMessage(with friend: MyceliumFriend) {
        _ = startOrSelectConversation(with: [friend])
    }

    public func startOrSelectConversation(with selectedFriends: [MyceliumFriend], groupTitle: String? = nil) -> MyceliumConversation? {
        guard !selectedFriends.isEmpty else { return nil }
        let myPeerId = localPeerId.isEmpty ? profile.peerId : localPeerId
        let myHandle = profile.handle.isEmpty ? "@you" : profile.handle
        let meParticipant = MyceliumConversationParticipant(
            peerId: myPeerId,
            rootId: localRootId.isEmpty ? profile.rootId : localRootId,
            handle: myHandle,
            shortTag: profile.shortTag,
            displayName: profile.displayName.isEmpty ? myHandle : profile.displayName,
            avatarDataUrl: profile.avatarDataUrl,
            avatarColorHex: profile.avatarColorHex,
            isOnline: true,
            isMe: true
        )
        if selectedFriends.count == 1, let single = selectedFriends.first {
            let dmId = single.dmChannelId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let singlePeerLower = single.id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let singleRootLower = single.rootId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let singleHandleKey = Self.canonicalOrNormalizedHandleKey(canonical: single.canonicalHandle, raw: single.handle)
            if let existing = allConversations.first(where: { conv in
                guard conv.resolvedChannelKind == "dm" else { return false }
                if !dmId.isEmpty && conv.id == dmId { return true }
                let cPartnerRoot = (conv.partnerRootId ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let cPartnerPeer = (conv.partnerPeerId ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let cPartIds = Set(conv.participantPeerIds.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })
                if !singleRootLower.isEmpty && (cPartnerRoot == singleRootLower || cPartnerPeer == singleRootLower || cPartIds.contains(singleRootLower)) { return true }
                if !singlePeerLower.isEmpty && (cPartnerPeer == singlePeerLower || cPartnerRoot == singlePeerLower || cPartIds.contains(singlePeerLower)) { return true }
                if !singleHandleKey.isEmpty {
                    if Self.canonicalOrNormalizedHandleKey(canonical: conv.partnerCanonicalHandle ?? conv.canonicalHandle, raw: conv.partnerHandle ?? "") == singleHandleKey { return true }
                    if conv.participantHandles.contains(where: { Self.normalizedHandleKey($0) == singleHandleKey }) { return true }
                }
                return false
            }) {
                draftConversation = nil
                openConversation(channelId: existing.id)
                return existing
            }
            let partnerParticipant = MyceliumConversationParticipant(
                peerId: single.id,
                rootId: single.rootId,
                handle: single.handle,
                shortTag: single.shortTag,
                displayName: single.displayName,
                avatarDataUrl: single.avatarDataUrl,
                avatarColorHex: single.avatarColorHex,
                isOnline: single.isOnline,
                isMe: false
            )
            let draftParticipants = [meParticipant, partnerParticipant]
            let draftId = !dmId.isEmpty ? dmId : "draft:dm:\(single.rootId.isEmpty ? single.id : single.rootId)"
            let draft = MyceliumConversation(
                id: draftId,
                kind: "dm",
                title: single.displayName,
                avatarDataUrl: single.avatarDataUrl,
                avatarColorHex: single.avatarColorHex,
                isOnline: single.isOnline,
                partnerPeerId: single.id,
                partnerRootId: single.rootId.isEmpty ? nil : single.rootId,
                partnerHandle: single.handle,
                partnerShortTag: single.shortTag.isEmpty ? nil : single.shortTag,
                partnerRestrictionTier: single.restrictionTier,
                participantHandles: draftParticipants.map(\.handle),
                participantPeerIds: draftParticipants.map(\.peerId),
                participants: draftParticipants
            )
            draftConversation = draft
            openConversation(channelId: draft.id)
            return draft
        }
        let cleanTitle = (groupTitle ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let title = cleanTitle.isEmpty ? selectedFriends.map(\.displayName).joined(separator: ", ") : cleanTitle
        let draftParticipants = [meParticipant] + selectedFriends.map {
            MyceliumConversationParticipant(
                peerId: $0.id,
                rootId: $0.rootId,
                handle: $0.handle,
                shortTag: $0.shortTag,
                displayName: $0.displayName,
                avatarDataUrl: $0.avatarDataUrl,
                avatarColorHex: $0.avatarColorHex,
                isOnline: $0.isOnline,
                isMe: false
            )
        }
        let sortedIdsKey = draftParticipants.map(\.peerId).filter { !$0.isEmpty }.sorted().joined(separator: "-")
        let draft = MyceliumConversation(
            id: "draft:grp:\(sortedIdsKey)",
            kind: "group",
            title: title,
            participantHandles: draftParticipants.map(\.handle),
            participantPeerIds: draftParticipants.map(\.peerId),
            participants: draftParticipants
        )
        draftConversation = draft
        openConversation(channelId: draft.id)
        return draft
    }

    @discardableResult
    public func sendChatMessage(
        channel: String,
        body: String,
        replyToId: String? = nil,
        sharedPost: MyceliumFeedPost? = nil,
        attachment: MyceliumPendingAttachment? = nil,
        conversation: MyceliumConversation? = nil
    ) async -> Bool {
        let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty || sharedPost != nil || attachment != nil else { return false }

        let capturedAccountEpoch = accountSessionEpoch
        let targetConv = conversation ?? self.conversation(for: channel)
        let isDraftChannel = channel.hasPrefix("draft:")
        let optimisticId = "opt-\(UUID().uuidString)"
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        let myPeerId = localPeerId.isEmpty ? profile.peerId : localPeerId
        let myRootId = localRootId.isEmpty ? profile.rootId : localRootId
        let myHandle = profile.handle.isEmpty ? "@you" : profile.handle
        let myDisplayName = profile.displayName.isEmpty ? myHandle : profile.displayName
        let replySource = replyToId.flatMap { rid in chatMessages.first(where: { $0.id == rid }) }
        let optimisticMediaDataUrl: String? = {
            guard let attachment, attachment.kind == "image", attachment.data.count <= 8 * 1024 * 1024 else {
                return nil
            }
            return "data:\(attachment.mime);base64,\(attachment.data.base64EncodedString())"
        }()

        let optimisticMsg = MyceliumChatMessage(
            id: optimisticId,
            channel: channel,
            senderPeerId: myPeerId,
            senderRootId: myRootId.isEmpty ? nil : myRootId,
            senderHandle: myHandle,
            canonicalHandle: profile.canonicalHandle,
            senderShortTag: profile.shortTag,
            senderDisplayName: myDisplayName,
            senderAvatarDataUrl: profile.avatarDataUrl,
            avatarColorHex: profile.avatarColorHex,
            isFromMe: true,
            body: trimmed,
            relativeTime: "Sending…",
            deliveryStatus: "sending",
            timestampMs: nowMs,
            displayTimestampMs: UInt64(max(0, nowMs)),
            replyToId: replyToId,
            replyAuthorIsMe: replySource?.isFromMe ?? false,
            replySenderDisplayName: replySource?.senderDisplayName,
            replySenderHandle: replySource?.senderHandle,
            replySenderPeerId: replySource?.senderPeerId,
            replyPreviewText: replySource.map { src in
                !src.body.isEmpty ? src.body : (src.sharedPost != nil ? "Shared post" : (src.mediaFilename ?? "Attachment"))
            },
            replyIsDeleted: replySource?.isDeleted ?? false,
            sharedPost: sharedPost?.toQuotedPreview(),
            mediaDataUrl: optimisticMediaDataUrl,
            mediaMime: attachment?.mime,
            mediaFilename: attachment?.filename,
            mediaKind: attachment?.kind,
            mediaSizeBytes: attachment?.sizeBytes
        )

        // <16ms synchronous append to active message thread + inbox preview
        advanceRefreshEpoch()
        let previousConversations = conversations
        let previousDraft = draftConversation
        inFlightOptimisticMessages[optimisticId] = optimisticMsg
        chatMessages.append(optimisticMsg)
        let previewText = !trimmed.isEmpty
            ? trimmed
            : (sharedPost != nil ? "Shared post" : (attachment?.filename ?? "Attachment"))
        if let convIdx = conversations.firstIndex(where: { $0.id == channel }) {
            var updated = conversations.remove(at: convIdx)
            updated.lastMessagePreview = previewText
            updated.lastSenderDisplayName = myDisplayName
            updated.lastSenderHandle = myHandle
            updated.relativeTime = "Just now"
            updated.unreadCount = 0
            if updated.isPinned {
                conversations.insert(updated, at: 0)
            } else {
                let insertIdx = conversations.firstIndex(where: { !$0.isPinned }) ?? conversations.endIndex
                conversations.insert(updated, at: insertIdx)
            }
        } else if var seeded = targetConv {
            seeded.lastMessagePreview = previewText
            seeded.lastSenderDisplayName = myDisplayName
            seeded.lastSenderHandle = myHandle
            seeded.relativeTime = "Just now"
            seeded.unreadCount = 0
            let insertIdx = conversations.firstIndex(where: { !$0.isPinned }) ?? conversations.endIndex
            conversations.insert(seeded, at: insertIdx)
        }

        func rollbackOptimisticSend() {
            inFlightOptimisticMessages.removeValue(forKey: optimisticId)
            guard accountSessionEpoch == capturedAccountEpoch else { return }
            advanceRefreshEpoch()
            chatMessages.removeAll { $0.id == optimisticId }
            conversations = previousConversations
            draftConversation = previousDraft
        }

        var uploaded: MyceliumUploadedMedia? = nil
        if let attachment {
            uploaded = await mediaUploadScrub(
                data: attachment.data,
                filename: attachment.filename,
                mime: attachment.mime,
                allowAnyFile: true
            )
            guard accountSessionEpoch == capturedAccountEpoch else {
                inFlightOptimisticMessages.removeValue(forKey: optimisticId)
                return false
            }
            if uploaded == nil {
                rollbackOptimisticSend()
                return false
            }
        }

        var payload: [String: Any] = ["body": trimmed]
        if !isDraftChannel && !channel.isEmpty {
            payload["channel"] = channel
        }
        if let replyToId, !replyToId.isEmpty { payload["replyToId"] = replyToId }
        if let sharedPost { payload["sharedPostId"] = sharedPost.id }
        if let uploaded {
            payload["mediaUri"] = uploaded.uri
            payload["mediaMime"] = uploaded.mime
            if !uploaded.filename.isEmpty { payload["mediaFilename"] = uploaded.filename }
        }
        if let conv = targetConv {
            if !conv.participantHandles.isEmpty { payload["participantHandles"] = conv.participantHandles }
            if !conv.participantPeerIds.isEmpty { payload["participantPeerIds"] = conv.participantPeerIds }
            if conv.resolvedChannelKind == "dm",
               let partner = (conv.partnerPeerId?.isEmpty == false ? conv.partnerPeerId : conv.partnerRootId),
               !partner.isEmpty {
                payload["recipientPeerId"] = partner
            }
            if conv.resolvedChannelKind != "dm", !conv.title.isEmpty { payload["title"] = conv.title }
            if let eid = conv.eventId, !eid.isEmpty { payload["eventId"] = eid }
        }
        advanceRefreshEpoch()
        let resp = await dispatchIpc("chat_send", payload: payload)
        inFlightOptimisticMessages.removeValue(forKey: optimisticId)
        guard accountSessionEpoch == capturedAccountEpoch else { return false }
        guard (resp["ok"] as? Bool) == true else {
            rollbackOptimisticSend()
            showToast(Self.ipcError(resp, fallback: "Couldn't send message."))
            return false
        }
        if let canonical = (resp["conversationId"] as? String) ?? ((resp["message"] as? [String: Any])?["channel"] as? String),
           !canonical.isEmpty {
            if draftConversation?.id == channel { draftConversation = nil }
            if canonical != channel {
                for idx in chatMessages.indices where chatMessages[idx].channel == channel {
                    chatMessages[idx].channel = canonical
                }
                if let draftConvIdx = conversations.firstIndex(where: { $0.id == channel }) {
                    if conversations.contains(where: { $0.id == canonical }) {
                        conversations.remove(at: draftConvIdx)
                    } else {
                        conversations[draftConvIdx].id = canonical
                    }
                }
                navStack.replaceAll(matching: .chatThread(conversationId: channel), with: .chatThread(conversationId: canonical))
                if selectedConversationId == channel { selectedConversationId = canonical }
            }
        } else if draftConversation?.id == channel {
            draftConversation = nil
        }
        if sharedPost != nil { showToast("Sent to \(targetConv?.title ?? "chat")") }
        await refreshFromRuntime()
        return true
    }

    public func reactToChatMessage(messageId: String, emoji: String) async {
        let capturedAccountEpoch = accountSessionEpoch
        let cleanId = messageId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanEmoji = emoji.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty, !cleanEmoji.isEmpty else { return }

        advanceRefreshEpoch()
        var savedSnapshot: (index: Int, reactions: [String: Int], myReactions: [String])? = nil
        if let idx = chatMessages.firstIndex(where: { $0.id == cleanId }) {
            savedSnapshot = (idx, chatMessages[idx].reactions, chatMessages[idx].myReactions)
            if let existingPos = chatMessages[idx].myReactions.firstIndex(of: cleanEmoji) {
                chatMessages[idx].myReactions.remove(at: existingPos)
                let nextCount = (chatMessages[idx].reactions[cleanEmoji] ?? 1) - 1
                if nextCount <= 0 {
                    chatMessages[idx].reactions.removeValue(forKey: cleanEmoji)
                } else {
                    chatMessages[idx].reactions[cleanEmoji] = nextCount
                }
            } else {
                chatMessages[idx].myReactions.append(cleanEmoji)
                chatMessages[idx].reactions[cleanEmoji] = (chatMessages[idx].reactions[cleanEmoji] ?? 0) + 1
            }
        }

        let resp = await dispatchIpc("chat_react", payload: ["messageId": cleanId, "emoji": cleanEmoji])
        guard accountSessionEpoch == capturedAccountEpoch else { return }
        guard (resp["ok"] as? Bool) == true else {
            advanceRefreshEpoch()
            if let snap = savedSnapshot, let currentIdx = chatMessages.firstIndex(where: { $0.id == cleanId }) {
                chatMessages[currentIdx].reactions = snap.reactions
                chatMessages[currentIdx].myReactions = snap.myReactions
            }
            let err = Self.ipcError(resp, fallback: "")
            if !err.isEmpty { showToast(err) }
            return
        }
        await refreshFromRuntime()
    }

    @discardableResult
    public func editChatMessage(conversationId: String, messageId: String, body: String) async -> Bool {
        let cleanConv = conversationId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanMsg = messageId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanMsg.isEmpty, !trimmed.isEmpty else { return false }
        if let existing = chatMessages.first(where: { $0.id == cleanMsg && (cleanConv.isEmpty || $0.channel == cleanConv) })
            ?? chatMessages.first(where: { $0.id == cleanMsg }),
           (!existing.isFromMe || !existing.canEdit) { return false }
        var payload: [String: Any] = ["messageId": cleanMsg, "body": trimmed]
        if !cleanConv.isEmpty { payload["conversationId"] = cleanConv; payload["channel"] = cleanConv }
        let resp = await dispatchIpc("chat_edit", payload: payload)
        let ok = (resp["ok"] as? Bool) == true
        if ok { await refreshFromRuntime() } else { showToast(Self.ipcError(resp, fallback: "Couldn't edit message.")) }
        return ok
    }

    @discardableResult
    public func deleteChatMessage(conversationId: String, messageId: String) async -> Bool {
        let cleanConv = conversationId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanMsg = messageId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanMsg.isEmpty else { return false }
        if let existing = chatMessages.first(where: { $0.id == cleanMsg && (cleanConv.isEmpty || $0.channel == cleanConv) })
            ?? chatMessages.first(where: { $0.id == cleanMsg }),
           (!existing.isFromMe || !existing.canDelete) { return false }
        var payload: [String: Any] = ["messageId": cleanMsg]
        if !cleanConv.isEmpty { payload["conversationId"] = cleanConv; payload["channel"] = cleanConv }
        let resp = await dispatchIpc("chat_delete", payload: payload)
        let ok = (resp["ok"] as? Bool) == true
        if ok { await refreshFromRuntime() } else { showToast(Self.ipcError(resp, fallback: "Couldn't delete message.")) }
        return ok
    }

    public func writeWallNote(peerId: String, text: String, photoData: Data? = nil) async {
        let clean = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty || photoData != nil else { return }
        var uploaded: (uri: String, mime: String)? = nil
        if let d = photoData {
            uploaded = await uploadMediaData(d)
            if uploaded == nil { return }
        }
        var payload: [String: Any] = ["peerId": peerId, "body": clean]
        if let uploaded { payload["mediaUri"] = uploaded.uri; payload["mediaMime"] = uploaded.mime }
        let resp = await dispatchIpc("wall_post_publish", payload: payload)
        if (resp["ok"] as? Bool) == true {
            showToast("Posted to wall")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't post to wall."))
        }
    }

    @discardableResult
    public func editWallPost(wallPostId: String, targetPeerId: String, body: String) async -> Bool {
        let cleanId = wallPostId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanTarget = targetPeerId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty, !trimmed.isEmpty else { return false }
        var payload: [String: Any] = ["wallPostId": cleanId, "body": trimmed]
        if !cleanTarget.isEmpty { payload["targetPeerId"] = cleanTarget }
        let resp = await dispatchIpc("wall_post_edit", payload: payload)
        let ok = (resp["ok"] as? Bool) == true
        if ok { showToast("Wall note updated"); await refreshFromRuntime() }
        else { showToast(Self.ipcError(resp, fallback: "Couldn't update wall note.")) }
        return ok
    }

    @discardableResult
    public func deleteWallPost(wallPostId: String, targetPeerId: String) async -> Bool {
        let cleanId = wallPostId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanTarget = targetPeerId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return false }
        var payload: [String: Any] = ["wallPostId": cleanId]
        if !cleanTarget.isEmpty { payload["targetPeerId"] = cleanTarget }
        let resp = await dispatchIpc("wall_post_delete", payload: payload)
        let ok = (resp["ok"] as? Bool) == true
        if ok { showToast("Wall note deleted"); await refreshFromRuntime() }
        else { showToast(Self.ipcError(resp, fallback: "Couldn't delete wall note.")) }
        return ok
    }

    public func followFriend(peerId: String) async {
        let resp = await dispatchIpc("friend_follow", payload: ["peerId": peerId])
        if (resp["ok"] as? Bool) == true {
            showToast("Following \(friends.first(where: { $0.id == peerId })?.displayName ?? "friend")")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't follow friend."))
        }
    }

    public func unfollowFriend(peerId: String) async {
        let resp = await dispatchIpc("friend_unfollow", payload: ["peerId": peerId])
        if (resp["ok"] as? Bool) == true {
            showToast("Unfollowed")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't unfollow friend."))
        }
    }

    public func removeFriend(peerId: String) async {
        let capturedAccountEpoch = accountSessionEpoch
        let cleanId = peerId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return }
        let matchedRootId = friends.first(where: { $0.id == cleanId || (!$0.rootId.isEmpty && $0.rootId == cleanId) })?.rootId ?? ""
        advanceRefreshEpoch()
        var payload: [String: Any] = ["peerId": cleanId]
        if !matchedRootId.isEmpty { payload["rootId"] = matchedRootId }
        let resp = await dispatchIpc("friend_remove", window: "main-shell", payload: payload)
        guard accountSessionEpoch == capturedAccountEpoch else { return }
        if (resp["ok"] as? Bool) == true {
            advanceRefreshEpoch()
            let idsToPrune = Set([cleanId, matchedRootId].filter { !$0.isEmpty })
            friends.removeAll { idsToPrune.contains($0.id) || (!$0.rootId.isEmpty && idsToPrune.contains($0.rootId)) }
            if idsToPrune.contains(selectedProfileId) { selectedProfileId = "local" }
            if let sfid = selectedFriendProfileId, idsToPrune.contains(sfid) { selectedFriendProfileId = nil }
            for id in idsToPrune { transientProfilePreviews.removeValue(forKey: id) }
            navStack.popMatching { if case .userProfile(let openPid) = $0 { return idsToPrune.contains(openPid) }; return false }
            applyNavStackToState()
            showToast("Removed friend")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't remove friend."))
        }
    }

    @discardableResult
    public func introduceFriends(friendAId: String, friendBId: String, note: String = "") async -> Bool {
        let cleanA = friendAId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanB = friendBId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanNote = note.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanA.isEmpty, !cleanB.isEmpty, cleanA != cleanB else { return false }
        let resp = await dispatchIpc("friend_introduce", payload: ["friendAId": cleanA, "friendBId": cleanB, "note": cleanNote])
        let ok = (resp["ok"] as? Bool) == true
        if ok { showToast("Introduction sent"); await refreshFromRuntime() }
        else { showToast(Self.ipcError(resp, fallback: "Couldn't send introduction.")) }
        return ok
    }

    @discardableResult
    public func acceptIntroduction(introId: String) async -> Bool {
        let cleanId = introId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return false }
        let resp = await dispatchIpc("introduction_accept", payload: ["introId": cleanId])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            let connectErr = (resp["connectError"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            showToast(connectErr.isEmpty ? "Friend added" : "Friend added. Couldn't reach them right now — they'll connect when online.")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't add friend."))
        }
        return ok
    }

    @discardableResult
    public func rejectIntroduction(introId: String) async -> Bool {
        let cleanId = introId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return false }
        let resp = await dispatchIpc("introduction_reject", payload: ["introId": cleanId])
        let ok = (resp["ok"] as? Bool) == true
        if ok { showToast("Introduction dismissed"); await refreshFromRuntime() }
        else { showToast(Self.ipcError(resp, fallback: "Couldn't dismiss introduction.")) }
        return ok
    }

    private static func normalizedHandleKey(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasPrefix("@") { s.removeFirst() }
        if s.hasSuffix(".myc") { s.removeLast(4) }
        return s
    }

    private static func canonicalOrNormalizedHandleKey(canonical: String?, raw: String) -> String {
        if let c = canonical?.trimmingCharacters(in: .whitespacesAndNewlines), !c.isEmpty {
            return normalizedHandleKey(c)
        }
        return normalizedHandleKey(raw)
    }

    public func openMention(_ span: MyceliumBodySpan) {
        openAuthorProfile(
            peerId: span.targetPeerId ?? "",
            handle: span.handle ?? span.text,
            displayName: span.displayName ?? span.handle ?? span.text,
            rootId: span.targetRootId ?? ""
        )
    }

    public func openAuthorProfile(
        peerId: String,
        handle: String,
        shortTag: String = "",
        displayName: String = "",
        avatarDataUrl: String? = nil,
        avatarColorHex: String? = nil,
        rootId: String = "",
        introducedByPeerId: String? = nil,
        introducedByHandle: String? = nil,
        introducedByDisplayName: String? = nil
    ) {
        let cleanPeerId = peerId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanRootId = rootId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanHandle = handle.trimmingCharacters(in: .whitespacesAndNewlines)
        let rawNoAt = cleanHandle.hasPrefix("@") ? String(cleanHandle.dropFirst()) : cleanHandle
        let hashParts = rawNoAt.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let baseHandle = String(hashParts.first ?? "")
        let explicitTagRaw = hashParts.count > 1 ? String(hashParts[1]) : shortTag
        let explicitTag = explicitTagRaw
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "#"))
            .lowercased()
        let targetHandleKey = Self.normalizedHandleKey(baseHandle)
        let myBaseHandle = profile.handle.split(separator: "#", maxSplits: 1).first.map(String.init) ?? profile.handle
        let myHandleKey = Self.normalizedHandleKey(myBaseHandle)
        let effectiveLocalRoot = localRootId.isEmpty ? profile.rootId : localRootId
        let myShortTag = profile.shortTag.lowercased()

        let isExplicitSelf = cleanPeerId == "local"
            || cleanPeerId == "local-self"
            || (!localPeerId.isEmpty && !cleanPeerId.isEmpty && cleanPeerId.caseInsensitiveCompare(localPeerId) == .orderedSame)
            || (!localPeerId.isEmpty && !cleanRootId.isEmpty && cleanRootId.caseInsensitiveCompare(localPeerId) == .orderedSame)
            || (!effectiveLocalRoot.isEmpty && !cleanRootId.isEmpty && cleanRootId.caseInsensitiveCompare(effectiveLocalRoot) == .orderedSame)
            || (!effectiveLocalRoot.isEmpty && !cleanPeerId.isEmpty && cleanPeerId.caseInsensitiveCompare(effectiveLocalRoot) == .orderedSame)
        let hasExplicitCryptoId = !cleanPeerId.isEmpty || !cleanRootId.isEmpty
        let isSelf: Bool
        if isExplicitSelf {
            isSelf = true
        } else if hasExplicitCryptoId {
            isSelf = false
        } else if !myHandleKey.isEmpty && !targetHandleKey.isEmpty && targetHandleKey == myHandleKey {
            if !explicitTag.isEmpty {
                isSelf = !myShortTag.isEmpty && explicitTag == myShortTag
            } else {
                let anotherFriendSharesHandle = friends.contains { f in
                    let isLocalEntry = (!effectiveLocalRoot.isEmpty && f.rootId.caseInsensitiveCompare(effectiveLocalRoot) == .orderedSame)
                        || (!localPeerId.isEmpty && f.id.caseInsensitiveCompare(localPeerId) == .orderedSame)
                    if isLocalEntry { return false }
                    let fBase = f.handle.split(separator: "#", maxSplits: 1).first.map(String.init) ?? f.handle
                    return Self.normalizedHandleKey(fBase) == targetHandleKey
                }
                isSelf = !anotherFriendSharesHandle
            }
        } else {
            isSelf = false
        }
        if isSelf {
            selectedFriendProfileId = nil
            selectedProfileId = "local"
            navStack.push(.userProfile(peerId: "local"))
            applyNavStackToState()
            return
        }
        if let match = friends.first(where: { f in
            let fBase = f.handle.split(separator: "#", maxSplits: 1).first.map(String.init) ?? f.handle
            let fTag = f.shortTag.lowercased()
            let handleMatches = !hasExplicitCryptoId
                && !targetHandleKey.isEmpty
                && Self.normalizedHandleKey(fBase) == targetHandleKey
                && (explicitTag.isEmpty || (!fTag.isEmpty && fTag == explicitTag))
            return (!cleanPeerId.isEmpty && (f.id.caseInsensitiveCompare(cleanPeerId) == .orderedSame || (!f.rootId.isEmpty && f.rootId.caseInsensitiveCompare(cleanPeerId) == .orderedSame)))
                || (!cleanRootId.isEmpty && (f.rootId.caseInsensitiveCompare(cleanRootId) == .orderedSame || f.id.caseInsensitiveCompare(cleanRootId) == .orderedSame))
                || handleMatches
        }) {
            transientProfilePreviews.removeValue(forKey: match.id)
            selectedFriendProfileId = match.id
            navStack.push(.userProfile(peerId: match.id))
            applyNavStackToState()
            return
        }
        let targetId = !cleanPeerId.isEmpty ? cleanPeerId : (!cleanRootId.isEmpty ? cleanRootId : cleanHandle)
        guard !targetId.isEmpty else { return }
        let resolvedHandle = cleanHandle.isEmpty ? "@author" : (cleanHandle.hasPrefix("@") ? cleanHandle : "@\(cleanHandle)")
        let resolvedRoot = cleanRootId.isEmpty ? cleanPeerId : cleanRootId
        let cleanDisplay = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        transientProfilePreviews[targetId] = MyceliumFriend(
            id: targetId,
            handle: resolvedHandle,
            shortTag: shortTag.isEmpty ? String(resolvedRoot.prefix(4)) : shortTag,
            displayName: cleanDisplay.isEmpty ? resolvedHandle : cleanDisplay,
            avatarDataUrl: avatarDataUrl,
            avatarColorHex: avatarColorHex,
            isOnline: false,
            isFollowing: false,
            isFriend: false,
            rootId: resolvedRoot,
            introducedByPeerId: introducedByPeerId,
            introducedByHandle: introducedByHandle,
            introducedByDisplayName: introducedByDisplayName
        )
        selectedFriendProfileId = targetId
        navStack.push(.userProfile(peerId: targetId))
        applyNavStackToState()
    }

    public func followPublicAuthor(_ author: MyceliumFriend) async {
        await updatePublicAuthorFollow(author, command: "author_follow", toast: "Following \(author.displayName)")
    }

    public func unfollowPublicAuthor(_ author: MyceliumFriend) async {
        await updatePublicAuthorFollow(author, command: "author_unfollow", toast: "Unfollowed \(author.displayName)")
    }

    private func updatePublicAuthorFollow(_ author: MyceliumFriend, command: String, toast: String) async {
        var payload: [String: Any] = ["rootId": author.rootId.isEmpty ? author.id : author.rootId, "peerId": author.id, "handle": author.handle, "displayName": author.displayName]
        if let av = author.avatarDataUrl, !av.isEmpty { payload["avatarDataUrl"] = av }
        let resp = await dispatchIpc(command, payload: payload)
        if (resp["ok"] as? Bool) == true {
            showToast(toast)
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't update follow state."))
        }
    }

    public func performSearch(query: String) async {
        searchEpoch &+= 1
        let capturedSearchEpoch = searchEpoch
        let capturedAccountEpoch = accountSessionEpoch
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { searchResults = MyceliumSearchResults(); return }
        let data = await runOnBridgeQueue { MyceliumFFIBridge.dispatchIpcData(windowLabel: "main-shell", command: "feed_search", payload: ["query": trimmed]) }
        guard !Task.isCancelled,
              accountSessionEpoch == capturedAccountEpoch,
              searchEpoch == capturedSearchEpoch else {
            return
        }
        searchResults = (try? JSONDecoder().decode(MyceliumSearchResults.self, from: data)) ?? MyceliumSearchResults()
    }

    public func openEvent(eventId: String) {
        let cleanId = eventId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { selectTab(.events); return }
        focusedEventId = cleanId
        navStack.push(.eventFocus(eventId: cleanId))
        applyNavStackToState()
    }

    public func createEvent(
        title: String,
        description: String,
        startsUnixS: UInt64,
        startsLabel: String,
        address: String,
        invitees: [(peerId: String, handle: String, canInvite: Bool)] = [],
        rsvpDeadlineMode: String = "relative",
        rsvpDeadlineOffsetS: UInt64? = nil,
        rsvpDeadlineUnixS: UInt64? = nil,
        parentGroupId: String? = nil,
        isLocal: Bool = false,
        checkinEnabled: Bool = false
    ) async {
        let cleanTitle = title.trimmingCharacters(in: .whitespacesAndNewlines), cleanAddr = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanTitle.isEmpty, !cleanAddr.isEmpty else { return }
        let inviteesPayload: [[String: Any]] = invitees.map { inv in
            var obj: [String: Any] = ["canInvite": inv.canInvite]
            if !inv.peerId.isEmpty { obj["peerId"] = inv.peerId }
            if !inv.handle.isEmpty { obj["handle"] = inv.handle }
            return obj
        }
        var payload: [String: Any] = [
            "title": cleanTitle,
            "description": description.trimmingCharacters(in: .whitespacesAndNewlines),
            "startsUnixS": startsUnixS,
            "startsLabel": startsLabel.trimmingCharacters(in: .whitespacesAndNewlines),
            "secretVenue": cleanAddr,
            "invitees": inviteesPayload,
            "rsvpDeadlineMode": rsvpDeadlineMode,
            "checkinEnabled": checkinEnabled,
        ]
        if let offset = rsvpDeadlineOffsetS { payload["rsvpDeadlineOffsetS"] = offset }
        if let unix = rsvpDeadlineUnixS { payload["rsvpDeadlineUnixS"] = unix }
        if isLocal {
            payload["isLocal"] = true
        } else if let gid = parentGroupId?.trimmingCharacters(in: .whitespacesAndNewlines), !gid.isEmpty {
            payload["parentGroupId"] = gid
        }
        let resp = await dispatchIpc("gathering_create", payload: payload)
        guard (resp["ok"] as? Bool) == true else {
            showToast(Self.ipcError(resp, fallback: "Couldn't create event."))
            return
        }
        showToast("Event created!"); await refreshFromRuntime()
    }

    @discardableResult
    public func editGathering(
        eventId: String, title: String, description: String, startsUnixS: UInt64, startsAt: String, location: String,
        rsvpDeadlineMode: String? = nil, rsvpDeadlineOffsetS: UInt64? = nil, rsvpDeadlineUnixS: UInt64? = nil
    ) async -> Bool {
        let cleanId = eventId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanDesc = description.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanStartsAt = startsAt.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanLocation = location.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty, !cleanTitle.isEmpty else { return false }
        var payload: [String: Any] = [
            "eventId": cleanId, "title": cleanTitle, "description": cleanDesc, "startsUnixS": startsUnixS,
            "startsAt": cleanStartsAt, "startsLabel": cleanStartsAt, "location": cleanLocation, "secretVenue": cleanLocation,
        ]
        if let mode = rsvpDeadlineMode { payload["rsvpDeadlineMode"] = mode }
        if let offset = rsvpDeadlineOffsetS { payload["rsvpDeadlineOffsetS"] = offset }
        if let unix = rsvpDeadlineUnixS { payload["rsvpDeadlineUnixS"] = unix }
        let resp = await dispatchIpc("gathering_edit", payload: payload)
        let ok = (resp["ok"] as? Bool) == true
        if ok { showToast("Event updated"); await refreshFromRuntime() }
        else { showToast(Self.ipcError(resp, fallback: "Couldn't update event.")) }
        return ok
    }

    @discardableResult
    public func editEvent(
        eventId: String, title: String, description: String, startsUnixS: UInt64, startsAt: String, location: String,
        rsvpDeadlineMode: String? = nil, rsvpDeadlineOffsetS: UInt64? = nil, rsvpDeadlineUnixS: UInt64? = nil
    ) async -> Bool {
        await editGathering(
            eventId: eventId, title: title, description: description, startsUnixS: startsUnixS, startsAt: startsAt,
            location: location, rsvpDeadlineMode: rsvpDeadlineMode, rsvpDeadlineOffsetS: rsvpDeadlineOffsetS,
            rsvpDeadlineUnixS: rsvpDeadlineUnixS
        )
    }

    @discardableResult
    public func inviteToEvent(
        eventId: String, invitees: [(peerId: String, handle: String, canInvite: Bool)]
    ) async -> Bool {
        let cleanId = eventId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty, !invitees.isEmpty else { return false }
        let inviteesPayload: [[String: Any]] = invitees.map { inv in
            var obj: [String: Any] = ["canInvite": inv.canInvite]
            if !inv.peerId.isEmpty { obj["peerId"] = inv.peerId }
            if !inv.handle.isEmpty { obj["handle"] = inv.handle }
            return obj
        }
        let resp = await dispatchIpc("gathering_invite", payload: ["eventId": cleanId, "invitees": inviteesPayload])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            let count = (resp["invitedCount"] as? Int) ?? invitees.count
            showToast(count == 1 ? "Invitation sent" : "\(count) invitations sent")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't send invitations."))
        }
        return ok
    }

    @discardableResult
    public func deleteGathering(eventId: String) async -> Bool {
        let cleanId = eventId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return false }
        let matchedEventConvId = events.first(where: { $0.id == cleanId || $0.eventId == cleanId })?.conversationId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let relatedConvIds = Set(
            allConversations
                .filter { $0.eventId == cleanId || (!matchedEventConvId.isEmpty && $0.id == matchedEventConvId) || $0.id == "evt:\(cleanId)" || $0.id == "draft:evt:\(cleanId)" }
                .map(\.id)
                + (matchedEventConvId.isEmpty ? [] : [matchedEventConvId])
                + ["evt:\(cleanId)", "draft:evt:\(cleanId)"]
        )
        let resp = await dispatchIpc("gathering_delete", payload: ["eventId": cleanId])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            if focusedEventId == cleanId { focusedEventId = nil }
            if let draftId = draftConversation?.id, relatedConvIds.contains(draftId) { draftConversation = nil }
            navStack.popMatching { route in
                switch route {
                case .eventFocus(let id): return id == cleanId
                case .chatThread(let cid): return relatedConvIds.contains(cid)
                default: return false
                }
            }
            applyNavStackToState(); showToast("Event deleted"); await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't delete event."))
        }
        return ok
    }

    public func rsvpEvent(eventId: String, choice: EventRsvpChoice, bringingItem: String = "") async {
        let capturedAccountEpoch = accountSessionEpoch
        let cleanItem = bringingItem.trimmingCharacters(in: .whitespacesAndNewlines)
        var previousEvent: MyceliumEventItem? = nil
        let wasUnlocking = unlockingVenueEventIds.contains(eventId)
        advanceRefreshEpoch()

        if let idx = events.firstIndex(where: { $0.id == eventId || $0.eventId == eventId }) {
            let prev = events[idx]
            previousEvent = prev
            let oldChoice = prev.myRsvp
            if oldChoice != choice {
                var updated = prev
                if oldChoice == .going { updated.goingCount = max(0, updated.goingCount - 1) }
                else if oldChoice == .maybe { updated.maybeCount = max(0, updated.maybeCount - 1) }
                else if oldChoice == .notGoing { updated.notGoingCount = max(0, updated.notGoingCount - 1) }

                if choice == .going { updated.goingCount += 1 }
                else if choice == .maybe { updated.maybeCount += 1 }
                else if choice == .notGoing { updated.notGoingCount += 1 }

                updated.myRsvp = choice
                updated.isEventChatMember = updated.isHost || choice == .going || choice == .maybe

                let myRoot = localRootId.isEmpty ? profile.rootId : localRootId
                let myPeer = localPeerId.isEmpty ? profile.peerId : localPeerId
                let isLocalAttendee: (MyceliumEventAttendee) -> Bool = { att in
                    att.isMe
                        || (!myRoot.isEmpty && att.rootId.caseInsensitiveCompare(myRoot) == .orderedSame)
                        || (!myPeer.isEmpty && att.peerId.caseInsensitiveCompare(myPeer) == .orderedSame)
                }
                let existingMe = updated.goingAttendees.first(where: isLocalAttendee)
                    ?? updated.maybeAttendees.first(where: isLocalAttendee)
                    ?? updated.notGoingAttendees.first(where: isLocalAttendee)
                    ?? updated.invitedAttendees.first(where: isLocalAttendee)
                updated.goingAttendees.removeAll(where: isLocalAttendee)
                updated.maybeAttendees.removeAll(where: isLocalAttendee)
                updated.notGoingAttendees.removeAll(where: isLocalAttendee)
                updated.invitedAttendees.removeAll(where: isLocalAttendee)

                var meEntry = existingMe ?? MyceliumEventAttendee()
                if meEntry.peerId.isEmpty { meEntry.peerId = myPeer }
                if meEntry.rootId.isEmpty { meEntry.rootId = myRoot }
                if meEntry.handle.isEmpty { meEntry.handle = profile.handle.isEmpty ? "@you" : profile.handle }
                if meEntry.displayName.isEmpty || meEntry.displayName == "Guest" {
                    meEntry.displayName = profile.displayName.isEmpty ? meEntry.handle : profile.displayName
                }
                meEntry.avatarDataUrl = meEntry.avatarDataUrl ?? profile.avatarDataUrl
                meEntry.avatarColorHex = meEntry.avatarColorHex ?? profile.avatarColorHex
                meEntry.isMe = true
                meEntry.isOnline = true
                meEntry.status = choice.rawValue
                if !cleanItem.isEmpty { meEntry.bringingItem = cleanItem }

                switch choice {
                case .going: updated.goingAttendees.insert(meEntry, at: 0)
                case .maybe: updated.maybeAttendees.insert(meEntry, at: 0)
                case .notGoing: updated.notGoingAttendees.insert(meEntry, at: 0)
                }
                events[idx] = updated

                if choice == .going && !updated.isHost && (updated.revealedVenue ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    unlockingVenueEventIds.insert(eventId)
                } else {
                    unlockingVenueEventIds.remove(eventId)
                }
            }
        }

        var payload: [String: Any] = ["eventId": eventId, "status": choice.rawValue]
        if !cleanItem.isEmpty { payload["bringingItem"] = cleanItem }
        let resp = await dispatchIpc("gathering_rsvp", payload: payload)
        guard accountSessionEpoch == capturedAccountEpoch else { return }
        guard (resp["ok"] as? Bool) == true else {
            advanceRefreshEpoch()
            if let prev = previousEvent,
               let restoreIdx = events.firstIndex(where: { $0.id == eventId || $0.eventId == eventId }) {
                events[restoreIdx] = prev
            }
            if !wasUnlocking { unlockingVenueEventIds.remove(eventId) }
            let err = Self.ipcError(resp, fallback: "Couldn't update RSVP.")
            if !err.isEmpty { showToast(err) }
            return
        }
        await refreshFromRuntime()
        unlockingVenueEventIds.remove(eventId)
    }

    public func openEventChat(for event: MyceliumEventItem) {
        guard event.isEventChatMember else {
            showToast("RSVP \"Going\" or \"Maybe\" to join the event chat.")
            return
        }
        let explicitConvId = event.conversationId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let existing = allConversations.first(where: {
            (!explicitConvId.isEmpty && $0.id == explicitConvId) || $0.eventId == event.id
        })
        let channelId: String
        if let existing {
            channelId = existing.id
            draftConversation = nil
        } else {
            channelId = !explicitConvId.isEmpty ? explicitConvId : "draft:evt:\(event.id)"
            let chatMembers = (event.goingAttendees + event.maybeAttendees).map { $0.toConversationParticipant() }
            let goingOnly = event.goingAttendees.map { $0.toConversationParticipant() }
            let resolvedParticipants: [MyceliumConversationParticipant] = chatMembers.isEmpty
                ? [
                    MyceliumConversationParticipant(
                        peerId: localPeerId.isEmpty ? profile.peerId : localPeerId,
                        handle: profile.handle.isEmpty ? "@you" : profile.handle,
                        displayName: profile.displayName.isEmpty ? (profile.handle.isEmpty ? "You" : profile.handle) : profile.displayName,
                        avatarDataUrl: profile.avatarDataUrl,
                        isOnline: true,
                        isMe: true
                    )
                ]
                : chatMembers
            draftConversation = MyceliumConversation(
                id: channelId,
                kind: "event",
                title: event.title,
                eventId: event.id,
                participantHandles: resolvedParticipants.map(\.handle),
                participantPeerIds: resolvedParticipants.map(\.peerId),
                participants: resolvedParticipants,
                goingAttendees: goingOnly
            )
        }
        openConversation(channelId: channelId)
    }

    public func fetchEventCheckinQr(eventId: String) async -> EventCheckinQrPayload? {
        let cleanId = eventId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return nil }
        let resp = await dispatchIpc("gathering_checkin_qr", payload: ["eventId": cleanId])
        guard (resp["ok"] as? Bool) == true,
              let uri = resp["uri"] as? String, !uri.isEmpty else {
            showToast(Self.ipcError(resp, fallback: "Couldn't prepare check-in code."))
            return nil
        }
        let title = (resp["title"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let matrix = await runOnBridgeQueue { MyceliumFFIBridge.encodeQrMatrix(uri) }
        return EventCheckinQrPayload(eventId: cleanId, title: title, uri: uri, qrMatrix: matrix)
    }

    @discardableResult
    public func scanEventCheckin(uri: String) async -> Bool {
        let cleanUri = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        lastCheckinError = nil
        guard !cleanUri.isEmpty else {
            lastCheckinError = "Scan or paste a valid check-in code."
            return false
        }
        let resp = await dispatchIpc("gathering_checkin_scan", payload: ["uri": cleanUri])
        guard (resp["ok"] as? Bool) == true else {
            let msg = Self.ipcError(resp, fallback: "Couldn't check in with that code.")
            lastCheckinError = msg
            showToast(msg)
            return false
        }
        lastCheckinError = nil
        showToast("Checked in!")
        await refreshFromRuntime()
        return true
    }

    public func refreshInviteTicket() async {
        let capturedAccountEpoch = accountSessionEpoch
        let capturedInviteEpoch = inviteTicketEpoch
        let resp = await runOnBridgeQueue { MyceliumFFIBridge.dispatchIpc(windowLabel: "main-shell", command: "pair_ticket_mint") }
        guard !Task.isCancelled,
              accountSessionEpoch == capturedAccountEpoch,
              inviteTicketEpoch == capturedInviteEpoch else {
            return
        }
        if let uri = resp["uri"] as? String, !uri.isEmpty {
            let matrix = await runOnBridgeQueue { MyceliumFFIBridge.encodeQrMatrix(uri) }
            guard !Task.isCancelled,
                  accountSessionEpoch == capturedAccountEpoch,
                  inviteTicketEpoch == capturedInviteEpoch else {
                return
            }
            currentInviteUri = uri
            currentInviteQr = matrix
        }
        if let share = (resp["shareUrl"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !share.isEmpty {
            inviteShareUrl = share
        }
        if let installer = (resp["appInstallerUrl"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !installer.isEmpty {
            appInstallerUrl = installer
        }
    }

    @discardableResult
    public func rotateInviteTicket() async -> Bool {
        inviteTicketEpoch &+= 1
        let capturedAccountEpoch = accountSessionEpoch
        let capturedInviteEpoch = inviteTicketEpoch
        let resp = await dispatchIpc("pair_ticket_rotate")
        guard accountSessionEpoch == capturedAccountEpoch,
              inviteTicketEpoch == capturedInviteEpoch else {
            return false
        }
        guard (resp["ok"] as? Bool) == true,
              let uri = resp["uri"] as? String, !uri.isEmpty else {
            showToast(Self.ipcError(resp, fallback: "Couldn't rotate invite code."))
            return false
        }
        let matrix = await runOnBridgeQueue { MyceliumFFIBridge.encodeQrMatrix(uri) }
        guard accountSessionEpoch == capturedAccountEpoch,
              inviteTicketEpoch == capturedInviteEpoch else {
            return false
        }
        currentInviteUri = uri
        if let share = (resp["shareUrl"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !share.isEmpty {
            inviteShareUrl = share
        }
        currentInviteQr = matrix
        showToast("Invite code rotated")
        return true
    }

    @discardableResult
    public func acceptFriendInvite(rootId: String) async -> Bool {
        let cleanId = rootId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return false }
        let resp = await dispatchIpc("friend_invite_accept", payload: ["rootId": cleanId])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast("Friend request accepted")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't accept friend request."))
        }
        return ok
    }

    @discardableResult
    public func declineFriendInvite(rootId: String) async -> Bool {
        let cleanId = rootId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return false }
        let resp = await dispatchIpc("friend_invite_decline", payload: ["rootId": cleanId])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast("Friend request declined")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't update friend request."))
        }
        return ok
    }

    public func connectWithFriendCode(_ rawUri: String) async -> Bool {
        let uri = Self.extractCanonicalMyceliumUri(from: rawUri)
            ?? rawUri.trimmingCharacters(in: .whitespacesAndNewlines)
        lastPairError = nil
        guard uri.hasPrefix("myc://pair/") else {
            lastPairError = "That invite link didn't look right. Ask your friend for a fresh one."
            return false
        }
        let resp = await dispatchIpc("pair_ticket_connect", payload: ["uri": uri])
        guard (resp["ok"] as? Bool) == true else {
            let rawErr = ((resp["connectError"] as? String) ?? (resp["error"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            lastPairError = rawErr.isEmpty ? "Could not connect right now. Please try again." : rawErr
            return false
        }
        lastPairError = nil
        let respDisplayName = (resp["displayName"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let respHandle = (resp["handle"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let respPeerId = (resp["peerId"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let respRootId = (resp["rootId"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        lastFriendConnectedName = !respDisplayName.isEmpty ? respDisplayName : (!respHandle.isEmpty ? respHandle : "New Friend")
        lastConnectedFriendId = !respPeerId.isEmpty ? respPeerId : (!respRootId.isEmpty ? respRootId : nil)
        await refreshFromRuntime()
        if lastConnectedFriendId == nil, let name = lastFriendConnectedName {
            lastConnectedFriendId = friends.first(where: {
                $0.displayName.caseInsensitiveCompare(name) == .orderedSame
                    || (!respHandle.isEmpty && Self.normalizedHandleKey($0.handle) == Self.normalizedHandleKey(respHandle))
            })?.id
        }
        return true
    }

    public func isHandleMuted(_ handle: String) -> Bool {
        let norm = Self.normalizedHandleKey(handle)
        guard !norm.isEmpty else { return false }
        return mutedHandles.contains(where: { Self.normalizedHandleKey($0) == norm })
    }

    public func isMuted(rootId: String = "", peerId: String = "", handle: String = "") -> Bool {
        let cleanRid = rootId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let cleanPid = peerId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !mutedRootIds.isEmpty {
            if !cleanRid.isEmpty && mutedRootIds.contains(cleanRid) { return true }
            if !cleanPid.isEmpty && mutedRootIds.contains(cleanPid) { return true }
            if !cleanRid.isEmpty { return false }
        }
        return isHandleMuted(handle)
    }

    public func toggleMute(handle: String, rootId: String = "", peerId: String = "") {
        let trimmedHandle = handle.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedRoot = rootId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPeer = peerId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedHandle.isEmpty || !trimmedRoot.isEmpty || !trimmedPeer.isEmpty else { return }
        let currentlyMuted = isMuted(rootId: trimmedRoot, peerId: trimmedPeer, handle: trimmedHandle)
        let command = currentlyMuted ? "account_unmute" : "account_mute"
        var payload: [String: Any] = [:]
        if !trimmedHandle.isEmpty { payload["handle"] = trimmedHandle }
        if !trimmedRoot.isEmpty { payload["rootId"] = trimmedRoot }
        if !trimmedPeer.isEmpty { payload["peerId"] = trimmedPeer }
        advanceRefreshEpoch()
        spawnAccountScopedTask { store, capturedEpoch in
            _ = await store.runOnBridgeQueue { MyceliumFFIBridge.dispatchIpc(windowLabel: "main-shell", command: command, payload: payload) }
            guard store.accountSessionEpoch == capturedEpoch else { return }
            await store.refreshFromRuntime()
        }
    }

    // MARK: - State Synchronization (`initial_state` + open `feed_thread`)

    public func refreshFromRuntime() async {
        if isNodeReady && !appForegroundActive {
            pendingForegroundRefresh = true
            return
        }
        if let existing = inFlightRefreshTask { refreshPendingAfterInFlight = true; await existing.value; return }
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            repeat {
                self.refreshPendingAfterInFlight = false
                let capturedAccountEpoch = self.accountSessionEpoch
                let capturedRefreshEpoch = self.refreshEpoch
                let data = await self.runOnBridgeQueue { MyceliumFFIBridge.dispatchIpcData(windowLabel: "main-shell", command: "initial_state") }
                guard !Task.isCancelled, self.accountSessionEpoch == capturedAccountEpoch else { break }
                // Only apply the snapshot if no optimistic mutation advanced `refreshEpoch` while `initial_state` was in flight.
                if self.refreshEpoch == capturedRefreshEpoch,
                   let state = try? JSONDecoder().decode(InitialStatePayload.self, from: data) {
                    self.applyInitialState(state)
                }
                if self.accountSessionEpoch == capturedAccountEpoch,
                   let openPostId = self.activeThreadPostId {
                    await self.loadThread(postId: openPostId)
                }
                if self.refreshPendingAfterInFlight && !self.appForegroundActive {
                    self.refreshPendingAfterInFlight = false
                    self.pendingForegroundRefresh = true
                    break
                }
            } while self.refreshPendingAfterInFlight && !Task.isCancelled
        }
        inFlightRefreshTask = task
        await task.value
        if inFlightRefreshTask == task {
            inFlightRefreshTask = nil
        }
    }

    private func applyInitialState(_ s: InitialStatePayload) {
        if let pid = s.localPeerId ?? s.localProfile?.peerId, !pid.isEmpty { localPeerId = pid }
        if let rid = s.rootId ?? s.localRootId ?? s.localProfile?.rootId, !rid.isEmpty {
            localRootId = rid
            rootId = rid
        }
        if let did = s.deviceId, !did.isEmpty { deviceId = did }
        if let epoch = s.deviceEpoch { deviceEpoch = epoch }
        linkedDevices = s.linkedDevices ?? []
        if let lp = s.localProfile {
            if !lp.displayName.isEmpty { profile.displayName = lp.displayName }
            if !lp.handle.isEmpty { profile.handle = lp.handle }
            if let ch = lp.canonicalHandle, !ch.isEmpty { profile.canonicalHandle = ch }
            if let su = lp.shareUrl, !su.isEmpty {
                profile.shareUrl = su
                inviteShareUrl = su
            }
            profile.bio = lp.bio; profile.avatarDataUrl = lp.avatarDataUrl; profile.avatarColorHex = lp.avatarColorHex
            profile.bannerDataUrl = lp.bannerDataUrl; profile.peerId = lp.peerId; profile.rootId = lp.rootId
            profile.shortTag = lp.shortTag
            localWallNotes = lp.wallPosts
        } else if let lh = s.localHandle, !lh.isEmpty, profile.handle.isEmpty { profile.handle = lh }
        if let topCanonical = s.canonicalHandle ?? s.localCanonicalHandle, !topCanonical.isEmpty {
            profile.canonicalHandle = topCanonical
        }
        if let topShare = s.shareUrl, !topShare.isEmpty {
            inviteShareUrl = topShare
        }
        if let installer = s.appInstallerUrl?.trimmingCharacters(in: .whitespacesAndNewlines), !installer.isEmpty {
            appInstallerUrl = installer
        }
        if let ver = s.appVersion?.trimmingCharacters(in: .whitespacesAndNewlines), !ver.isEmpty {
            runtimeAppVersion = ver
        }
        let relays = s.relayAddrs ?? s.localProfile?.relayAddrs ?? []
        homeRelayAddr = relays.first(where: { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) ?? ""
        if let muted = s.mutedHandles { mutedHandles = Set(muted) }
        if let mutedRids = s.mutedRootIds {
            mutedRootIds = Set(mutedRids.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })
        }
        if let blockedRids = s.blockedRootIds {
            blockedRootIds = Set(blockedRids.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })
        }
        if let rawBlockedAccounts = s.blockedAccounts {
            blockedAccounts = rawBlockedAccounts
            for acct in rawBlockedAccounts where acct.isBlocked && !acct.rootId.isEmpty {
                blockedRootIds.insert(acct.rootId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
            }
        }
        if let reviewOpt = s.reviewOptedIn { reviewOptedIn = reviewOpt }
        if let pendingRev = s.pendingReviewCount { pendingReviewCount = max(0, pendingRev) }
        if let reachTier = s.myReachRestrictionTier { myReachRestrictionTier = max(0, min(3, reachTier)) }
        if let restrictExp = s.myRestrictionExpiresAtMs { myRestrictionExpiresAtMs = restrictExp }

        let previousFriends = friends
        let onlinePeers = s.connectedPeers ?? [], onlineIds = Set(onlinePeers.map(\.id))
        var mergedFriends: [MyceliumFriend] = onlinePeers
            .filter { !$0.isBlocked && !blockedRootIds.contains($0.rootId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()) }
            .map { var c = $0; c.isOnline = true; return c }
        for p in s.peers?.entries ?? [] {
            let pRootLower = p.rootId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if p.isBlocked || (!pRootLower.isEmpty && blockedRootIds.contains(pRootLower)) {
                mergedFriends.removeAll { $0.id == p.id || (!pRootLower.isEmpty && $0.rootId.lowercased() == pRootLower) }
                continue
            }
            if let idx = mergedFriends.firstIndex(where: { $0.id == p.id || (!p.rootId.isEmpty && $0.rootId == p.rootId) }) {
                if mergedFriends[idx].bio.isEmpty && !p.bio.isEmpty { mergedFriends[idx].bio = p.bio }
                if mergedFriends[idx].avatarDataUrl == nil { mergedFriends[idx].avatarDataUrl = p.avatarDataUrl }
                if mergedFriends[idx].bannerDataUrl == nil { mergedFriends[idx].bannerDataUrl = p.bannerDataUrl }
                if mergedFriends[idx].mutualFriends.isEmpty && !p.mutualFriends.isEmpty { mergedFriends[idx].mutualFriends = p.mutualFriends }
                if mergedFriends[idx].mutualFriendProfiles.isEmpty && !p.mutualFriendProfiles.isEmpty { mergedFriends[idx].mutualFriendProfiles = p.mutualFriendProfiles }
                if !p.wallNotes.isEmpty { mergedFriends[idx].wallNotes = p.wallNotes }
                if mergedFriends[idx].introducedByPeerId == nil { mergedFriends[idx].introducedByPeerId = p.introducedByPeerId }
                if mergedFriends[idx].introducedByHandle == nil { mergedFriends[idx].introducedByHandle = p.introducedByHandle }
                if mergedFriends[idx].introducedByDisplayName == nil { mergedFriends[idx].introducedByDisplayName = p.introducedByDisplayName }
                if mergedFriends[idx].rootId.isEmpty && !p.rootId.isEmpty { mergedFriends[idx].rootId = p.rootId }
                if mergedFriends[idx].shortTag.isEmpty && !p.shortTag.isEmpty { mergedFriends[idx].shortTag = p.shortTag }
                if mergedFriends[idx].canonicalHandle == nil { mergedFriends[idx].canonicalHandle = p.canonicalHandle }
                if mergedFriends[idx].shareUrl == nil { mergedFriends[idx].shareUrl = p.shareUrl }
                mergedFriends[idx].isFriend = p.isFriend
                mergedFriends[idx].isFollowing = p.isFollowing
                mergedFriends[idx].isBlocked = p.isBlocked
                mergedFriends[idx].reblockAvailableAtMs = max(mergedFriends[idx].reblockAvailableAtMs, p.reblockAvailableAtMs)
                mergedFriends[idx].restrictionTier = max(mergedFriends[idx].restrictionTier, p.restrictionTier)
            } else {
                var c = p; c.isOnline = c.isOnline || onlineIds.contains(p.id); mergedFriends.append(c)
            }
        }
        for fa in s.followedAuthors ?? [] where !fa.isBlocked && !blockedRootIds.contains(fa.rootId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()) && !mergedFriends.contains(where: { $0.id == fa.id || (!fa.rootId.isEmpty && $0.rootId == fa.rootId) }) {
            var c = fa; c.isFriend = false; c.isFollowing = true; mergedFriends.append(c)
        }
        friends = mergedFriends
        var removedFriendIds = Set<String>()
        for prev in previousFriends where prev.isFriend {
            let stillFriend = mergedFriends.contains(where: { $0.isFriend && ($0.id == prev.id || (!prev.rootId.isEmpty && $0.rootId == prev.rootId)) })
            if !stillFriend { removedFriendIds.insert(prev.id); if !prev.rootId.isEmpty { removedFriendIds.insert(prev.rootId) } }
        }
        for (key, preview) in transientProfilePreviews where preview.isFriend {
            let stillFriend = mergedFriends.contains(where: { $0.isFriend && ($0.id == key || (!preview.rootId.isEmpty && $0.rootId == preview.rootId)) })
            if !stillFriend { removedFriendIds.insert(key); if !preview.rootId.isEmpty { removedFriendIds.insert(preview.rootId) } }
        }
        if !removedFriendIds.isEmpty {
            for id in removedFriendIds { transientProfilePreviews.removeValue(forKey: id) }
            if let sfid = selectedFriendProfileId, removedFriendIds.contains(sfid) { selectedFriendProfileId = nil }
            if removedFriendIds.contains(selectedProfileId) { selectedProfileId = "local" }
            if navStack.routes.contains(where: { if case .userProfile(let pid) = $0 { return removedFriendIds.contains(pid) }; return false }) {
                navStack.popMatching { if case .userProfile(let pid) = $0 { return removedFriendIds.contains(pid) }; return false }
                applyNavStackToState()
            }
        }
        pruneTransientProfilePreviews()
        if let rawPosts = s.posts { posts = rawPosts }
        if let rawConvs = s.conversations { conversations = rawConvs }
        if let rawArchived = s.archivedConversations { archivedConversations = rawArchived }
        if let rawMsgs = s.chatMessages {
            if inFlightOptimisticMessages.isEmpty {
                chatMessages = rawMsgs
            } else {
                var combined = rawMsgs
                let existingIds = Set(rawMsgs.map(\.id))
                let pending = inFlightOptimisticMessages.values
                    .filter { !existingIds.contains($0.id) }
                    .sorted { $0.timestampMs < $1.timestampMs }
                combined.append(contentsOf: pending)
                chatMessages = combined
            }
        }
        if let rawEvents = s.gatherings { events = rawEvents }
        if let rawIntros = s.introductions { introductions = rawIntros }
        if let rawFriendInvites = s.pendingFriendInvites { pendingFriendInvites = rawFriendInvites }
        if let rawGroupInductions = s.pendingGroupInductions { pendingGroupInductions = rawGroupInductions }
        if let rawGroups = s.groups { groups = rawGroups }
        if let optIn = s.localBoardOptedIn {
            let changed = (localBoardOptedIn != optIn)
            localBoardOptedIn = optIn
            if changed {
                requestBleProximityMeshSync()
            }
        }
        if let defPseudo = s.localDefaultPseudonymous { localDefaultPseudonymous = defPseudo }
        if let air = s.airshare {
            syncAirShareQrMatrix(for: air.receiveWindow?.qrUri)
            airshareState = air
            scheduleAirShareReceiveExpiryWatchdog(for: air.receiveWindow)
        }
        if let ps = s.privacySettings { privacySettings = ps }
        if let ep = s.emojiPreferences { emojiPreferences = ep }
    }

    // MARK: - Groups IPC (`group_*`)

    @discardableResult
    public func groupCreate(
        title: String,
        description: String = "",
        joinPolicy: String = "steward_invite_only",
        maxDelegationDepth: Int = 2,
        chatEnabled: Bool = true,
        memberRoots: [String] = []
    ) async -> MyceliumGroupSummary? {
        let cleanTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanTitle.isEmpty else { return nil }
        var payload: [String: Any] = [
            "title": cleanTitle,
            "description": description.trimmingCharacters(in: .whitespacesAndNewlines),
            "joinPolicy": joinPolicy,
            "maxDelegationDepth": maxDelegationDepth,
            "chatEnabled": chatEnabled,
            "memberRoots": memberRoots,
        ]
        if joinPolicy == "member_vouched" {
            payload["joinPolicy"] = ["kind": "member_vouched", "maxDelegationDepth": maxDelegationDepth]
        }
        let data = await dispatchIpcData("group_create", payload: payload)
        struct Resp: Decodable { var ok: Bool?; var error: String?; var group: MyceliumGroupSummary? }
        if let decoded = try? JSONDecoder().decode(Resp.self, from: data) {
            guard decoded.ok == true else {
                showToast((decoded.error ?? "").isEmpty ? "Couldn't create group." : decoded.error!)
                return nil
            }
            showToast("Group created")
            await refreshFromRuntime()
            return decoded.group
        }
        showToast("Couldn't create group.")
        return nil
    }

    @discardableResult
    public func groupUpdate(
        groupId: String,
        title: String? = nil,
        description: String? = nil,
        joinPolicy: String? = nil,
        maxDelegationDepth: Int? = nil,
        chatEnabled: Bool? = nil
    ) async -> MyceliumGroupSummary? {
        let cleanId = groupId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return nil }
        var payload: [String: Any] = ["groupId": cleanId]
        if let title { payload["title"] = title.trimmingCharacters(in: .whitespacesAndNewlines) }
        if let description { payload["description"] = description.trimmingCharacters(in: .whitespacesAndNewlines) }
        if let joinPolicy {
            if joinPolicy == "member_vouched" {
                payload["joinPolicy"] = ["kind": "member_vouched", "maxDelegationDepth": maxDelegationDepth ?? 2]
            } else {
                payload["joinPolicy"] = joinPolicy
            }
        }
        if let maxDelegationDepth { payload["maxDelegationDepth"] = maxDelegationDepth }
        if let chatEnabled { payload["chatEnabled"] = chatEnabled }
        let data = await dispatchIpcData("group_update", payload: payload)
        struct Resp: Decodable { var ok: Bool?; var error: String?; var group: MyceliumGroupSummary? }
        if let decoded = try? JSONDecoder().decode(Resp.self, from: data) {
            guard decoded.ok == true else {
                showToast((decoded.error ?? "").isEmpty ? "Couldn't update group." : decoded.error!)
                return nil
            }
            showToast("Group updated")
            await refreshFromRuntime()
            return decoded.group
        }
        showToast("Couldn't update group.")
        return nil
    }

    @discardableResult
    public func inductGroupMember(groupId: String, memberRootId: String, role: String = "member", note: String = "") async -> Bool {
        let cleanGroup = groupId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanMember = memberRootId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanGroup.isEmpty, !cleanMember.isEmpty else { return false }
        let resp = await dispatchIpc("group_member_induct", payload: [
            "groupId": cleanGroup,
            "memberRootId": cleanMember,
            "role": role,
            "note": note.trimmingCharacters(in: .whitespacesAndNewlines),
        ])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast("Group invitation sent")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't invite friend to group."))
        }
        return ok
    }

    @discardableResult
    public func acceptGroupInduction(inductionId: String) async -> Bool {
        let cleanId = inductionId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return false }
        let resp = await dispatchIpc("group_induction_accept", payload: ["inductionId": cleanId])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast("Joined group")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't accept group invitation."))
        }
        return ok
    }

    @discardableResult
    public func declineGroupInduction(inductionId: String) async -> Bool {
        let cleanId = inductionId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return false }
        let resp = await dispatchIpc("group_induction_decline", payload: ["inductionId": cleanId])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast("Group invitation declined")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't decline group invitation."))
        }
        return ok
    }

    @discardableResult
    public func groupMemberRemove(groupId: String, memberRootId: String, evictSubtree: Bool = false) async -> Bool {
        let cleanGroup = groupId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanMember = memberRootId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanGroup.isEmpty, !cleanMember.isEmpty else { return false }
        let resp = await dispatchIpc("group_member_remove", payload: [
            "groupId": cleanGroup,
            "memberRootId": cleanMember,
            "evictSubtree": evictSubtree,
        ])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast(evictSubtree ? "Removed member and invited guests" : "Member removed")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't remove member."))
        }
        return ok
    }

    @discardableResult
    public func groupRoleUpdate(groupId: String, memberRootId: String, role: String, cosignerRoots: [String] = []) async -> Bool {
        let cleanGroup = groupId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanMember = memberRootId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanGroup.isEmpty, !cleanMember.isEmpty else { return false }
        var payload: [String: Any] = [
            "groupId": cleanGroup,
            "memberRootId": cleanMember,
            "role": role,
        ]
        if !cosignerRoots.isEmpty { payload["cosignerRoots"] = cosignerRoots }
        let resp = await dispatchIpc("group_role_update", payload: payload)
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast("Role updated")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't update role."))
        }
        return ok
    }

    @discardableResult
    public func groupLeave(groupId: String) async -> Bool {
        let cleanGroup = groupId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanGroup.isEmpty else { return false }
        let resp = await dispatchIpc("group_leave", payload: ["groupId": cleanGroup])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast("Left group")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't leave group."))
        }
        return ok
    }

    // MARK: - Ambient Local Board IPC (`local_*`)

    @discardableResult
    public func localBoardPrefsUpdate(localBoardOptedIn: Bool? = nil, localDefaultPseudonymous: Bool? = nil) async -> Bool {
        let capturedAccountEpoch = accountSessionEpoch
        let prevOpted = self.localBoardOptedIn
        let prevPseudo = self.localDefaultPseudonymous
        advanceRefreshEpoch()
        if let localBoardOptedIn { self.localBoardOptedIn = localBoardOptedIn }
        if let localDefaultPseudonymous { self.localDefaultPseudonymous = localDefaultPseudonymous }
        var payload: [String: Any] = [:]
        if let localBoardOptedIn { payload["localBoardOptedIn"] = localBoardOptedIn }
        if let localDefaultPseudonymous { payload["localDefaultPseudonymous"] = localDefaultPseudonymous }
        let resp = await dispatchIpc("local_board_prefs_update", payload: payload)
        guard accountSessionEpoch == capturedAccountEpoch else { return false }
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            if let opted = resp["localBoardOptedIn"] as? Bool { self.localBoardOptedIn = opted }
            if let pseudo = resp["localDefaultPseudonymous"] as? Bool { self.localDefaultPseudonymous = pseudo }
            await syncBleProximityMeshLifecycle()
            await refreshFromRuntime()
        } else {
            advanceRefreshEpoch()
            self.localBoardOptedIn = prevOpted
            self.localDefaultPseudonymous = prevPseudo
            await syncBleProximityMeshLifecycle()
            showToast(Self.ipcError(resp, fallback: "Couldn't update Local board preferences."))
        }
        return ok
    }

    @discardableResult
    public func localPostPublish(
        body: String,
        pseudonymous: Bool? = nil,
        photoData: Data? = nil,
        mediaFilename: String = "photo.jpg",
        mediaMime: String? = nil
    ) async -> Bool {
        let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty || photoData != nil else { return false }
        var uploaded: MyceliumUploadedMedia? = nil
        if let d = photoData {
            uploaded = await mediaUploadScrub(data: d, filename: mediaFilename, mime: mediaMime, allowAnyFile: false)
            if uploaded == nil { return false }
        }
        var payload: [String: Any] = [
            "body": trimmed,
            "pseudonymous": pseudonymous ?? localDefaultPseudonymous,
        ]
        if let uploaded {
            payload["mediaUri"] = uploaded.uri
            payload["mediaMime"] = uploaded.mime
            if !uploaded.filename.isEmpty { payload["mediaFilename"] = uploaded.filename }
        }
        let resp = await dispatchIpc("local_post_publish", payload: payload)
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast("Posted to Local board")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't publish to Local board."))
        }
        return ok
    }

    @discardableResult
    public func localActorBlockPurge(postId: String? = nil, principalId: String? = nil) async -> Bool {
        var payload: [String: Any] = [:]
        if let postId, !postId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            payload["postId"] = postId.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let principalId, !principalId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            payload["principalId"] = principalId.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !payload.isEmpty else { return false }
        let resp = await dispatchIpc("local_actor_block_purge", payload: payload)
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast("Blocked & removed nearby posts")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't block sender."))
        }
        return ok
    }

    // MARK: - Ephemeral AirShare IPC (`airshare_*`)

    @discardableResult
    public func airshareReceiveStart(ttlSecs: UInt64 = 300, bearerHints: [MyceliumAirShareBearerHint] = []) async -> MyceliumAirShareReceiveWindow? {
        var payload: [String: Any] = ["ttlSecs": ttlSecs]
        if !bearerHints.isEmpty {
            payload["bearerHints"] = bearerHints.map { $0.toDictionary() }
        }
        let data = await dispatchIpcData("airshare_receive_start", payload: payload)
        struct Resp: Decodable {
            var ok: Bool?; var error: String?; var active: Bool?; var sessionId: String?
            var sasCode: String?; var qrUri: String?; var expiresAtUnixS: UInt64?
            var bearerHints: [MyceliumAirShareBearerHint]?
        }
        if let decoded = try? JSONDecoder().decode(Resp.self, from: data) {
            guard decoded.ok == true else {
                showToast((decoded.error ?? "").isEmpty ? "Couldn't start nearby receive." : decoded.error!)
                return nil
            }
            let win = MyceliumAirShareReceiveWindow(
                active: decoded.active ?? true,
                sessionId: decoded.sessionId ?? "",
                sasCode: decoded.sasCode ?? "",
                qrUri: decoded.qrUri ?? "",
                expiresAtUnixS: decoded.expiresAtUnixS ?? 0,
                bearerHints: decoded.bearerHints ?? []
            )
            syncAirShareQrMatrix(for: win.qrUri)
            _ = await airshareStatus()
            return win
        }
        return nil
    }

    private func scheduleAirShareReceiveExpiryWatchdog(for window: MyceliumAirShareReceiveWindow?) {
        airShareReceiveExpiryTask?.cancel()
        airShareReceiveExpiryTask = nil
        guard let window, window.active, window.expiresAtUnixS > 0 else { return }
        let capturedAccountEpoch = accountSessionEpoch
        let targetSessionId = window.sessionId
        let expiresAt = window.expiresAtUnixS
        airShareReceiveExpiryTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let nowS = UInt64(max(0, Date().timeIntervalSince1970))
            if expiresAt > nowS {
                let waitSecs = expiresAt - nowS
                try? await Task.sleep(nanoseconds: waitSecs * 1_000_000_000)
            }
            guard !Task.isCancelled,
                  self.accountSessionEpoch == capturedAccountEpoch,
                  let currentWin = self.airshareState.receiveWindow,
                  currentWin.active,
                  (targetSessionId.isEmpty || currentWin.sessionId == targetSessionId) else {
                return
            }
            if AppleProximityAirShareManager.shared.isReceiveActive {
                AppleProximityAirShareManager.shared.stopProximity()
            }
            await self.airshareReceiveStop()
        }
    }

    public func airshareReceiveStop() async {
        airShareReceiveExpiryTask?.cancel()
        airShareReceiveExpiryTask = nil
        _ = await dispatchIpc("airshare_receive_stop")
        syncAirShareQrMatrix(for: nil)
        _ = await airshareStatus()
    }

    public struct AirShareOfferCreateResult: Sendable {
        public let transferId: String
        public let sessionId: String
        public let sasCode: String
        public let envelopeBase64: String
        public let itemCount: Int
        public let totalBytes: UInt64
    }

    public func airshareOfferCreate(
        receiverQrUri: String,
        items: [(titleHint: String, mime: String, data: Data)],
        bearerHints: [MyceliumAirShareBearerHint] = []
    ) async -> AirShareOfferCreateResult? {
        let cleanUri = receiverQrUri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanUri.isEmpty, !items.isEmpty else { return nil }
        let itemsPayload: [[String: Any]] = items.map { item in
            [
                "titleHint": item.titleHint,
                "mime": item.mime,
                "dataBase64": item.data.base64EncodedString(),
            ]
        }
        var payload: [String: Any] = [
            "receiverQrUri": cleanUri,
            "items": itemsPayload,
        ]
        if !bearerHints.isEmpty {
            payload["bearerHints"] = bearerHints.map { $0.toDictionary() }
        }
        let resp = await dispatchIpc("airshare_offer_create", payload: payload)
        guard (resp["ok"] as? Bool) == true,
              let transferId = resp["transferId"] as? String,
              let envelopeBase64 = resp["envelopeBase64"] as? String else {
            showToast(Self.ipcError(resp, fallback: "Couldn't create nearby share offer."))
            return nil
        }
        _ = await airshareStatus()
        return AirShareOfferCreateResult(
            transferId: transferId,
            sessionId: (resp["sessionId"] as? String) ?? "",
            sasCode: (resp["sasCode"] as? String) ?? "",
            envelopeBase64: envelopeBase64,
            itemCount: (resp["itemCount"] as? Int) ?? items.count,
            totalBytes: (resp["totalBytes"] as? UInt64) ?? UInt64((resp["totalBytes"] as? Int) ?? 0)
        )
    }

    @discardableResult
    public func airshareOfferReceive(envelopeBase64: String) async -> MyceliumAirSharePendingOffer? {
        let clean = envelopeBase64.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return nil }
        let data = await dispatchIpcData("airshare_offer_receive", payload: ["envelopeBase64": clean])
        struct Resp: Decodable { var ok: Bool?; var error: String?; var offer: MyceliumAirSharePendingOffer? }
        if let decoded = try? JSONDecoder().decode(Resp.self, from: data) {
            guard decoded.ok == true else {
                showToast((decoded.error ?? "").isEmpty ? "Couldn't receive nearby share." : decoded.error!)
                return nil
            }
            _ = await airshareStatus()
            return decoded.offer
        }
        return nil
    }

    @discardableResult
    public func airshareOfferAccept(transferId: String, upgradedBearer: MyceliumAirShareBearerHint? = nil) async -> String? {
        let cleanId = transferId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return nil }
        var payload: [String: Any] = ["transferId": cleanId]
        if let upgradedBearer {
            payload["upgradedBearer"] = upgradedBearer.toDictionary()
        }
        let resp = await dispatchIpc("airshare_offer_accept", payload: payload)
        guard (resp["ok"] as? Bool) == true else {
            showToast(Self.ipcError(resp, fallback: "Couldn't accept nearby share."))
            return nil
        }
        _ = await airshareStatus()
        return resp["acceptEnvelopeBase64"] as? String
    }

    @discardableResult
    public func airshareOfferDecline(transferId: String) async -> Bool {
        let cleanId = transferId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else { return false }
        let resp = await dispatchIpc("airshare_offer_decline", payload: ["transferId": cleanId])
        let ok = (resp["ok"] as? Bool) == true
        if ok { _ = await airshareStatus() }
        return ok
    }

    private func syncAirShareQrMatrix(for qrUri: String?) {
        let clean = (qrUri ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else {
            airShareQrEncodeEpoch &+= 1
            lastEncodedAirShareQrUri = ""
            airshareQrMatrix = nil
            return
        }
        if lastEncodedAirShareQrUri == clean && airshareQrMatrix != nil {
            return
        }
        if lastEncodedAirShareQrUri != clean {
            airshareQrMatrix = nil
        }
        lastEncodedAirShareQrUri = clean
        airShareQrEncodeEpoch &+= 1
        let epoch = airShareQrEncodeEpoch
        Task { [weak self] in
            guard let self else { return }
            let encoded = await self.runOnBridgeQueue {
                MyceliumFFIBridge.encodeQrMatrix(clean)
            }
            guard !Task.isCancelled,
                  self.airShareQrEncodeEpoch == epoch,
                  self.lastEncodedAirShareQrUri == clean else {
                return
            }
            self.airshareQrMatrix = encoded
        }
    }

    private static func sanitizedExportFileName(_ raw: String, fallbackCid: String) -> String {
        let base = (raw as NSString).lastPathComponent
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "\\", with: "_")
            .trimmingCharacters(in: CharacterSet(charactersIn: ". \t\r\n"))
        if !base.isEmpty { return base }
        let prefix = String(fallbackCid.prefix(8))
        return prefix.isEmpty ? "received-item" : "received-\(prefix)"
    }

    @discardableResult
    public func airshareStatus() async -> MyceliumAirShareState {
        let capturedAccountEpoch = accountSessionEpoch
        let data = await dispatchIpcData("airshare_status")
        guard accountSessionEpoch == capturedAccountEpoch else { return airshareState }
        if let decoded = try? JSONDecoder().decode(MyceliumAirShareState.self, from: data) {
            syncAirShareQrMatrix(for: decoded.receiveWindow?.qrUri)
            airshareState = decoded
            scheduleAirShareReceiveExpiryWatchdog(for: decoded.receiveWindow)
            return decoded
        }
        return airshareState
    }

    public func airshareExportItem(
        transferId: String,
        cid: String
    ) async -> (fileName: String, mime: String, data: Data, textUtf8: String?)? {
        let cleanTransferId = transferId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanCid = cid.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanTransferId.isEmpty, !cleanCid.isEmpty else { return nil }
        let resp = await dispatchIpc("airshare_item_export", payload: [
            "transferId": cleanTransferId,
            "cid": cleanCid,
        ])
        guard (resp["ok"] as? Bool) == true,
              let b64 = resp["dataBase64"] as? String,
              let decodedData = Data(base64Encoded: b64, options: .ignoreUnknownCharacters) else {
            showToast(Self.ipcError(resp, fallback: "Couldn't export received item."))
            return nil
        }
        let rawName = (resp["titleHint"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let fileName = Self.sanitizedExportFileName(rawName, fallbackCid: cleanCid)
        let rawMime = (resp["mime"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let mime = rawMime.isEmpty ? "application/octet-stream" : rawMime
        let explicitText = resp["textUtf8"] as? String
        let resolvedText = explicitText ?? (mime.lowercased().hasPrefix("text/") ? String(data: decodedData, encoding: .utf8) : nil)
        return (fileName: fileName, mime: mime, data: decodedData, textUtf8: resolvedText)
    }

    // MARK: - Negative Trust, Community Notes, Reporting & Community Review IPC

    public func isAccountBlocked(rootId: String = "", handle: String = "") -> Bool {
        let cleanRid = rootId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !cleanRid.isEmpty && blockedRootIds.contains(cleanRid) { return true }
        let normHandle = Self.normalizedHandleKey(handle)
        if !normHandle.isEmpty {
            return blockedAccounts.contains { $0.isBlocked && Self.normalizedHandleKey($0.handle) == normHandle }
        }
        return false
    }

    public func reblockCooldownLabel(rootId: String = "", handle: String = "") -> String? {
        let cleanRid = rootId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normHandle = Self.normalizedHandleKey(handle)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        if let acct = blockedAccounts.first(where: {
            (!cleanRid.isEmpty && $0.rootId.lowercased() == cleanRid)
                || (!normHandle.isEmpty && Self.normalizedHandleKey($0.handle) == normHandle)
        }), !acct.isBlocked {
            return acct.formattedCooldownLabel(nowMs: nowMs)
        }
        if let friend = friends.first(where: {
            (!cleanRid.isEmpty && ($0.rootId.lowercased() == cleanRid || $0.id.lowercased() == cleanRid))
                || (!normHandle.isEmpty && Self.normalizedHandleKey($0.handle) == normHandle)
        }), friend.reblockAvailableAtMs > nowMs {
            let dummy = MyceliumBlockedAccount(rootId: friend.rootId, handle: friend.handle, isBlocked: false, reblockAvailableAtMs: friend.reblockAvailableAtMs)
            return dummy.formattedCooldownLabel(nowMs: nowMs)
        }
        return nil
    }

    /// Dispatches `"account_block"` on `"main-shell"`. Returns `nil` on success, or a clean user-facing error message (e.g. 48-hour cooldown) on failure.
    @discardableResult
    public func blockAccount(rootId: String, handle: String) async -> String? {
        let capturedAccountEpoch = accountSessionEpoch
        let cleanRoot = rootId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanHandle = handle.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanRoot.isEmpty || !cleanHandle.isEmpty else {
            return "Couldn't block that account."
        }
        advanceRefreshEpoch()
        let resp = await dispatchIpc("account_block", payload: [
            "rootId": cleanRoot,
            "handle": cleanHandle,
        ])
        guard accountSessionEpoch == capturedAccountEpoch else { return nil }
        if (resp["ok"] as? Bool) == true {
            advanceRefreshEpoch()
            let matchedPeerIds = Set(
                friends.filter {
                    (!cleanRoot.isEmpty && ($0.rootId.caseInsensitiveCompare(cleanRoot) == .orderedSame || $0.id.caseInsensitiveCompare(cleanRoot) == .orderedSame))
                        || (!cleanHandle.isEmpty && Self.normalizedHandleKey($0.handle) == Self.normalizedHandleKey(cleanHandle))
                }.flatMap { [$0.id, $0.rootId] } + [cleanRoot]
            ).filter { !$0.isEmpty }
            for id in matchedPeerIds { transientProfilePreviews.removeValue(forKey: id) }
            if let sfid = selectedFriendProfileId, matchedPeerIds.contains(sfid) { selectedFriendProfileId = nil }
            if matchedPeerIds.contains(selectedProfileId) { selectedProfileId = "local" }
            navStack.popMatching { route in
                switch route {
                case .userProfile(let pid):
                    return matchedPeerIds.contains(pid)
                case .chatThread(let cid):
                    if let conv = conversation(for: cid) {
                        let pRoot = (conv.partnerRootId ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                        let pPeer = (conv.partnerPeerId ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                        return (!pRoot.isEmpty && matchedPeerIds.contains(pRoot)) || (!pPeer.isEmpty && matchedPeerIds.contains(pPeer))
                    }
                    return false
                default:
                    return false
                }
            }
            applyNavStackToState()
            showToast("Account blocked")
            await refreshFromRuntime()
            return nil
        }
        if let availMs = (resp["reblockAvailableAtMs"] as? UInt64) ?? (resp["reblockAvailableAtMs"] as? Int).flatMap({ $0 > 0 ? UInt64($0) : nil }) {
            let helper = MyceliumBlockedAccount(rootId: cleanRoot, handle: cleanHandle, isBlocked: false, reblockAvailableAtMs: availMs)
            if let remaining = helper.formattedCooldownLabel() {
                let rawErr = Self.ipcError(resp, fallback: "")
                return rawErr.isEmpty ? "You recently unblocked this account (\(remaining))." : rawErr
            }
        }
        return Self.ipcError(resp, fallback: "You recently unblocked this account. Please wait 48 hours after unblocking before blocking again.")
    }

    @discardableResult
    public func unblockAccount(rootId: String) async -> Bool {
        let cleanRoot = rootId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanRoot.isEmpty else { return false }
        let resp = await dispatchIpc("account_unblock", payload: ["rootId": cleanRoot])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast("Account unblocked · 48h cooldown before re-blocking")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't unblock account."))
        }
        return ok
    }

    /// Dispatches `"context_note_add"` on `"main-shell"`. Returns `nil` on success, or an error message on failure.
    @discardableResult
    public func addContextNote(postId: String, body: String, sourceUrl: String) async -> String? {
        let cleanPostId = postId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanBody = body.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanUrl = sourceUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanPostId.isEmpty, !cleanBody.isEmpty else {
            return "Please write a concise context note before submitting."
        }
        let resp = await dispatchIpc("context_note_add", payload: [
            "postId": cleanPostId,
            "body": cleanBody,
            "sourceUrl": cleanUrl,
        ])
        if (resp["ok"] as? Bool) == true {
            showToast("Context note submitted")
            await refreshFromRuntime()
            return nil
        }
        return Self.ipcError(resp, fallback: "Couldn't submit context note.")
    }

    @discardableResult
    public func rateContextNote(noteId: String, postId: String, rating: String) async -> Bool {
        let cleanNoteId = noteId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanPostId = postId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanRating = rating.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !cleanNoteId.isEmpty, ["helpful", "somewhat", "not_helpful"].contains(cleanRating) else { return false }
        let resp = await dispatchIpc("context_note_rate", payload: [
            "noteId": cleanNoteId,
            "postId": cleanPostId,
            "rating": cleanRating,
        ])
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            showToast("Rating saved")
            await refreshFromRuntime()
        } else {
            showToast(Self.ipcError(resp, fallback: "Couldn't rate context note."))
        }
        return ok
    }

    public func submitContentReport(
        targetKind: String,
        entityId: String,
        actorRootId: String,
        channelId: String,
        category: String
    ) async -> MyceliumReportSubmitOutcome {
        let cleanKind = targetKind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let cleanEntity = entityId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanActor = actorRootId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanChannel = channelId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanCategory = category.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let resp = await dispatchIpc("content_report_submit", payload: [
            "targetKind": cleanKind,
            "entityId": cleanEntity,
            "actorRootId": cleanActor,
            "channelId": cleanChannel,
            "category": cleanCategory,
        ])
        let ok = (resp["ok"] as? Bool) == true
        let isCrisis = cleanCategory == "self_harm" || ((resp["crisisSupport"] as? Bool) == true)
        if ok {
            if !isCrisis {
                showToast("Report submitted")
            }
            await refreshFromRuntime()
            return MyceliumReportSubmitOutcome(ok: true, crisisSupport: isCrisis, errorMessage: nil)
        }
        if cleanCategory == "self_harm" {
            // Even if offline or target missing, never block someone seeking crisis resources from seeing the 988 card.
            return MyceliumReportSubmitOutcome(ok: true, crisisSupport: true, errorMessage: nil)
        }
        return MyceliumReportSubmitOutcome(
            ok: false,
            crisisSupport: isCrisis,
            errorMessage: Self.ipcError(resp, fallback: "Couldn't submit report. Please try again.")
        )
    }

    @discardableResult
    public func setReviewOptIn(enabled: Bool) async -> Bool {
        let capturedAccountEpoch = accountSessionEpoch
        let prev = reviewOptedIn
        advanceRefreshEpoch()
        reviewOptedIn = enabled
        let resp = await dispatchIpc("review_opt_in_set", payload: ["enabled": enabled])
        guard accountSessionEpoch == capturedAccountEpoch else { return false }
        let ok = (resp["ok"] as? Bool) == true
        if ok {
            if let serverState = resp["reviewOptedIn"] as? Bool {
                reviewOptedIn = serverState
            }
            await refreshFromRuntime()
            return true
        }
        advanceRefreshEpoch()
        reviewOptedIn = prev
        showToast(Self.ipcError(resp, fallback: "Couldn't update community review preference."))
        return false
    }

    @discardableResult
    public func loadTribunalInbox() async -> MyceliumTribunalInbox {
        let capturedAccountEpoch = accountSessionEpoch
        let data = await dispatchIpcData("tribunal_inbox_list", payload: [:])
        guard accountSessionEpoch == capturedAccountEpoch else { return tribunalInbox }
        if let decoded = try? JSONDecoder().decode(MyceliumTribunalInbox.self, from: data) {
            tribunalInbox = decoded
            pendingReviewCount = decoded.pendingReviews.count
            return decoded
        }
        return tribunalInbox
    }

    public func commitTribunalPhase1Vote(caseId: String, choice: String) async -> MyceliumPhase1VoteOutcome {
        let capturedAccountEpoch = accountSessionEpoch
        let cleanCaseId = caseId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanChoice = choice.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !cleanCaseId.isEmpty, ["indict", "exonerate", "abstain"].contains(cleanChoice) else {
            return MyceliumPhase1VoteOutcome(ok: false, unlockedPhase2: false, priorSummary: nil, errorMessage: "Invalid review selection.")
        }
        let data = await dispatchIpcData("tribunal_vote_commit", payload: [
            "caseId": cleanCaseId,
            "phase": 1,
            "choice": cleanChoice,
        ])
        guard accountSessionEpoch == capturedAccountEpoch else {
            return MyceliumPhase1VoteOutcome(ok: false, unlockedPhase2: false, priorSummary: nil, errorMessage: nil)
        }
        struct Phase1Resp: Decodable {
            var ok: Bool?
            var error: String?
            var priorSummary: MyceliumTribunalPriorSummary?
        }
        if let decoded = try? JSONDecoder().decode(Phase1Resp.self, from: data) {
            if decoded.ok == true {
                if cleanChoice == "indict" {
                    let summary = decoded.priorSummary ?? MyceliumTribunalPriorSummary(priorCount: 0, summaryText: "No prior violations on record.")
                    if let idx = tribunalInbox.pendingReviews.firstIndex(where: { $0.caseId == cleanCaseId }) {
                        tribunalInbox.pendingReviews[idx].phase1Choice = "indict"
                        tribunalInbox.pendingReviews[idx].casePhase = .sentencing(priorSummary: summary)
                    }
                    return MyceliumPhase1VoteOutcome(ok: true, unlockedPhase2: true, priorSummary: summary, errorMessage: nil)
                } else {
                    showToast(cleanChoice == "abstain" ? "Review skipped" : "Review submitted")
                    _ = await loadTribunalInbox()
                    await refreshFromRuntime()
                    return MyceliumPhase1VoteOutcome(ok: true, unlockedPhase2: false, priorSummary: nil, errorMessage: nil)
                }
            }
            let err = (decoded.error ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return MyceliumPhase1VoteOutcome(ok: false, unlockedPhase2: false, priorSummary: nil, errorMessage: err.isEmpty ? "Couldn't submit decision." : err)
        }
        return MyceliumPhase1VoteOutcome(ok: false, unlockedPhase2: false, priorSummary: nil, errorMessage: "Couldn't submit decision.")
    }

    /// Dispatches Phase 2 sentencing on `"tribunal_vote_commit"`. Returns `nil` on success, or an error string on failure.
    @discardableResult
    public func commitTribunalPhase2Sentence(
        caseId: String,
        minDurationHours: Int,
        maxDurationHours: Int,
        isPermanent: Bool,
        reachTier: Int
    ) async -> String? {
        let capturedAccountEpoch = accountSessionEpoch
        let cleanCaseId = caseId.trimmingCharacters(in: .whitespacesAndNewlines)
        let clampedTier = max(1, min(3, reachTier))
        let safeMin = max(1, minDurationHours)
        let safeMax = isPermanent ? max(safeMin, maxDurationHours) : max(safeMin, maxDurationHours)
        guard !cleanCaseId.isEmpty else { return "Missing review case." }
        let resp = await dispatchIpc("tribunal_vote_commit", payload: [
            "caseId": cleanCaseId,
            "phase": 2,
            "minDurationHours": safeMin,
            "maxDurationHours": safeMax,
            "isPermanent": isPermanent,
            "reachTier": clampedTier,
        ])
        guard accountSessionEpoch == capturedAccountEpoch else { return nil }
        if (resp["ok"] as? Bool) == true {
            showToast("Review completed")
            _ = await loadTribunalInbox()
            await refreshFromRuntime()
            return nil
        }
        return Self.ipcError(resp, fallback: "Couldn't submit sentence.")
    }

    private func runOnBridgeQueue<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in bridgeQueue.async { continuation.resume(returning: work()) } }
    }

    private func runOnEventWaiterQueue<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in eventWaiterQueue.async { continuation.resume(returning: work()) } }
    }
}

public extension Notification.Name {
    static let myceliumOpenAirShareSheet = Notification.Name("org.mycelium.apple.openAirShareSheet")
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// PostSocialViews — Post Cards, Thread Trees (`feed_thread`), Repost/Quote, Share, & Search (`feed_search`)

import AVKit
import PhotosUI
import SwiftUI
import UniformTypeIdentifiers
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

public struct MentionRichTextView: View {
    let spans: [MyceliumBodySpan]
    let fallbackText: String
    var font: Font = .system(size: 15)
    let textColor: Color
    let mentionColor: Color
    var lineSpacing: CGFloat = 0
    var lineLimit: Int? = nil
    var underlineMentions: Bool = false
    let onSelectMention: (MyceliumBodySpan) -> Void

    public init(
        spans: [MyceliumBodySpan],
        fallbackText: String,
        font: Font = .system(size: 15),
        textColor: Color,
        mentionColor: Color,
        lineSpacing: CGFloat = 0,
        lineLimit: Int? = nil,
        underlineMentions: Bool = false,
        onSelectMention: @escaping (MyceliumBodySpan) -> Void
    ) {
        self.spans = spans
        self.fallbackText = fallbackText
        self.font = font
        self.textColor = textColor
        self.mentionColor = mentionColor
        self.lineSpacing = lineSpacing
        self.lineLimit = lineLimit
        self.underlineMentions = underlineMentions
        self.onSelectMention = onSelectMention
    }

    private var hasMentionSpan: Bool {
        spans.contains(where: { $0.kind == "mention" })
    }

    private var attributedContent: AttributedString {
        var result = AttributedString()
        for (idx, span) in spans.enumerated() {
            var piece = AttributedString(span.text)
            if span.kind == "mention" {
                piece.swiftUI.foregroundColor = mentionColor
                piece.swiftUI.font = font.weight(.semibold)
                if underlineMentions {
                    piece.swiftUI.underlineStyle = .single
                }
                if let url = URL(string: "mycelium-mention://span/\(idx)") {
                    piece.link = url
                }
            } else {
                piece.swiftUI.foregroundColor = textColor
                piece.swiftUI.font = font
            }
            result.append(piece)
        }
        return result
    }

    public var body: some View {
        if spans.isEmpty || !hasMentionSpan {
            Text(spans.isEmpty ? fallbackText : spans.map(\.text).joined())
                .font(font)
                .foregroundStyle(textColor)
                .lineSpacing(lineSpacing)
                .lineLimit(lineLimit)
                .multilineTextAlignment(.leading)
        } else {
            Text(attributedContent)
                .font(font)
                .foregroundStyle(textColor)
                .tint(mentionColor)
                .lineSpacing(lineSpacing)
                .lineLimit(lineLimit)
                .multilineTextAlignment(.leading)
                .environment(\.openURL, OpenURLAction { url in
                    guard url.scheme == "mycelium-mention",
                          let idxStr = url.pathComponents.last,
                          let idx = Int(idxStr),
                          spans.indices.contains(idx) else {
                        return .systemAction
                    }
                    onSelectMention(spans[idx])
                    return .handled
                })
        }
    }
}

public struct MentionAutocompleteBar: View {
    @Binding var text: String
    let friends: [MyceliumFriend]
    let palette: MyceliumPalette

    public init(text: Binding<String>, friends: [MyceliumFriend], palette: MyceliumPalette) {
        self._text = text
        self.friends = friends
        self.palette = palette
    }

    private var activeMentionRange: (range: Range<String.Index>, query: String)? {
        guard !text.isEmpty else { return nil }
        let startIdx: String.Index
        if let lastSpace = text.lastIndex(where: { $0.isWhitespace || $0.isNewline }) {
            startIdx = text.index(after: lastSpace)
        } else {
            startIdx = text.startIndex
        }
        guard startIdx < text.endIndex else { return nil }
        let token = text[startIdx..<text.endIndex]
        guard token.hasPrefix("@") else { return nil }
        let query = String(token.dropFirst())
        guard !query.contains("@") else { return nil }
        return (startIdx..<text.endIndex, query.lowercased())
    }

    private var suggestions: [MyceliumFriend] {
        guard let active = activeMentionRange else { return [] }
        let q = active.query
        var seen = Set<String>()
        let ordered = friends.sorted { lhs, rhs in
            if lhs.isFriend != rhs.isFriend { return lhs.isFriend && !rhs.isFriend }
            if lhs.isOnline != rhs.isOnline { return lhs.isOnline && !rhs.isOnline }
            return lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName) == .orderedAscending
        }
        var results: [MyceliumFriend] = []
        for friend in ordered {
            let trimmedRoot = friend.rootId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let trimmedPeer = friend.id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let dedupeKey = !trimmedRoot.isEmpty ? trimmedRoot : trimmedPeer
            guard !dedupeKey.isEmpty, seen.insert(dedupeKey).inserted else { continue }
            let handleClean = friend.handle.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !handleClean.isEmpty else { continue }
            if q.isEmpty
                || friend.displayName.lowercased().contains(q)
                || handleClean.lowercased().contains(q) {
                results.append(friend)
                if results.count >= 8 { break }
            }
        }
        return results
    }

    public var body: some View {
        let items = suggestions
        if let active = activeMentionRange, !items.isEmpty {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(Array(items.enumerated()), id: \.offset) { _, friend in
                        Button {
                            let rawHandle = friend.handle.trimmingCharacters(in: .whitespacesAndNewlines)
                            let formatted = rawHandle.hasPrefix("@") ? rawHandle : "@\(rawHandle)"
                            text.replaceSubrange(active.range, with: "\(formatted) ")
                        } label: {
                            HStack(spacing: 6) {
                                MyceliumAvatarView(name: friend.displayName, dataUrl: friend.avatarDataUrl, colorHex: friend.avatarColorHex, rootId: friend.rootId, size: 22, palette: palette)
                                Text(friend.displayName)
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .foregroundStyle(palette.inkPrimary)
                                    .lineLimit(1)
                                MyceliumHandleText(handle: friend.handle, shortTag: friend.shortTag)
                                    .font(.system(size: 11.5))
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(Capsule().fill(palette.subtle))
                            .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
            }
            .background(palette.canvas)
        }
    }
}

public struct QuotedPostCardView: View {
    let quoted: MyceliumQuotedPostPreview, palette: MyceliumPalette
    var onOpenAuthorProfile: (() -> Void)? = nil
    var onOpenMention: ((MyceliumBodySpan) -> Void)? = nil
    let onTap: () -> Void
    public var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                if let onOpenAuthorProfile {
                    Button(action: onOpenAuthorProfile) {
                        HStack(spacing: 8) {
                            MyceliumAvatarView(name: quoted.displayName, dataUrl: quoted.avatarDataUrl, colorHex: quoted.avatarColorHex, rootId: quoted.rootId.isEmpty ? quoted.peerId : quoted.rootId, size: 22, palette: palette)
                            Text(quoted.displayName).font(.system(size: 13.5, weight: .bold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                            MyceliumHandleText(handle: quoted.handle, shortTag: quoted.shortTag, suffix: " · \(quoted.timestamp)").font(.system(size: 12.5))
                        }
                    }.buttonStyle(.plain)
                } else {
                    MyceliumAvatarView(name: quoted.displayName, dataUrl: quoted.avatarDataUrl, colorHex: quoted.avatarColorHex, rootId: quoted.rootId.isEmpty ? quoted.peerId : quoted.rootId, size: 22, palette: palette)
                    Text(quoted.displayName).font(.system(size: 13.5, weight: .bold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                    MyceliumHandleText(handle: quoted.handle, shortTag: quoted.shortTag, suffix: " · \(quoted.timestamp)").font(.system(size: 12.5))
                }
                Spacer(minLength: 0)
            }
            if !quoted.body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                MentionRichTextView(
                    spans: quoted.bodySpans,
                    fallbackText: quoted.body,
                    font: .system(size: 14),
                    textColor: palette.inkPrimary,
                    mentionColor: palette.brandPrimary,
                    lineLimit: 4,
                    onSelectMention: { span in onOpenMention?(span) }
                )
            }
            if quoted.mediaLabel == "withheld" || !(quoted.mediaDataUrl ?? "").isEmpty {
                MyceliumLabeledMediaView(
                    mediaLabel: quoted.mediaLabel,
                    dataUrl: quoted.mediaDataUrl,
                    mime: quoted.mediaMime,
                    kind: quoted.mediaKind,
                    filename: quoted.mediaFilename,
                    sizeBytes: quoted.mediaSizeBytes,
                    maxHeight: 180,
                    cornerRadius: 10,
                    palette: palette,
                    bordered: false
                ) { _ in onTap() }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1))
        .contentShape(RoundedRectangle(cornerRadius: 14))
        .onTapGesture(perform: onTap)
    }
}

public struct SharedPostChatCardView: View {
    let sharedPost: MyceliumQuotedPostPreview, isFromMe: Bool, palette: MyceliumPalette
    var onOpenAuthorProfile: (() -> Void)? = nil
    var onOpenMention: ((MyceliumBodySpan) -> Void)? = nil
    let onTap: () -> Void
    public var body: some View {
        let cardBg = isFromMe ? Color.white.opacity(0.16) : palette.canvas
        let primaryInk = isFromMe ? Color.white : palette.inkPrimary
        let secondaryInk = isFromMe ? Color.white.opacity(0.8) : palette.inkSecondary
        let mentionInk = isFromMe ? Color.white : palette.brandPrimary
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 7) {
                if let onOpenAuthorProfile {
                    Button(action: onOpenAuthorProfile) {
                        HStack(spacing: 7) {
                            MyceliumAvatarView(name: sharedPost.displayName, dataUrl: sharedPost.avatarDataUrl, colorHex: sharedPost.avatarColorHex, rootId: sharedPost.rootId.isEmpty ? sharedPost.peerId : sharedPost.rootId, size: 20, palette: palette)
                            Text(sharedPost.displayName).font(.system(size: 13, weight: .bold)).foregroundStyle(primaryInk).lineLimit(1)
                            MyceliumHandleText(handle: sharedPost.handle, shortTag: sharedPost.shortTag, handleColor: secondaryInk, tagColor: secondaryInk.opacity(0.65)).font(.system(size: 12))
                        }
                    }.buttonStyle(.plain)
                } else {
                    MyceliumAvatarView(name: sharedPost.displayName, dataUrl: sharedPost.avatarDataUrl, colorHex: sharedPost.avatarColorHex, rootId: sharedPost.rootId.isEmpty ? sharedPost.peerId : sharedPost.rootId, size: 20, palette: palette)
                    Text(sharedPost.displayName).font(.system(size: 13, weight: .bold)).foregroundStyle(primaryInk).lineLimit(1)
                    MyceliumHandleText(handle: sharedPost.handle, shortTag: sharedPost.shortTag, handleColor: secondaryInk, tagColor: secondaryInk.opacity(0.65)).font(.system(size: 12))
                }
                Spacer(minLength: 0)
            }
            if !sharedPost.body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                MentionRichTextView(
                    spans: sharedPost.bodySpans,
                    fallbackText: sharedPost.body,
                    font: .system(size: 13.5),
                    textColor: primaryInk,
                    mentionColor: mentionInk,
                    lineLimit: 3,
                    underlineMentions: isFromMe,
                    onSelectMention: { span in onOpenMention?(span) }
                )
            }
            if sharedPost.mediaLabel == "withheld" || !(sharedPost.mediaDataUrl ?? "").isEmpty {
                MyceliumLabeledMediaView(
                    mediaLabel: sharedPost.mediaLabel,
                    dataUrl: sharedPost.mediaDataUrl,
                    mime: sharedPost.mediaMime,
                    kind: sharedPost.mediaKind,
                    filename: sharedPost.mediaFilename,
                    sizeBytes: sharedPost.mediaSizeBytes,
                    maxHeight: 160,
                    cornerRadius: 10,
                    palette: palette,
                    bordered: false,
                    isFromMe: isFromMe
                ) { _ in onTap() }
            }
            Text("Tap to view post").font(.system(size: 11.5, weight: .semibold)).foregroundStyle(secondaryInk)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14).fill(cardBg))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(isFromMe ? Color.white.opacity(0.24) : palette.hairline, lineWidth: 1))
        .contentShape(RoundedRectangle(cornerRadius: 14))
        .onTapGesture(perform: onTap)
    }
}

public struct PostCardView: View {
    @EnvironmentObject private var store: MyceliumStore
    let post: MyceliumFeedPost, palette: MyceliumPalette, reduceMotion: Bool
    let onOpenThread: () -> Void, onOpenQuotedPost: (String) -> Void, onOpenAuthorProfile: () -> Void
    let onOpenMedia: (String) -> Void, onToggleLike: () -> Void, onOpenRepost: () -> Void, onOpenShare: () -> Void, onMuteAuthor: () -> Void
    var onBlockPurgeLocal: (() -> Void)? = nil
    var onEdit: (() -> Void)? = nil
    var onDelete: (() -> Void)? = nil
    var onOpenReposterProfile: (() -> Void)? = nil
    var onOpenTargetWallProfile: (() -> Void)? = nil
    var onOpenQuotedAuthorProfile: ((MyceliumQuotedPostPreview) -> Void)? = nil
    var onOpenMention: ((MyceliumBodySpan) -> Void)? = nil
    @State private var trustMenuState = NegativeTrustMenuState()

    public var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if !post.isDeleted && post.isPureRepost, let reposter = post.repostedByDisplayName, !reposter.isEmpty {
                Button { onOpenReposterProfile?() } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.2.squarepath").font(.system(size: 12, weight: .semibold)).foregroundStyle(palette.repostEmerald)
                        Text("\(reposter) reposted").font(.system(size: 12, weight: .semibold)).foregroundStyle(palette.repostEmerald)
                    }
                }.buttonStyle(.plain).padding(.leading, 54)
            }
            if !post.isDeleted, let mutual = post.mutualBanner, !mutual.isEmpty {
                HStack(spacing: 6) { Image(systemName: "person.2").font(.system(size: 12)); Text(mutual).font(.system(size: 12)) }.foregroundStyle(palette.inkSecondary).padding(.leading, 54)
            }
            HStack(alignment: .top, spacing: 12) {
                Button(action: onOpenAuthorProfile) { MyceliumAvatarView(name: post.resolvedAuthorName, dataUrl: post.avatarDataUrl, colorHex: post.avatarColorHex, rootId: post.pseudonymPrincipalId ?? post.rootId, size: 42, showOnlineDot: !post.isFromMe && !post.isPseudonymous && post.isAuthorOnline, palette: palette) }.buttonStyle(.plain)
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 4) {
                        Button(action: onOpenAuthorProfile) {
                            HStack(spacing: 4) {
                                Text(post.resolvedAuthorName).font(.system(size: 15, weight: .bold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                            }
                        }.buttonStyle(.plain)
                        if let wallName = post.targetWallDisplayName, !wallName.isEmpty {
                            Button {
                                if let onOpenTargetWallProfile { onOpenTargetWallProfile() } else { onOpenAuthorProfile() }
                            } label: {
                                Text("▸ \(wallName)").font(.system(size: 15, weight: .bold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                            }.buttonStyle(.plain)
                        }
                        Button(action: onOpenAuthorProfile) {
                            HStack(spacing: 4) {
                                VisibilityRingBadgeView(ring: post.ring, palette: palette)
                                if post.isPseudonymous || post.handle.isEmpty {
                                    Text(post.isEdited && !post.isDeleted ? "· \(post.timestamp) · Edited" : "· \(post.timestamp)")
                                        .font(.system(size: 13.5))
                                        .foregroundStyle(palette.inkSecondary)
                                        .lineLimit(1)
                                } else {
                                    MyceliumHandleText(
                                        handle: post.handle,
                                        shortTag: post.shortTag,
                                        suffix: post.isEdited && !post.isDeleted ? " · \(post.timestamp) · Edited" : " · \(post.timestamp)"
                                    ).font(.system(size: 13.5))
                                }
                            }
                        }.buttonStyle(.plain)
                        Spacer(minLength: 4)
                        if !post.isDeleted && (post.canEdit || post.canDelete || post.canAuthorContextNote || !post.isFromMe) {
                            Menu {
                                if post.canEdit, let onEdit {
                                    Button { onEdit() } label: { Label("Edit", systemImage: "pencil") }
                                }
                                if post.canDelete, let onDelete {
                                    Button(role: .destructive) { onDelete() } label: { Label("Delete", systemImage: "trash") }
                                }
                                if post.canAuthorContextNote {
                                    Button {
                                        trustMenuState.contextNotePost = post
                                    } label: {
                                        Label("Add context note", systemImage: "text.badge.plus")
                                    }
                                }
                                if post.isLocal && !post.isFromMe, let onBlockPurgeLocal {
                                    Button(role: .destructive) { onBlockPurgeLocal() } label: {
                                        Label("Block & hide", systemImage: "hand.raised.slash")
                                    }
                                }
                                if !post.isFromMe {
                                    if post.isPseudonymous {
                                        Button(role: .destructive) {
                                            trustMenuState.reportTarget = .forPost(post)
                                        } label: {
                                            Label("Report…", systemImage: "flag")
                                        }
                                    } else {
                                        FiveRungMenuItems(
                                            peerId: post.peerId,
                                            rootId: post.rootId,
                                            handle: post.handle,
                                            displayName: post.resolvedAuthorName,
                                            reportTarget: .forPost(post),
                                            menuState: $trustMenuState
                                        )
                                    }
                                }
                            } label: { Image(systemName: "ellipsis").foregroundStyle(palette.inkSecondary).frame(width: 28, height: 28) }
                        }
                    }
                    if !post.isDeleted && (post.groupId != nil || post.isLocal) {
                        HStack(spacing: 6) {
                            if let gTitle = post.groupTitle, !gTitle.isEmpty {
                                Label(gTitle, systemImage: "person.3.fill")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundStyle(palette.brandPrimary)
                                    .padding(.horizontal, 8).padding(.vertical, 3)
                                    .background(Capsule().fill(palette.brandTint))
                            } else if post.groupId != nil {
                                Label("Group", systemImage: "person.3.fill")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundStyle(palette.brandPrimary)
                                    .padding(.horizontal, 8).padding(.vertical, 3)
                                    .background(Capsule().fill(palette.brandTint))
                            }
                            if post.isLocal {
                                Label("Local", systemImage: "wave.3.right")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundStyle(palette.repostEmerald)
                                    .padding(.horizontal, 8).padding(.vertical, 3)
                                    .background(Capsule().fill(palette.repostEmerald.opacity(0.14)))
                            }
                        }
                    }
                    if post.isDeleted {
                        Text(post.isTopLevel ? "Post deleted" : "Reply deleted")
                            .font(.system(size: 14.5))
                            .italic()
                            .foregroundStyle(palette.inkSecondary)
                    } else {
                        if !post.body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            MentionRichTextView(
                                spans: post.bodySpans,
                                fallbackText: post.body,
                                font: .system(size: 15),
                                textColor: palette.inkPrimary,
                                mentionColor: palette.brandPrimary,
                                lineSpacing: 3,
                                onSelectMention: { span in onOpenMention?(span) }
                            )
                        }
                        if post.mediaLabel == "withheld" || !(post.mediaDataUrl ?? "").isEmpty {
                            MyceliumLabeledMediaView(
                                mediaLabel: post.mediaLabel,
                                dataUrl: post.mediaDataUrl,
                                mime: post.mediaMime,
                                kind: post.mediaKind,
                                filename: post.mediaFilename,
                                sizeBytes: post.mediaSizeBytes,
                                maxHeight: 360,
                                cornerRadius: 14,
                                palette: palette,
                                bordered: true
                            ) { onOpenMedia($0) }
                        }
                        if !post.isPureRepost, let quoted = post.quotedPost {
                            QuotedPostCardView(
                                quoted: quoted,
                                palette: palette,
                                onOpenAuthorProfile: onOpenQuotedAuthorProfile.map { cb in { cb(quoted) } },
                                onOpenMention: onOpenMention,
                                onTap: { onOpenQuotedPost(quoted.id) }
                            )
                        }
                        PostContextNotesSection(post: post, palette: palette)
                        PostActionRow(post: post, showCounts: true, iconSize: 16, palette: palette, reduceMotion: reduceMotion, onReply: onOpenThread, onRepost: onOpenRepost, onLike: onToggleLike, onShare: onOpenShare).padding(.top, 2)
                    }
                }
            }.padding(.horizontal, 16).padding(.vertical, 12)
        }.background(palette.canvas).contentShape(Rectangle()).onTapGesture(perform: onOpenThread)
            .overlay(alignment: .bottom) { Rectangle().fill(palette.hairline).frame(height: 1) }
            .modifier(NegativeTrustSheetsModifier(state: $trustMenuState))
    }
}

public struct PostActionRow: View {
    let post: MyceliumFeedPost, showCounts: Bool, iconSize: CGFloat, palette: MyceliumPalette, reduceMotion: Bool
    let onReply: () -> Void, onRepost: () -> Void, onLike: () -> Void, onShare: () -> Void

    public var body: some View {
        HStack(spacing: 0) {
            Button(action: onReply) {
                HStack(spacing: 4) {
                    Image(systemName: "bubble.right").font(.system(size: iconSize))
                    if showCounts && post.replyCount > 0 { Text("\(post.replyCount)").font(.system(size: 13, weight: .medium)).monospacedDigit().lineLimit(1) }
                }.foregroundStyle(palette.inkSecondary).frame(minWidth: MyceliumTokens.minHitTarget, minHeight: 34, alignment: .leading).contentShape(Rectangle())
            }.buttonStyle(.plain).accessibilityLabel("Reply").frame(maxWidth: .infinity, alignment: .leading)
            JuicyReactionButton(systemImage: "arrow.2.squarepath", count: post.repostCount, tint: post.isRepostedByMe ? palette.repostEmerald : palette.inkSecondary, accessibilityLabelText: "Repost", iconSize: iconSize, showCount: showCounts, reduceMotion: reduceMotion, action: onRepost)
                .frame(maxWidth: .infinity, alignment: showCounts ? .leading : .center)
            JuicyReactionButton(systemImage: post.isLikedByMe ? "heart.fill" : "heart", count: post.likeCount, tint: post.isLikedByMe ? palette.likeRose : palette.inkSecondary, accessibilityLabelText: post.isLikedByMe ? "Unlike" : "Like", iconSize: iconSize, showCount: showCounts, reduceMotion: reduceMotion, action: onLike)
                .frame(maxWidth: .infinity, alignment: showCounts ? .leading : .center)
            Button(action: onShare) {
                Image(systemName: "square.and.arrow.up").font(.system(size: iconSize)).foregroundStyle(palette.inkSecondary)
                    .frame(minWidth: MyceliumTokens.minHitTarget, minHeight: 34, alignment: showCounts ? .trailing : .center).contentShape(Rectangle())
            }.buttonStyle(.plain).accessibilityLabel("Share").frame(maxWidth: .infinity, alignment: showCounts ? .trailing : .center)
        }
    }
}

public struct PostInteractionSheetsModifier: ViewModifier {
    @EnvironmentObject private var store: MyceliumStore
    @Binding var repostMenuPost: MyceliumFeedPost?
    @Binding var quoteTargetPost: MyceliumFeedPost?
    @Binding var shareSheetPost: MyceliumFeedPost?

    public func body(content: Content) -> some View {
        content
            .sheet(item: $repostMenuPost) { post in
                RepostOptionsSheet(post: post, onDismiss: { repostMenuPost = nil }, onRepost: { store.repostPost(post) }, onUnrepost: { store.unrepostPost(post) }, onQuote: { quoteTargetPost = post })
                    .presentationDetents([.height(230)]).presentationDragIndicator(.visible)
            }
            .sheet(item: $quoteTargetPost) { post in
                NewPostComposerSheet(quotingPost: post).environmentObject(store).presentationDetents([.medium, .large]).presentationDragIndicator(.visible)
            }
            .sheet(item: $shareSheetPost) { post in
                SharePostSheet(post: post) { shareSheetPost = nil }.environmentObject(store).presentationDetents([.medium, .large]).presentationDragIndicator(.visible)
            }
    }
}

public struct PostThreadSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    let postId: String
    let thread: MyceliumPostThread?
    let onDismiss: () -> Void
    @State private var replyDraft = ""
    @State private var replyPhotoItem: PhotosPickerItem?
    @State private var replyAttachment: MyceliumPendingAttachment?
    @State private var replyTargetPost: MyceliumFeedPost?
    @State private var editTargetPost: MyceliumFeedPost?
    @State private var deleteTargetPost: MyceliumFeedPost?
    @State private var repostMenuPost: MyceliumFeedPost?
    @State private var quoteTargetPost: MyceliumFeedPost?
    @State private var shareSheetPost: MyceliumFeedPost?
    @State private var localLightboxMediaUrl: String?
    @State private var trustMenuState = NegativeTrustMenuState()
    @FocusState private var isReplyFocused: Bool

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var activeThread: MyceliumPostThread? {
        if let current = store.activeThread, current.focalPostId == postId {
            return current
        }
        return store.threadCacheByPostId[postId] ?? thread
    }
    private var isNestedThread: Bool {
        if case .postThread = store.navStack.previous { return true }
        return false
    }

    private func selectReplyTarget(_ node: MyceliumFeedPost, focal: MyceliumFeedPost) {
        replyTargetPost = (node.id == focal.id) ? nil : node
        isReplyFocused = true
    }

    public var body: some View {
        NavigationStack {
            Group {
                if let resolvedThread = activeThread {
                    loadedThreadContent(resolvedThread)
                } else if store.failedThreadPostIds.contains(postId) {
                    VStack(spacing: 12) {
                        Image(systemName: "exclamationmark.bubble")
                            .font(.system(size: 36))
                            .foregroundStyle(palette.inkTertiary)
                        Text("Post unavailable")
                            .font(.system(size: 17, weight: .bold))
                            .foregroundStyle(palette.inkPrimary)
                        Text("This post may have been deleted or isn't available yet.")
                            .font(.system(size: 14))
                            .foregroundStyle(palette.inkSecondary)
                            .multilineTextAlignment(.center)
                        Button(isNestedThread ? "Back" : "Close", action: onDismiss)
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(Color.white)
                            .padding(.horizontal, 18)
                            .frame(minHeight: 40)
                            .background(Capsule().fill(palette.brandPrimary))
                            .buttonStyle(.plain)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .padding(32)
                    .background(palette.canvas)
                    .navigationTitle("Post")
                } else {
                    VStack(spacing: 12) {
                        ProgressView()
                        Text("Loading post...")
                            .font(.system(size: 14))
                            .foregroundStyle(palette.inkSecondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(palette.canvas)
                    .navigationTitle("Post")
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if isNestedThread {
                        Button(action: onDismiss) {
                            HStack(spacing: 4) {
                                Image(systemName: "chevron.left").font(.system(size: 13, weight: .bold))
                                Text("Back")
                            }
                        }
                    } else {
                        Button("Close", action: onDismiss)
                    }
                }
            }
            .onChange(of: store.modalDismissEpoch) { _ in
                editTargetPost = nil
                deleteTargetPost = nil
                repostMenuPost = nil
                quoteTargetPost = nil
                shareSheetPost = nil
                localLightboxMediaUrl = nil
            }
            .onChange(of: postId) { _ in
                replyTargetPost = nil
                replyDraft = ""
                replyAttachment = nil
                replyPhotoItem = nil
            }
            .sheet(item: $editTargetPost) { target in
                EditPostSheet(post: target).environmentObject(store).presentationDetents([.medium]).presentationDragIndicator(.visible)
            }
            .modifier(PostInteractionSheetsModifier(repostMenuPost: $repostMenuPost, quoteTargetPost: $quoteTargetPost, shareSheetPost: $shareSheetPost))
            .modifier(NegativeTrustSheetsModifier(state: $trustMenuState))
            #if os(macOS)
            .sheet(isPresented: Binding(get: { localLightboxMediaUrl != nil }, set: { if !$0 { localLightboxMediaUrl = nil } })) {
                if let mediaUrl = localLightboxMediaUrl {
                    PostPhotoLightboxView(mediaDataUrl: mediaUrl) { localLightboxMediaUrl = nil }.frame(minWidth: 640, minHeight: 520)
                }
            }
            #else
            .fullScreenCover(isPresented: Binding(get: { localLightboxMediaUrl != nil }, set: { if !$0 { localLightboxMediaUrl = nil } })) {
                if let mediaUrl = localLightboxMediaUrl {
                    PostPhotoLightboxView(mediaDataUrl: mediaUrl) { localLightboxMediaUrl = nil }
                }
            }
            #endif
            .alert(
                (deleteTargetPost?.isTopLevel ?? true) ? "Delete post?" : "Delete reply?",
                isPresented: Binding(
                    get: { deleteTargetPost != nil },
                    set: { if !$0 { deleteTargetPost = nil } }
                ),
                presenting: deleteTargetPost
            ) { target in
                Button("Cancel", role: .cancel) { deleteTargetPost = nil }
                Button("Delete", role: .destructive) {
                    let targetId = target.id
                    if replyTargetPost?.id == targetId { replyTargetPost = nil }
                    deleteTargetPost = nil
                    Task { await store.deleteFeedPost(postId: targetId) }
                }
            } message: { target in
                Text(target.isTopLevel ? "This post will be permanently deleted." : "This reply will be permanently deleted.")
            }
        }
    }

    private func loadedThreadContent(_ currentThread: MyceliumPostThread) -> some View {
        let focal = currentThread.focal
        return VStack(spacing: 0) {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(currentThread.ancestors) { threadNodeRow($0, focal: focal, depth: 0, isAncestor: true) }
                    focalPostSection(focal)
                    Rectangle().fill(palette.hairline).frame(height: 1)
                    if currentThread.replies.isEmpty {
                        Text("No replies yet. Start the conversation below.").font(.system(size: 14)).foregroundStyle(palette.inkSecondary).frame(maxWidth: .infinity).padding(.vertical, 32).padding(.horizontal, 24)
                    } else {
                        ForEach(currentThread.replies) { reply in threadNodeRow(reply.post, focal: focal, depth: reply.depth, isAncestor: false); Rectangle().fill(palette.hairline).frame(height: 1) }
                    }
                }
            }
            if !focal.isDeleted || replyTargetPost != nil {
                replyComposerBar(currentThread)
            }
        }
        .background(palette.canvas)
        .navigationTitle(currentThread.ancestors.isEmpty ? "Post" : "Thread")
    }

    private func focalPostSection(_ focal: MyceliumFeedPost) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            if !focal.isDeleted && focal.isPureRepost, let reposter = focal.repostedByDisplayName, !reposter.isEmpty {
                Button {
                    store.openAuthorProfile(
                        peerId: focal.repostedByPeerId ?? "",
                        handle: focal.repostedByHandle ?? "",
                        displayName: reposter,
                        rootId: focal.repostedByPeerId ?? ""
                    )
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.2.squarepath").font(.system(size: 13, weight: .semibold))
                        Text("\(reposter) reposted").font(.system(size: 13, weight: .semibold))
                    }.foregroundStyle(palette.repostEmerald)
                }.buttonStyle(.plain)
            }
            HStack(alignment: .center, spacing: 8) {
                Button {
                    guard !focal.isPseudonymous else { return }
                    store.openAuthorProfile(peerId: focal.peerId, handle: focal.handle, shortTag: focal.shortTag, displayName: focal.resolvedAuthorName, avatarDataUrl: focal.avatarDataUrl, avatarColorHex: focal.avatarColorHex, rootId: focal.rootId)
                } label: {
                    MyceliumAvatarView(name: focal.resolvedAuthorName, dataUrl: focal.avatarDataUrl, colorHex: focal.avatarColorHex, rootId: focal.pseudonymPrincipalId ?? focal.rootId, size: 46, showOnlineDot: !focal.isFromMe && !focal.isPseudonymous && focal.isAuthorOnline, palette: palette)
                }.buttonStyle(.plain)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 4) {
                        Button {
                            guard !focal.isPseudonymous else { return }
                            store.openAuthorProfile(peerId: focal.peerId, handle: focal.handle, shortTag: focal.shortTag, displayName: focal.resolvedAuthorName, avatarDataUrl: focal.avatarDataUrl, rootId: focal.rootId)
                        } label: {
                            Text(focal.resolvedAuthorName).font(.system(size: 16, weight: .bold)).foregroundStyle(palette.inkPrimary)
                        }.buttonStyle(.plain)
                        if let wallName = focal.targetWallDisplayName, !wallName.isEmpty {
                            Button {
                                store.openAuthorProfile(
                                    peerId: focal.targetWallPeerId ?? "",
                                    handle: focal.targetWallHandle ?? "",
                                    displayName: wallName,
                                    rootId: focal.targetWallPeerId ?? ""
                                )
                            } label: {
                                Text("▸ \(wallName)").font(.system(size: 16, weight: .bold)).foregroundStyle(palette.inkPrimary)
                            }.buttonStyle(.plain)
                        }
                        VisibilityRingBadgeView(ring: focal.ring, palette: palette, publicFontSize: 13)
                    }
                    Button {
                        guard !focal.isPseudonymous else { return }
                        store.openAuthorProfile(peerId: focal.peerId, handle: focal.handle, shortTag: focal.shortTag, displayName: focal.resolvedAuthorName, avatarDataUrl: focal.avatarDataUrl, rootId: focal.rootId)
                    } label: {
                        if focal.isPseudonymous || focal.handle.isEmpty {
                            Text(focal.isEdited && !focal.isDeleted ? "\(focal.timestamp) · Edited" : focal.timestamp)
                                .font(.system(size: 13.5))
                                .foregroundStyle(palette.inkSecondary)
                        } else {
                            MyceliumHandleText(
                                handle: focal.handle,
                                shortTag: focal.shortTag,
                                suffix: focal.isEdited && !focal.isDeleted ? " · \(focal.timestamp) · Edited" : " · \(focal.timestamp)"
                            ).font(.system(size: 13.5))
                        }
                    }.buttonStyle(.plain)
                }
                Spacer(minLength: 4)
                if !focal.isDeleted && (focal.canEdit || focal.canDelete || focal.canAuthorContextNote || !focal.isFromMe) {
                    Menu {
                        if focal.canEdit {
                            Button { editTargetPost = focal } label: { Label("Edit", systemImage: "pencil") }
                        }
                        if focal.canDelete {
                            Button(role: .destructive) { deleteTargetPost = focal } label: { Label("Delete", systemImage: "trash") }
                        }
                        if focal.canAuthorContextNote {
                            Button {
                                trustMenuState.contextNotePost = focal
                            } label: {
                                Label("Add context note", systemImage: "text.badge.plus")
                            }
                        }
                        if focal.isLocal && !focal.isFromMe {
                            Button(role: .destructive) {
                                Task {
                                    _ = await store.localActorBlockPurge(postId: focal.id, principalId: focal.pseudonymPrincipalId)
                                    onDismiss()
                                }
                            } label: { Label("Block & hide", systemImage: "hand.raised.slash") }
                        }
                        if !focal.isFromMe {
                            if focal.isPseudonymous {
                                Button(role: .destructive) {
                                    trustMenuState.reportTarget = .forPost(focal)
                                } label: {
                                    Label("Report…", systemImage: "flag")
                                }
                            } else {
                                FiveRungMenuItems(
                                    peerId: focal.peerId,
                                    rootId: focal.rootId,
                                    handle: focal.handle,
                                    displayName: focal.resolvedAuthorName,
                                    reportTarget: .forPost(focal),
                                    menuState: $trustMenuState
                                )
                            }
                        }
                    } label: {
                        Image(systemName: "ellipsis").foregroundStyle(palette.inkSecondary).frame(width: 28, height: 28)
                    }
                }
            }
            if focal.isDeleted {
                Text(focal.isTopLevel ? "Post deleted" : "Reply deleted")
                    .font(.system(size: 16))
                    .italic()
                    .foregroundStyle(palette.inkSecondary)
            } else {
                if !focal.body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    MentionRichTextView(
                        spans: focal.bodySpans,
                        fallbackText: focal.body,
                        font: .system(size: 17),
                        textColor: palette.inkPrimary,
                        mentionColor: palette.brandPrimary,
                        lineSpacing: 4,
                        onSelectMention: { span in store.openMention(span) }
                    )
                }
                if focal.mediaLabel == "withheld" || !(focal.mediaDataUrl ?? "").isEmpty {
                    MyceliumLabeledMediaView(
                        mediaLabel: focal.mediaLabel,
                        dataUrl: focal.mediaDataUrl,
                        mime: focal.mediaMime,
                        kind: focal.mediaKind,
                        filename: focal.mediaFilename,
                        sizeBytes: focal.mediaSizeBytes,
                        maxHeight: 360,
                        cornerRadius: 14,
                        palette: palette,
                        bordered: true
                    ) { localLightboxMediaUrl = $0 }
                }
                if !focal.isPureRepost, let quoted = focal.quotedPost {
                    QuotedPostCardView(
                        quoted: quoted,
                        palette: palette,
                        onOpenAuthorProfile: {
                            store.openAuthorProfile(peerId: quoted.peerId, handle: quoted.handle, shortTag: quoted.shortTag, displayName: quoted.displayName, avatarDataUrl: quoted.avatarDataUrl, avatarColorHex: quoted.avatarColorHex, rootId: quoted.rootId)
                        },
                        onOpenMention: { span in store.openMention(span) },
                        onTap: { store.openPostThreadById(quoted.id) }
                    )
                }
                PostContextNotesSection(post: focal, palette: palette)
                Divider().overlay(palette.hairline)
                if focal.replyCount > 0 || focal.repostCount > 0 || focal.likeCount > 0 {
                    Text("\(focal.replyCount == 1 ? "1 Reply" : "\(focal.replyCount) Replies") · \(focal.repostCount == 1 ? "1 Repost" : "\(focal.repostCount) Reposts") · \(focal.likeCount == 1 ? "1 Like" : "\(focal.likeCount) Likes")").font(.system(size: 13.5)).foregroundStyle(palette.inkSecondary)
                    Divider().overlay(palette.hairline)
                }
                PostActionRow(post: focal, showCounts: false, iconSize: 20, palette: palette, reduceMotion: reduceMotion, onReply: { selectReplyTarget(focal, focal: focal) }, onRepost: { repostMenuPost = focal }, onLike: { store.toggleLike(postId: focal.id) }, onShare: { shareSheetPost = focal })
            }
        }.padding(16)
    }

    private func threadNodeRow(_ node: MyceliumFeedPost, focal: MyceliumFeedPost, depth: Int, isAncestor: Bool) -> some View {
        let indentLevels = isAncestor ? 0 : min(depth, 4)
        return HStack(alignment: .top, spacing: 0) {
            if indentLevels > 0 {
                HStack(spacing: 0) { ForEach(0..<indentLevels, id: \.self) { _ in Rectangle().fill(palette.brandPrimary.opacity(0.28)).frame(width: 1.5).frame(maxHeight: .infinity).padding(.leading, 6).padding(.trailing, 8.5) } }
            }
            HStack(alignment: .top, spacing: 10) {
                VStack(spacing: 4) {
                    Button { store.openAuthorProfile(peerId: node.peerId, handle: node.handle, shortTag: node.shortTag, displayName: node.displayName, avatarDataUrl: node.avatarDataUrl, avatarColorHex: node.avatarColorHex, rootId: node.rootId) } label: {
                        MyceliumAvatarView(name: node.displayName, dataUrl: node.avatarDataUrl, colorHex: node.avatarColorHex, rootId: node.rootId, size: isAncestor ? 40 : 34, showOnlineDot: !node.isFromMe && node.isAuthorOnline, palette: palette)
                    }.buttonStyle(.plain)
                    if isAncestor { Rectangle().fill(palette.brandPrimary.opacity(0.28)).frame(width: 2).frame(maxHeight: .infinity) }
                }
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 4) {
                        Button { store.openAuthorProfile(peerId: node.peerId, handle: node.handle, shortTag: node.shortTag, displayName: node.displayName, avatarDataUrl: node.avatarDataUrl, rootId: node.rootId) } label: {
                            HStack(spacing: 4) {
                                Text(node.displayName).font(.system(size: 14, weight: .bold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                                VisibilityRingBadgeView(ring: node.ring, palette: palette, publicFontSize: 11)
                                MyceliumHandleText(
                                    handle: node.handle,
                                    shortTag: node.shortTag,
                                    suffix: node.isEdited && !node.isDeleted ? " · \(node.timestamp) · Edited" : " · \(node.timestamp)"
                                ).font(.system(size: 12.5))
                            }
                        }.buttonStyle(.plain)
                        Spacer(minLength: 4)
                        if !node.isDeleted && (node.canEdit || node.canDelete || node.canAuthorContextNote || !node.isFromMe) {
                            Menu {
                                if node.canEdit {
                                    Button { editTargetPost = node } label: { Label("Edit", systemImage: "pencil") }
                                }
                                if node.canDelete {
                                    Button(role: .destructive) { deleteTargetPost = node } label: { Label("Delete", systemImage: "trash") }
                                }
                                if node.canAuthorContextNote {
                                    Button {
                                        trustMenuState.contextNotePost = node
                                    } label: {
                                        Label("Add context note", systemImage: "text.badge.plus")
                                    }
                                }
                                if node.isLocal && !node.isFromMe {
                                    Button(role: .destructive) {
                                        Task {
                                            _ = await store.localActorBlockPurge(postId: node.id, principalId: node.pseudonymPrincipalId)
                                        }
                                    } label: {
                                        Label("Block & hide", systemImage: "hand.raised.slash")
                                    }
                                }
                                if !node.isFromMe {
                                    if node.isPseudonymous {
                                        Button(role: .destructive) {
                                            trustMenuState.reportTarget = .forPost(node)
                                        } label: {
                                            Label("Report…", systemImage: "flag")
                                        }
                                    } else {
                                        FiveRungMenuItems(
                                            peerId: node.peerId,
                                            rootId: node.rootId,
                                            handle: node.handle,
                                            displayName: node.resolvedAuthorName,
                                            reportTarget: .forPost(node),
                                            menuState: $trustMenuState
                                        )
                                    }
                                }
                            } label: {
                                Image(systemName: "ellipsis").foregroundStyle(palette.inkSecondary).frame(width: 28, height: 28)
                            }
                        }
                    }
                    if node.isDeleted {
                        Text(node.isTopLevel ? "Post deleted" : "Reply deleted")
                            .font(.system(size: 14.5))
                            .italic()
                            .foregroundStyle(palette.inkSecondary)
                    } else {
                        if !node.body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            MentionRichTextView(
                                spans: node.bodySpans,
                                fallbackText: node.body,
                                font: .system(size: 14.5),
                                textColor: palette.inkPrimary,
                                mentionColor: palette.brandPrimary,
                                onSelectMention: { span in store.openMention(span) }
                            )
                            .contentShape(Rectangle())
                            .onTapGesture { store.openPostThread(node) }
                        }
                        if node.mediaLabel == "withheld" || !(node.mediaDataUrl ?? "").isEmpty {
                            MyceliumLabeledMediaView(
                                mediaLabel: node.mediaLabel,
                                dataUrl: node.mediaDataUrl,
                                mime: node.mediaMime,
                                kind: node.mediaKind,
                                filename: node.mediaFilename,
                                sizeBytes: node.mediaSizeBytes,
                                maxHeight: 360,
                                cornerRadius: 12,
                                palette: palette,
                                bordered: false
                            ) { localLightboxMediaUrl = $0 }
                        }
                        if !node.isPureRepost, let quoted = node.quotedPost {
                            QuotedPostCardView(
                                quoted: quoted,
                                palette: palette,
                                onOpenAuthorProfile: {
                                    store.openAuthorProfile(peerId: quoted.peerId, handle: quoted.handle, shortTag: quoted.shortTag, displayName: quoted.displayName, avatarDataUrl: quoted.avatarDataUrl, rootId: quoted.rootId)
                                },
                                onOpenMention: { span in store.openMention(span) },
                                onTap: { store.openPostThreadById(quoted.id) }
                            )
                        }
                        PostContextNotesSection(post: node, palette: palette)
                        PostActionRow(post: node, showCounts: true, iconSize: 15.5, palette: palette, reduceMotion: reduceMotion, onReply: { selectReplyTarget(node, focal: focal) }, onRepost: { repostMenuPost = node }, onLike: { store.toggleLike(postId: node.id) }, onShare: { shareSheetPost = node })
                    }
                }
                Spacer(minLength: 0)
            }.padding(.vertical, 12)
        }.padding(.horizontal, 16).contentShape(Rectangle()).onTapGesture { store.openPostThread(node) }
    }

    @ViewBuilder
    private func replyComposerBar(_ currentThread: MyceliumPostThread) -> some View {
        let focal = currentThread.focal
        let replyTarget = replyTargetPost ?? focal
        if let attachment = replyAttachment {
            HStack(spacing: 10) {
                if attachment.kind == "video" {
                    RoundedRectangle(cornerRadius: 8).fill(palette.brandTint).frame(width: 44, height: 44)
                        .overlay(Image(systemName: "video.fill").foregroundStyle(palette.brandPrimary))
                } else {
                    MyceliumCachedImage(data: attachment.data) { $0.resizable().scaledToFill().frame(width: 44, height: 44).clipShape(RoundedRectangle(cornerRadius: 8)) } placeholder: { RoundedRectangle(cornerRadius: 8).fill(palette.canvas).frame(width: 44, height: 44) }
                }
                Text(attachment.kind == "video" ? "Video attached" : "Photo attached").font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                Spacer()
                Button { replyAttachment = nil; replyPhotoItem = nil } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(palette.inkSecondary) }.buttonStyle(.plain)
            }.padding(.horizontal, 14).padding(.vertical, 8).background(palette.subtle)
        }
        Rectangle().fill(palette.hairline).frame(height: 1)
        let replyTargetLabel = replyTarget.displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? replyTarget.handle
            : replyTarget.displayName
        if replyTarget.id != focal.id {
            HStack(spacing: 8) {
                Button {
                    store.openAuthorProfile(peerId: replyTarget.peerId, handle: replyTarget.handle, shortTag: replyTarget.shortTag, displayName: replyTarget.displayName, avatarDataUrl: replyTarget.avatarDataUrl, rootId: replyTarget.rootId)
                } label: {
                    Text("Replying to \(replyTargetLabel)")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(palette.brandPrimary)
                        .lineLimit(1)
                }.buttonStyle(.plain)
                Spacer()
                Button { replyTargetPost = nil } label: { Image(systemName: "xmark").font(.system(size: 12, weight: .semibold)).foregroundStyle(palette.inkSecondary).frame(width: 24, height: 24) }.buttonStyle(.plain).accessibilityLabel("Reset reply target")
            }.padding(.horizontal, 14).padding(.vertical, 6).background(palette.subtle)
            Rectangle().fill(palette.hairline).frame(height: 1)
        }
        MentionAutocompleteBar(text: $replyDraft, friends: store.friends, palette: palette)
        HStack(spacing: 8) {
            PhotosPicker(selection: $replyPhotoItem, matching: .any(of: [.images, .videos])) {
                Image(systemName: "camera.fill").font(.system(size: 18)).foregroundStyle(palette.brandPrimary).frame(width: 38, height: 38)
            }.buttonStyle(.plain).onChange(of: replyPhotoItem) { item in
                guard let item else { return }
                Task {
                    switch await MyceliumMediaHelpers.loadPickedAttachmentOutcome(from: item) {
                    case .loaded(let loaded):
                        replyAttachment = loaded
                    case .tooLarge:
                        store.showToast("File is too large (max 64 MB).")
                    case .failed:
                        store.showToast("Couldn't load that item.")
                    }
                }
            }
            TextField("Reply to \(replyTargetLabel)...", text: $replyDraft, axis: .vertical).lineLimit(1...4).textFieldStyle(.plain).focused($isReplyFocused)
                .padding(.horizontal, 14).padding(.vertical, 9).background(Capsule().fill(palette.subtle)).foregroundStyle(palette.inkPrimary)
            let canSend = !replyDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || replyAttachment != nil
            Button {
                let text = replyDraft; let media = replyAttachment; let targetId = replyTarget.canonicalPostId
                let targetRootId = (replyTarget.rootPostId?.isEmpty == false) ? replyTarget.rootPostId! : currentThread.rootPostId
                replyDraft = ""; replyAttachment = nil; replyPhotoItem = nil; replyTargetPost = nil
                Task {
                    await store.publishComment(
                        postId: targetId,
                        parentPostId: targetId,
                        rootPostId: targetRootId,
                        body: text,
                        photoData: media?.data,
                        mediaFilename: media?.filename ?? "photo.jpg",
                        mediaMime: media?.mime
                    )
                }
            } label: {
                Text("Reply").font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white).padding(.horizontal, 16).frame(height: 36).background(Capsule().fill(canSend ? palette.brandPrimary : palette.inkTertiary))
            }.buttonStyle(.plain).disabled(!canSend)
        }.padding(.horizontal, 12).padding(.vertical, 10).background(palette.canvas)
    }
}

public struct EditPostSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    let post: MyceliumFeedPost
    @State private var draftBody: String

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var canSave: Bool { !draftBody.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    public init(post: MyceliumFeedPost) {
        self.post = post
        _draftBody = State(initialValue: post.body)
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    TextField(post.isTopLevel ? "Edit post..." : "Edit reply...", text: $draftBody, axis: .vertical)
                        .font(.system(size: 16)).lineLimit(4...12).textFieldStyle(.plain)
                        .padding(14)
                        .background(RoundedRectangle(cornerRadius: 14).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1))
                        .foregroundStyle(palette.inkPrimary)
                    MentionAutocompleteBar(text: $draftBody, friends: store.friends, palette: palette)
                }.padding(20)
            }
            .background(palette.elevated)
            .navigationTitle(post.isTopLevel ? "Edit Post" : "Edit Reply")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        let text = draftBody
                        dismiss()
                        Task { await store.editFeedPost(postId: post.id, body: text) }
                    }.disabled(!canSave)
                }
            }
        }
    }
}

public struct RepostOptionsSheet: View {
    let post: MyceliumFeedPost, onDismiss: () -> Void, onRepost: () -> Void, onUnrepost: () -> Void, onQuote: () -> Void
    @Environment(\.colorScheme) private var colorScheme
    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    public var body: some View {
        VStack(spacing: 12) {
            sheetRow(icon: "arrow.2.squarepath", tint: post.isRepostedByMe ? palette.likeRose : palette.repostEmerald, title: post.isRepostedByMe ? "Undo Repost" : "Repost", subtitle: post.isRepostedByMe ? "Remove your repost from your friends' feeds" : "Share immediately with your friends") {
                if post.isRepostedByMe { onUnrepost() } else { onRepost() }; onDismiss()
            }
            sheetRow(icon: "quote.bubble", tint: palette.brandPrimary, title: "Quote", subtitle: "Add your own comment or photo") { onDismiss(); onQuote() }
            Spacer(minLength: 0)
        }.padding(20).background(palette.elevated)
    }
    private func sheetRow(icon: String, tint: Color, title: String, subtitle: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Circle().fill(tint.opacity(0.14)).frame(width: 40, height: 40).overlay(Image(systemName: icon).font(.system(size: 17, weight: .semibold)).foregroundStyle(tint))
                VStack(alignment: .leading, spacing: 2) { Text(title).font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary); Text(subtitle).font(.system(size: 13.5)).foregroundStyle(palette.inkSecondary) }
                Spacer()
            }.padding(14).background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
        }.buttonStyle(.plain)
    }
}

public struct SharePostSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.colorScheme) private var colorScheme
    let post: MyceliumFeedPost, onDismiss: () -> Void
    @State private var selectedTargets: Set<String> = []; @State private var noteDraft = ""; @State private var mintedLink: String?
    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    private var forwardTargets: [MyceliumConversation] {
        var list = store.conversations
        let myPeerId = store.localPeerId.isEmpty ? store.profile.peerId : store.localPeerId
        let myHandle = store.profile.handle.isEmpty ? "@you" : store.profile.handle
        let meParticipant = MyceliumConversationParticipant(
            peerId: myPeerId,
            handle: myHandle,
            displayName: store.profile.displayName.isEmpty ? myHandle : store.profile.displayName,
            avatarDataUrl: store.profile.avatarDataUrl,
            avatarColorHex: store.profile.avatarColorHex,
            isOnline: true,
            isMe: true
        )
        for f in store.friends where f.isFriend && !list.contains(where: { conv in
            guard conv.resolvedChannelKind == "dm" else { return false }
            let dmId = f.dmChannelId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if !dmId.isEmpty && conv.id == dmId { return true }
            if !f.rootId.isEmpty && (conv.partnerRootId == f.rootId || conv.partnerPeerId == f.rootId || conv.participantPeerIds.contains(f.rootId)) { return true }
            return conv.partnerPeerId == f.id || conv.partnerHandle == f.handle || conv.participantPeerIds.contains(f.id)
        }) {
            let partner = MyceliumConversationParticipant(
                peerId: f.id,
                handle: f.handle,
                displayName: f.displayName,
                avatarDataUrl: f.avatarDataUrl,
                avatarColorHex: f.avatarColorHex,
                isOnline: f.isOnline,
                isMe: false
            )
            let parts = [meParticipant, partner]
            let dmId = f.dmChannelId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            list.append(MyceliumConversation(
                id: !dmId.isEmpty ? dmId : "draft:dm:\(f.rootId.isEmpty ? f.id : f.rootId)",
                kind: "dm",
                title: f.displayName,
                avatarDataUrl: f.avatarDataUrl,
                avatarColorHex: f.avatarColorHex,
                isOnline: f.isOnline,
                partnerPeerId: f.id,
                partnerRootId: f.rootId.isEmpty ? nil : f.rootId,
                partnerHandle: f.handle,
                participantHandles: parts.map(\.handle),
                participantPeerIds: parts.map(\.peerId),
                participants: parts
            ))
        }
        return list
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Share Post").font(.system(size: 20, weight: .bold)).foregroundStyle(palette.inkPrimary)
            if !forwardTargets.isEmpty {
                Text("Send in Mycelium").font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkSecondary)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 12) {
                        ForEach(forwardTargets) { conv in
                            let selected = selectedTargets.contains(conv.id)
                            Button { if selected { selectedTargets.remove(conv.id) } else { selectedTargets.insert(conv.id) } } label: {
                                VStack(spacing: 5) {
                                    ZStack(alignment: .bottomTrailing) {
                                        MyceliumAvatarView(name: conv.title, dataUrl: conv.avatarDataUrl, colorHex: conv.avatarColorHex, rootId: conv.partnerRootId ?? conv.partnerPeerId, size: 50, palette: palette).overlay(Circle().stroke(selected ? palette.brandPrimary : Color.clear, lineWidth: 2.5))
                                        if selected {
                                            Circle().fill(palette.brandPrimary).frame(width: 20, height: 20).overlay(Image(systemName: "checkmark").font(.system(size: 10, weight: .bold)).foregroundStyle(Color.white)).overlay(Circle().stroke(palette.elevated, lineWidth: 2))
                                        }
                                    }
                                    Text(conv.title).font(.system(size: 11.5, weight: selected ? .bold : .medium)).foregroundStyle(selected ? palette.brandPrimary : palette.inkPrimary).lineLimit(1)
                                }.frame(width: 68)
                            }.buttonStyle(.plain)
                        }
                    }
                }
                if !selectedTargets.isEmpty {
                    HStack(spacing: 8) {
                        TextField("Add a message...", text: $noteDraft).textFieldStyle(.plain).padding(.horizontal, 14).frame(height: 40).background(Capsule().fill(palette.subtle)).foregroundStyle(palette.inkPrimary)
                        Button {
                            let targets = forwardTargets.filter { selectedTargets.contains($0.id) }; let note = noteDraft; onDismiss()
                            Task { for c in targets { await store.sendChatMessage(channel: c.id, body: note, sharedPost: post, conversation: c) } }
                        } label: { Text("Send").font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white).padding(.horizontal, 18).frame(height: 40).background(Capsule().fill(palette.brandPrimary)) }.buttonStyle(.plain)
                    }
                }
            }
            Divider().overlay(palette.hairline)
            Button {
                Task {
                    let uri = await store.mintPostDeepLink(postId: post.id)
                    #if canImport(UIKit)
                    UIPasteboard.general.string = uri
                    #elseif canImport(AppKit)
                    NSPasteboard.general.clearContents(); NSPasteboard.general.setString(uri, forType: .string)
                    #endif
                    store.showToast("Link copied"); onDismiss()
                }
            } label: { shareOptionRow(icon: "doc.on.doc", title: "Copy Mycelium Link", subtitle: "Copy a link anyone on Mycelium can open") }.buttonStyle(.plain)
            let shareUrl = post.shareUrl ?? mintedLink ?? "myc://post/v1/\(post.id)"
            ShareLink(item: post.body.isEmpty ? shareUrl : "\(post.body)\n\n\(shareUrl)") {
                shareOptionRow(icon: "square.and.arrow.up", title: "Share...", subtitle: "Send link or text outside Mycelium")
            }.buttonStyle(.plain)
            Spacer(minLength: 0)
        }.padding(20).background(palette.elevated).task {
            if let existing = post.shareUrl, !existing.isEmpty {
                mintedLink = existing
            } else {
                mintedLink = await store.mintPostDeepLink(postId: post.id)
            }
        }
    }

    private func shareOptionRow(icon: String, title: String, subtitle: String) -> some View {
        HStack(spacing: 12) {
            Circle().fill(palette.brandTint).frame(width: 40, height: 40).overlay(Image(systemName: icon).font(.system(size: 17, weight: .semibold)).foregroundStyle(palette.brandPrimary))
            VStack(alignment: .leading, spacing: 2) { Text(title).font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary); Text(subtitle).font(.system(size: 13.5)).foregroundStyle(palette.inkSecondary) }
            Spacer()
        }.padding(14).background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }
}

public struct UniversalSearchOverlayView: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.colorScheme) private var colorScheme
    let query: String
    let onSelectFriend: (MyceliumFriend) -> Void, onSelectConversation: (MyceliumConversation) -> Void, onSelectMessage: (MyceliumChatMessage) -> Void
    let onSelectEvent: (MyceliumEventItem) -> Void, onSelectPost: (MyceliumFeedPost) -> Void, onOpenPostLink: (String) -> Void
    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    public var body: some View {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let isPostLink = trimmed.hasPrefix("myc://post/v1/")
        let results = store.searchResults
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 10) {
                if isPostLink {
                    resultCard({ onOpenPostLink(trimmed) }) {
                        iconRow("link", title: "Open Shared Post", subtitle: trimmed, titleColor: palette.brandPrimary)
                    }
                }
                if results.isEmpty && !isPostLink {
                    VStack(spacing: 8) {
                        Image(systemName: "magnifyingglass").font(.system(size: 32)).foregroundStyle(palette.inkTertiary)
                        Text("No results for \"\(trimmed)\"").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                    }.frame(maxWidth: .infinity).padding(.vertical, 48)
                }
                if !results.friends.isEmpty {
                    sectionHeader("Friends")
                    ForEach(results.friends) { f in
                        resultCard({ onSelectFriend(f) }) {
                            HStack(spacing: 12) {
                                MyceliumAvatarView(name: f.displayName, dataUrl: f.avatarDataUrl, colorHex: f.avatarColorHex, rootId: f.rootId, size: 38, showOnlineDot: f.isOnline, palette: palette)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(f.displayName).font(.system(size: 15, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                    MyceliumHandleText(handle: f.handle, shortTag: f.shortTag).font(.system(size: 13.5))
                                }; Spacer()
                            }
                        }
                    }
                }
                if !results.conversations.isEmpty {
                    sectionHeader("Conversations")
                    ForEach(results.conversations) { c in
                        resultCard({ onSelectConversation(c) }) {
                            iconRow(c.eventId != nil ? "calendar" : "bubble.left.and.bubble.right", title: c.title, subtitle: c.participantHandles.joined(separator: " · "), titleColor: palette.inkPrimary)
                        }
                    }
                }
                if !results.messages.isEmpty {
                    sectionHeader("Messages")
                    ForEach(results.messages) { m in
                        resultContainer({ onSelectMessage(m) }) {
                            VStack(alignment: .leading, spacing: 4) {
                                Button {
                                    openProfileFromSearch(peerId: m.senderPeerId, handle: m.senderHandle, shortTag: m.senderShortTag, displayName: m.senderDisplayName, avatarDataUrl: m.senderAvatarDataUrl, rootId: m.senderRootId ?? "")
                                } label: {
                                    HStack(spacing: 4) {
                                        Text("\(m.senderDisplayName) ·").font(.system(size: 12.5, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                                        MyceliumHandleText(handle: m.senderHandle, shortTag: m.senderShortTag, handleColor: palette.brandPrimary, tagColor: palette.brandPrimary.opacity(0.65)).font(.system(size: 12.5, weight: .semibold))
                                    }
                                }.buttonStyle(.plain)
                                Text(m.isDeleted ? "Message deleted" : (m.body.isEmpty ? (m.sharedPost != nil ? "Shared post" : (m.mediaFilename ?? "Attachment")) : m.body))
                                    .font(.system(size: 14))
                                    .italic(m.isDeleted)
                                    .foregroundStyle(m.isDeleted ? palette.inkSecondary : palette.inkPrimary)
                                    .lineLimit(2)
                            }.frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                if !results.events.isEmpty {
                    sectionHeader("Events")
                    ForEach(results.events) { ev in
                        resultContainer({ onSelectEvent(ev) }) {
                            HStack(spacing: 12) {
                                Circle().fill(palette.brandTint).frame(width: 36, height: 36).overlay(Image(systemName: "calendar").foregroundStyle(palette.brandPrimary))
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(ev.title).font(.system(size: 15, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                    HStack(spacing: 4) {
                                        Text("\(formatLocalEventTime(startsUnixS: ev.startsUnixS, fallback: ev.startsLabel)) · Hosted by")
                                            .font(.system(size: 13)).foregroundStyle(palette.inkSecondary).lineLimit(1)
                                        Button {
                                            openProfileFromSearch(peerId: ev.hostPeerId, handle: ev.hostHandle, displayName: ev.hostDisplayName, rootId: ev.hostRootId)
                                        } label: {
                                            Text(ev.hostDisplayName).font(.system(size: 13, weight: .semibold)).foregroundStyle(palette.brandPrimary).lineLimit(1)
                                        }.buttonStyle(.plain)
                                    }
                                }; Spacer()
                            }
                        }
                    }
                }
                if !results.posts.isEmpty {
                    sectionHeader("Posts")
                    ForEach(results.posts) { p in
                        resultContainer({ onSelectPost(p) }) {
                            HStack(alignment: .top, spacing: 12) {
                                Button {
                                    openProfileFromSearch(peerId: p.peerId, handle: p.handle, shortTag: p.shortTag, displayName: p.displayName, avatarDataUrl: p.avatarDataUrl, avatarColorHex: p.avatarColorHex, rootId: p.rootId)
                                } label: {
                                    MyceliumAvatarView(name: p.displayName, dataUrl: p.avatarDataUrl, colorHex: p.avatarColorHex, rootId: p.rootId, size: 34, palette: palette)
                                }.buttonStyle(.plain)
                                VStack(alignment: .leading, spacing: 3) {
                                    Button {
                                        openProfileFromSearch(peerId: p.peerId, handle: p.handle, shortTag: p.shortTag, displayName: p.displayName, avatarDataUrl: p.avatarDataUrl, avatarColorHex: p.avatarColorHex, rootId: p.rootId)
                                    } label: {
                                        HStack(spacing: 4) {
                                            Text("\(p.displayName) ·").font(.system(size: 12.5, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                                            MyceliumHandleText(handle: p.handle, shortTag: p.shortTag, handleColor: palette.brandPrimary, tagColor: palette.brandPrimary.opacity(0.65)).font(.system(size: 12.5, weight: .semibold))
                                        }
                                    }.buttonStyle(.plain)
                                    Text(p.isDeleted ? (p.isTopLevel ? "Post deleted" : "Reply deleted") : (p.body.isEmpty ? (MyceliumMediaHelpers.isVideo(kind: p.mediaKind, mime: p.mediaMime, dataUrl: p.mediaDataUrl) ? "Shared a video" : "Shared a photo") : p.body))
                                        .font(.system(size: 14))
                                        .italic(p.isDeleted)
                                        .foregroundStyle(p.isDeleted ? palette.inkSecondary : palette.inkPrimary)
                                        .lineLimit(3)
                                }; Spacer()
                            }
                        }
                    }
                }
            }.padding(.horizontal, 16).padding(.vertical, 12)
        }
        .background(palette.canvas)
        .task(id: trimmed) { try? await Task.sleep(nanoseconds: 150_000_000); guard !Task.isCancelled else { return }; await store.performSearch(query: trimmed) }
    }

    private func openProfileFromSearch(peerId: String, handle: String, shortTag: String = "", displayName: String, avatarDataUrl: String? = nil, avatarColorHex: String? = nil, rootId: String = "") {
        store.openAuthorProfile(peerId: peerId, handle: handle, shortTag: shortTag, displayName: displayName, avatarDataUrl: avatarDataUrl, avatarColorHex: avatarColorHex, rootId: rootId)
    }

    private func iconRow(_ sys: String, title: String, subtitle: String, titleColor: Color) -> some View {
        HStack(spacing: 12) {
            Circle().fill(palette.brandTint).frame(width: 36, height: 36).overlay(Image(systemName: sys).foregroundStyle(palette.brandPrimary))
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 15, weight: .semibold)).foregroundStyle(titleColor)
                if !subtitle.isEmpty { Text(subtitle).font(.system(size: 13)).foregroundStyle(palette.inkSecondary).lineLimit(1) }
            }; Spacer()
        }
    }

    private func sectionHeader(_ title: String) -> some View { Text(title).font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkSecondary).padding(.top, 4) }
    private func resultCard<Content: View>(_ onTap: @escaping () -> Void, @ViewBuilder content: () -> Content) -> some View {
        Button(action: onTap) {
            content().padding(.horizontal, 14).padding(.vertical, 12).background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
        }.buttonStyle(.plain)
    }
    private func resultContainer<Content: View>(_ onTap: @escaping () -> Void, @ViewBuilder content: () -> Content) -> some View {
        content()
            .padding(.horizontal, 14).padding(.vertical, 12)
            .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
            .contentShape(RoundedRectangle(cornerRadius: 16))
            .onTapGesture(perform: onTap)
    }
}

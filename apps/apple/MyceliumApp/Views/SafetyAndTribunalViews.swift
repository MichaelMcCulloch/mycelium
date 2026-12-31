// SPDX-License-Identifier: AGPL-3.0-or-later
// SafetyAndTribunalViews — 5-Rung Negative Trust, Blocked Accounts (48h Cooldown),
// Community Notes, Mature/Withheld Media Cards, 4-Track Report Sheet (988 Support),
// & Two-Phase Blind Community Review Sheet

import Foundation
import SwiftUI

// MARK: - Mature Hold-to-View & Withheld Media Primitives

public struct WithheldMediaPolicyCard: View {
    public let cornerRadius: CGFloat
    public let palette: MyceliumPalette
    public var isFromMe: Bool = false

    public init(cornerRadius: CGFloat = 12, palette: MyceliumPalette, isFromMe: Bool = false) {
        self.cornerRadius = cornerRadius
        self.palette = palette
        self.isFromMe = isFromMe
    }

    public var body: some View {
        let bg = isFromMe ? Color.white.opacity(0.16) : palette.subtle
        let border = isFromMe ? Color.white.opacity(0.26) : palette.hairline
        let primary = isFromMe ? Color.white : palette.inkSecondary
        let iconTint = isFromMe ? Color.white.opacity(0.88) : palette.inkTertiary

        HStack(spacing: 10) {
            Image(systemName: "eye.slash")
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(iconTint)
            Text("Withheld media — safety policy")
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(primary)
                .lineLimit(2)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: cornerRadius).fill(bg))
        .overlay(RoundedRectangle(cornerRadius: cornerRadius).stroke(border, lineWidth: 1))
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Withheld media, safety policy")
    }
}

public struct MatureHoldToViewMediaContainer<Content: View>: View {
    public let cornerRadius: CGFloat
    public let palette: MyceliumPalette
    private let content: () -> Content

    @GestureState private var isHoldingReveal = false

    public init(
        cornerRadius: CGFloat = 12,
        palette: MyceliumPalette,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.cornerRadius = cornerRadius
        self.palette = palette
        self.content = content
    }

    private var revealed: Bool { isHoldingReveal }

    public var body: some View {
        let holdGesture = LongPressGesture(minimumDuration: 0.15)
            .sequenced(before: DragGesture(minimumDistance: 0))
            .updating($isHoldingReveal) { value, state, _ in
                if case .second(true, _) = value {
                    state = true
                } else {
                    state = false
                }
            }

        ZStack {
            content()
                .allowsHitTesting(false)
                .blur(radius: revealed ? 0 : 22)

            if !revealed {
                Color.black.opacity(0.22)
                HStack(spacing: 7) {
                    Image(systemName: "eye.slash.fill")
                        .font(.system(size: 13, weight: .semibold))
                    Text("Sensitive media · Hold to view")
                        .font(.system(size: 13, weight: .semibold))
                }
                .foregroundStyle(Color.white)
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(Capsule().fill(Color.black.opacity(0.68)))
                .overlay(Capsule().stroke(Color.white.opacity(0.22), lineWidth: 1))
                .padding(12)
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: cornerRadius))
        .overlay(RoundedRectangle(cornerRadius: cornerRadius).stroke(palette.hairline, lineWidth: 1))
        .contentShape(RoundedRectangle(cornerRadius: cornerRadius))
        .animation(.easeOut(duration: 0.14), value: revealed)
        .highPriorityGesture(holdGesture)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Sensitive media. Press and hold to view.")
    }
}

public struct MyceliumLabeledMediaView: View {
    public let mediaLabel: String
    public let dataUrl: String?
    public let mime: String?
    public let kind: String?
    public let filename: String?
    public let sizeBytes: Int?
    public let maxHeight: CGFloat
    public let cornerRadius: CGFloat
    public let palette: MyceliumPalette
    public var bordered: Bool = true
    public var isFromMe: Bool = false
    public let onOpenImage: (String) -> Void

    public init(
        mediaLabel: String,
        dataUrl: String?,
        mime: String? = nil,
        kind: String? = nil,
        filename: String? = nil,
        sizeBytes: Int? = nil,
        maxHeight: CGFloat = 360,
        cornerRadius: CGFloat = 14,
        palette: MyceliumPalette,
        bordered: Bool = true,
        isFromMe: Bool = false,
        onOpenImage: @escaping (String) -> Void
    ) {
        self.mediaLabel = mediaLabel
        self.dataUrl = dataUrl
        self.mime = mime
        self.kind = kind
        self.filename = filename
        self.sizeBytes = sizeBytes
        self.maxHeight = maxHeight
        self.cornerRadius = cornerRadius
        self.palette = palette
        self.bordered = bordered
        self.isFromMe = isFromMe
        self.onOpenImage = onOpenImage
    }

    private var normalizedLabel: String {
        mediaLabel.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    public var body: some View {
        if normalizedLabel == "withheld" {
            WithheldMediaPolicyCard(cornerRadius: cornerRadius, palette: palette, isFromMe: isFromMe)
        } else if let url = dataUrl, !url.isEmpty {
            if normalizedLabel == "mature" {
                MatureHoldToViewMediaContainer(cornerRadius: cornerRadius, palette: palette) {
                    MyceliumPostMediaView(
                        dataUrl: url,
                        mime: mime,
                        kind: kind,
                        filename: filename,
                        sizeBytes: sizeBytes,
                        maxHeight: maxHeight,
                        cornerRadius: cornerRadius,
                        palette: palette,
                        bordered: false,
                        isFromMe: isFromMe
                    ) {}
                }
            } else {
                MyceliumPostMediaView(
                    dataUrl: url,
                    mime: mime,
                    kind: kind,
                    filename: filename,
                    sizeBytes: sizeBytes,
                    maxHeight: maxHeight,
                    cornerRadius: cornerRadius,
                    palette: palette,
                    bordered: bordered,
                    isFromMe: isFromMe
                ) { onOpenImage(url) }
            }
        }
    }
}

// MARK: - 5-Rung Negative Trust Shared Models, Menu Items & Sheet/Alert Modifier

public struct MyceliumBlockPromptTarget: Identifiable, Equatable {
    public var id: String { "\(rootId):\(handle)" }
    public let rootId: String
    public let handle: String
    public let displayName: String

    public init(rootId: String, handle: String, displayName: String) {
        self.rootId = rootId
        self.handle = handle
        self.displayName = displayName.isEmpty ? (handle.isEmpty ? "this account" : handle) : displayName
    }
}

public struct MyceliumRemoveFriendPromptTarget: Identifiable, Equatable {
    public var id: String { peerId.isEmpty ? rootId : peerId }
    public let peerId: String
    public let rootId: String
    public let displayName: String

    public init(peerId: String, rootId: String = "", displayName: String) {
        self.peerId = peerId
        self.rootId = rootId
        self.displayName = displayName.isEmpty ? "this friend" : displayName
    }
}

public struct MyceliumReportTarget: Identifiable, Equatable {
    public var id: String { "\(targetKind):\(entityId):\(actorRootId)" }
    public let targetKind: String // "post" | "message" | "account"
    public let entityId: String
    public let actorRootId: String
    public let actorHandle: String
    public let actorDisplayName: String
    public let channelId: String
    public let contextPost: MyceliumFeedPost?

    public init(
        targetKind: String,
        entityId: String,
        actorRootId: String,
        actorHandle: String = "",
        actorDisplayName: String = "",
        channelId: String = "",
        contextPost: MyceliumFeedPost? = nil
    ) {
        self.targetKind = targetKind
        self.entityId = entityId
        self.actorRootId = actorRootId
        self.actorHandle = actorHandle
        self.actorDisplayName = actorDisplayName
        self.channelId = channelId
        self.contextPost = contextPost
    }

    public static func forPost(_ post: MyceliumFeedPost) -> Self {
        Self(
            targetKind: "post",
            entityId: post.canonicalPostId,
            actorRootId: post.rootId.isEmpty ? (post.pseudonymPrincipalId ?? post.peerId) : post.rootId,
            actorHandle: post.handle,
            actorDisplayName: post.resolvedAuthorName,
            channelId: post.groupId ?? "",
            contextPost: post
        )
    }

    public static func forMessage(_ msg: MyceliumChatMessage, fallbackChannelId: String = "") -> Self {
        Self(
            targetKind: "message",
            entityId: msg.id,
            actorRootId: (msg.senderRootId?.isEmpty == false ? msg.senderRootId! : msg.senderPeerId),
            actorHandle: msg.senderHandle,
            actorDisplayName: msg.senderDisplayName,
            channelId: msg.channel.isEmpty ? fallbackChannelId : msg.channel,
            contextPost: nil
        )
    }

    public static func forAccount(
        rootId: String,
        peerId: String = "",
        handle: String = "",
        displayName: String = "",
        channelId: String = ""
    ) -> Self {
        let resolvedRoot = rootId.isEmpty ? peerId : rootId
        return Self(
            targetKind: "account",
            entityId: resolvedRoot,
            actorRootId: resolvedRoot,
            actorHandle: handle,
            actorDisplayName: displayName,
            channelId: channelId,
            contextPost: nil
        )
    }
}

public struct NegativeTrustMenuState: Equatable {
    public var removeFriendTarget: MyceliumRemoveFriendPromptTarget? = nil
    public var blockTarget: MyceliumBlockPromptTarget? = nil
    public var reportTarget: MyceliumReportTarget? = nil
    public var contextNotePost: MyceliumFeedPost? = nil
    public var cooldownAlertMessage: String? = nil

    public init() {}

    public mutating func clearAll() {
        removeFriendTarget = nil
        blockTarget = nil
        reportTarget = nil
        contextNotePost = nil
        cooldownAlertMessage = nil
    }
}

public struct FiveRungMenuItems: View {
    @EnvironmentObject private var store: MyceliumStore

    public let peerId: String
    public let rootId: String
    public let handle: String
    public let displayName: String
    public let reportTarget: MyceliumReportTarget
    @Binding public var menuState: NegativeTrustMenuState

    public init(
        peerId: String,
        rootId: String,
        handle: String,
        displayName: String,
        reportTarget: MyceliumReportTarget,
        menuState: Binding<NegativeTrustMenuState>
    ) {
        self.peerId = peerId
        self.rootId = rootId
        self.handle = handle
        self.displayName = displayName
        self.reportTarget = reportTarget
        self._menuState = menuState
    }

    private var matchedFriend: MyceliumFriend? {
        let cleanPeer = peerId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let cleanRoot = rootId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let cleanHandle = handle.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return store.friends.first { f in
            (!cleanRoot.isEmpty && (f.rootId.lowercased() == cleanRoot || f.id.lowercased() == cleanRoot))
                || (!cleanPeer.isEmpty && (f.id.lowercased() == cleanPeer || (!f.rootId.isEmpty && f.rootId.lowercased() == cleanPeer)))
                || (!cleanHandle.isEmpty && cleanRoot.isEmpty && cleanPeer.isEmpty && f.handle.lowercased() == cleanHandle)
        }
    }

    public var body: some View {
        let resolvedFriend = matchedFriend
        let isFriend = resolvedFriend?.isFriend ?? false
        let isFollowing = resolvedFriend?.isFollowing ?? false
        let resolvedPeerId = !(resolvedFriend?.id.isEmpty ?? true) ? resolvedFriend!.id : (peerId.isEmpty ? rootId : peerId)
        let resolvedRootId = !(resolvedFriend?.rootId.isEmpty ?? true) ? resolvedFriend!.rootId : (rootId.isEmpty ? peerId : rootId)
        let resolvedHandle = !(resolvedFriend?.handle.isEmpty ?? true) ? resolvedFriend!.handle : handle
        let resolvedName = !(resolvedFriend?.displayName.isEmpty ?? true) ? resolvedFriend!.displayName : (displayName.isEmpty ? resolvedHandle : displayName)
        let isMuted = store.isMuted(rootId: resolvedRootId, peerId: resolvedPeerId, handle: resolvedHandle)

        // Rung 1: Follow / Unfollow
        if !resolvedPeerId.isEmpty || !resolvedRootId.isEmpty {
            Button {
                let author = resolvedFriend ?? MyceliumFriend(
                    id: resolvedPeerId,
                    handle: resolvedHandle,
                    displayName: resolvedName,
                    isFollowing: isFollowing,
                    isFriend: false,
                    rootId: resolvedRootId
                )
                Task {
                    if isFriend {
                        if isFollowing { await store.unfollowFriend(peerId: resolvedPeerId) }
                        else { await store.followFriend(peerId: resolvedPeerId) }
                    } else {
                        if isFollowing { await store.unfollowPublicAuthor(author) }
                        else { await store.followPublicAuthor(author) }
                    }
                }
            } label: {
                Label(
                    isFollowing ? "Unfollow" : "Follow",
                    systemImage: isFollowing ? "person.badge.minus" : "person.badge.plus"
                )
            }
        }

        // Rung 2: Mute / Unmute
        if !resolvedHandle.isEmpty || !resolvedRootId.isEmpty || !resolvedPeerId.isEmpty {
            Button {
                store.toggleMute(handle: resolvedHandle, rootId: resolvedRootId, peerId: resolvedPeerId)
            } label: {
                Label(isMuted ? "Unmute" : "Mute", systemImage: isMuted ? "speaker.wave.2" : "speaker.slash")
            }
        }

        // Rung 3: Remove friend (past messages, replies, and shared groups stay visible)
        if isFriend {
            Button(role: .destructive) {
                menuState.removeFriendTarget = MyceliumRemoveFriendPromptTarget(
                    peerId: resolvedPeerId,
                    rootId: resolvedRootId,
                    displayName: resolvedName
                )
            } label: {
                Label("Remove friend", systemImage: "person.fill.xmark")
            }
        }

        Divider()

        // Rung 4: Block (with 48h re-block cooldown after unblocking)
        if !resolvedRootId.isEmpty || !resolvedHandle.isEmpty {
            Button(role: .destructive) {
                menuState.blockTarget = MyceliumBlockPromptTarget(
                    rootId: resolvedRootId,
                    handle: resolvedHandle,
                    displayName: resolvedName
                )
            } label: {
                Label("Block", systemImage: "hand.raised.slash")
            }
        }

        // Rung 5: Report…
        Button(role: .destructive) {
            menuState.reportTarget = reportTarget
        } label: {
            Label("Report…", systemImage: "flag")
        }
    }
}

public struct NegativeTrustSheetsModifier: ViewModifier {
    @EnvironmentObject private var store: MyceliumStore
    @Binding public var state: NegativeTrustMenuState
    @State private var pendingSheetTransitionTask: Task<Void, Never>?

    public init(state: Binding<NegativeTrustMenuState>) {
        self._state = state
    }

    public func body(content: Content) -> some View {
        content
            .onChange(of: store.modalDismissEpoch) { _ in
                pendingSheetTransitionTask?.cancel()
                pendingSheetTransitionTask = nil
                state.clearAll()
            }
            .onDisappear {
                pendingSheetTransitionTask?.cancel()
                pendingSheetTransitionTask = nil
            }
            .alert(
                "Remove \(state.removeFriendTarget?.displayName ?? "friend")?",
                isPresented: Binding(
                    get: { state.removeFriendTarget != nil },
                    set: { if !$0 { state.removeFriendTarget = nil } }
                ),
                presenting: state.removeFriendTarget
            ) { target in
                Button("Cancel", role: .cancel) { state.removeFriendTarget = nil }
                Button("Remove friend", role: .destructive) {
                    state.removeFriendTarget = nil
                    Task { await store.removeFriend(peerId: target.peerId) }
                }
            } message: { _ in
                Text("They will be removed from your friends list. Past messages, replies, and shared groups stay visible.")
            }
            .alert(
                "Block \(state.blockTarget?.displayName ?? "account")?",
                isPresented: Binding(
                    get: { state.blockTarget != nil },
                    set: { if !$0 { state.blockTarget = nil } }
                ),
                presenting: state.blockTarget
            ) { target in
                Button("Cancel", role: .cancel) { state.blockTarget = nil }
                Button("Block", role: .destructive) {
                    let rid = target.rootId
                    let h = target.handle
                    state.blockTarget = nil
                    Task {
                        if let cooldownOrErr = await store.blockAccount(rootId: rid, handle: h) {
                            state.cooldownAlertMessage = cooldownOrErr
                        }
                    }
                }
            } message: { _ in
                Text("You won't see each other's messages, posts, or introductions. If you unblock them later, you'll need to wait 48 hours before blocking them again.")
            }
            .alert(
                "Can't block yet",
                isPresented: Binding(
                    get: { state.cooldownAlertMessage != nil },
                    set: { if !$0 { state.cooldownAlertMessage = nil } }
                ),
                presenting: state.cooldownAlertMessage
            ) { _ in
                Button("OK", role: .cancel) { state.cooldownAlertMessage = nil }
            } message: { msg in
                Text(msg)
            }
            .sheet(item: $state.reportTarget) { target in
                ReportSheet(
                    target: target,
                    onSwitchToContextNote: target.contextPost.map { post in
                        {
                            let capturedEpoch = store.modalDismissEpoch
                            state.reportTarget = nil
                            pendingSheetTransitionTask?.cancel()
                            pendingSheetTransitionTask = Task { @MainActor in
                                try? await Task.sleep(nanoseconds: 180_000_000)
                                guard !Task.isCancelled, store.modalDismissEpoch == capturedEpoch else { return }
                                state.contextNotePost = post
                            }
                        }
                    }
                )
                .environmentObject(store)
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
            }
            .sheet(item: $state.contextNotePost) { post in
                AddContextNoteSheet(post: post)
                    .environmentObject(store)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
    }
}

// MARK: - Community Notes (`Readers added context` + `Proposed context` + `AddContextNoteSheet`)

public struct PostContextNotesSection: View {
    @EnvironmentObject private var store: MyceliumStore
    public let post: MyceliumFeedPost
    public let palette: MyceliumPalette

    @State private var showBridgedRateControls = false
    @State private var isProposedExpanded = false
    @State private var busyNoteIds: Set<String> = []

    public init(post: MyceliumFeedPost, palette: MyceliumPalette) {
        self.post = post
        self.palette = palette
    }

    private var filteredProposedNotes: [MyceliumContextNote] {
        let bridgedId = post.contextNote?.noteId ?? ""
        return post.proposedContextNotes.filter { $0.noteId != bridgedId }
    }

    public var body: some View {
        let proposed = filteredProposedNotes
        if post.contextNote != nil || !proposed.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                if let bridged = post.contextNote {
                    bridgedContextCard(bridged)
                }
                if !proposed.isEmpty {
                    proposedContextCard(proposed)
                }
            }
            .padding(.top, 2)
        }
    }

    private func bridgedContextCard(_ note: MyceliumContextNote) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "info.circle.fill")
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(palette.brandPrimary)
                Text("Readers added context")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(palette.inkPrimary)
                Spacer(minLength: 4)
                if note.canRate {
                    Button {
                        withAnimation(.easeInOut(duration: 0.16)) {
                            showBridgedRateControls.toggle()
                        }
                    } label: {
                        Text(note.myRating != nil ? "Rated" : "Rate note")
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(palette.brandPrimary)
                    }
                    .buttonStyle(.plain)
                }
            }

            Text(note.body)
                .font(.system(size: 13.5))
                .foregroundStyle(palette.inkPrimary)
                .fixedSize(horizontal: false, vertical: true)

            if let safeUrl = validatedSourceUrl(note.sourceUrl) {
                Link(destination: safeUrl) {
                    HStack(spacing: 4) {
                        Image(systemName: "link")
                            .font(.system(size: 11.5, weight: .semibold))
                        Text(note.sourceUrl)
                            .font(.system(size: 12, weight: .medium))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .foregroundStyle(palette.brandPrimary)
                }
            }

            if showBridgedRateControls && note.canRate {
                noteRatingRow(note)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.brandPrimary.opacity(0.32), lineWidth: 1))
    }

    private func proposedContextCard(_ notes: [MyceliumContextNote]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    isProposedExpanded.toggle()
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "text.bubble")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(palette.inkSecondary)
                    Text("Proposed context (\(notes.count))")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(palette.inkSecondary)
                    Text("· Rate helpfulness")
                        .font(.system(size: 12))
                        .foregroundStyle(palette.inkTertiary)
                    Spacer(minLength: 4)
                    Image(systemName: isProposedExpanded ? "chevron.up" : "chevron.down")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(palette.inkTertiary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isProposedExpanded {
                ForEach(Array(notes.enumerated()), id: \.element.id) { index, note in
                    if index > 0 {
                        Rectangle().fill(palette.hairline).frame(height: 1)
                    }
                    VStack(alignment: .leading, spacing: 7) {
                        Text(note.body)
                            .font(.system(size: 13.5))
                            .foregroundStyle(palette.inkPrimary)
                            .fixedSize(horizontal: false, vertical: true)
                        if let safeUrl = validatedSourceUrl(note.sourceUrl) {
                            Link(destination: safeUrl) {
                                HStack(spacing: 4) {
                                    Image(systemName: "link")
                                        .font(.system(size: 11, weight: .semibold))
                                    Text(note.sourceUrl)
                                        .font(.system(size: 12, weight: .medium))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                                .foregroundStyle(palette.brandPrimary)
                            }
                        }
                        if note.canRate {
                            noteRatingRow(note)
                        }
                    }
                    .padding(.top, 4)
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
    }

    private func noteRatingRow(_ note: MyceliumContextNote) -> some View {
        let isBusy = busyNoteIds.contains(note.noteId)
        let choices: [(key: String, label: String)] = [
            ("helpful", "Helpful"),
            ("somewhat", "Somewhat"),
            ("not_helpful", "Not helpful"),
        ]
        return HStack(spacing: 6) {
            ForEach(choices, id: \.key) { item in
                let isSelected = note.myRating == item.key
                Button {
                    guard !isBusy else { return }
                    busyNoteIds.insert(note.noteId)
                    Task {
                        _ = await store.rateContextNote(
                            noteId: note.noteId,
                            postId: post.canonicalPostId,
                            rating: item.key
                        )
                        busyNoteIds.remove(note.noteId)
                    }
                } label: {
                    Text(item.label)
                        .font(.system(size: 12, weight: isSelected ? .bold : .semibold))
                        .foregroundStyle(isSelected ? Color.white : palette.inkPrimary)
                        .padding(.horizontal, 10)
                        .frame(minHeight: 30)
                        .background(Capsule().fill(isSelected ? palette.brandPrimary : palette.canvas))
                        .overlay(Capsule().stroke(isSelected ? palette.brandPrimary : palette.hairline, lineWidth: 1))
                }
                .buttonStyle(.plain)
                .disabled(isBusy)
            }
            Spacer(minLength: 0)
        }
    }

    private func validatedSourceUrl(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              (trimmed.lowercased().hasPrefix("https://") || trimmed.lowercased().hasPrefix("http://")),
              let url = URL(string: trimmed) else {
            return nil
        }
        return url
    }
}

public struct AddContextNoteSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    public let post: MyceliumFeedPost

    @State private var noteBody = ""
    @State private var sourceUrl = ""
    @State private var isSubmitting = false
    @State private var errorMessage: String?

    public init(post: MyceliumFeedPost) {
        self.post = post
    }

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var trimmedBody: String { noteBody.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var canSubmit: Bool { !trimmedBody.isEmpty && trimmedBody.count <= 500 && !isSubmitting }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(post.resolvedAuthorName)
                            .font(.system(size: 13.5, weight: .bold))
                            .foregroundStyle(palette.inkPrimary)
                        Text(post.body.isEmpty ? "Post with media" : post.body)
                            .font(.system(size: 13.5))
                            .foregroundStyle(palette.inkSecondary)
                            .lineLimit(3)
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))

                    Text("Add neutral, factual context to help readers evaluate a claim. Notes appear on the post only when readers across different viewpoints rate them helpful.")
                        .font(.system(size: 13.5))
                        .foregroundStyle(palette.inkSecondary)

                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Context note")
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundStyle(palette.inkPrimary)
                            Spacer()
                            Text("\(trimmedBody.count)/500")
                                .font(.system(size: 12, weight: .medium))
                                .monospacedDigit()
                                .foregroundStyle(trimmedBody.count > 500 ? palette.likeRose : palette.inkTertiary)
                        }
                        TextField("Write concise, factual context...", text: $noteBody, axis: .vertical)
                            .lineLimit(4...9)
                            .textFieldStyle(.plain)
                            .padding(12)
                            .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                            .foregroundStyle(palette.inkPrimary)
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Source link (optional)")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(palette.inkPrimary)
                        TextField("https://example.org/source", text: $sourceUrl)
                            .textFieldStyle(.plain)
                            #if os(iOS)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled(true)
                            .padding(12)
                            .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                            .foregroundStyle(palette.inkPrimary)
                    }

                    if let errorMessage {
                        Text(errorMessage)
                            .font(.system(size: 13))
                            .foregroundStyle(palette.likeRose)
                    }
                }
                .padding(20)
            }
            .background(palette.elevated)
            .navigationTitle("Add context note")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(isSubmitting ? "Submitting..." : "Submit") {
                        submitNote()
                    }
                    .disabled(!canSubmit)
                }
            }
        }
    }

    private func submitNote() {
        let cleanUrl = sourceUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanUrl.isEmpty && !cleanUrl.lowercased().hasPrefix("https://") && !cleanUrl.lowercased().hasPrefix("http://") {
            errorMessage = "Source link should start with https:// or http://"
            return
        }
        errorMessage = nil
        isSubmitting = true
        let targetPostId = post.canonicalPostId
        let bodyText = trimmedBody
        Task {
            let err = await store.addContextNote(postId: targetPostId, body: bodyText, sourceUrl: cleanUrl)
            isSubmitting = false
            if let err {
                errorMessage = err
            } else {
                dismiss()
            }
        }
    }
}

// MARK: - Blocked Accounts Sheet (Unblock + 48h Re-block Cooldown Display)

public struct BlockedAccountsSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    @State private var busyRootIds: Set<String> = []
    @State private var cooldownError: String?

    public init() {}

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    private var displayAccounts: [MyceliumBlockedAccount] {
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        var list = store.blockedAccounts.filter { $0.isBlocked || $0.reblockAvailableAtMs > nowMs }
        let knownRoots = Set(list.map { $0.rootId.lowercased() }.filter { !$0.isEmpty })
        for rid in store.blockedRootIds.sorted() where !knownRoots.contains(rid) {
            list.append(MyceliumBlockedAccount(
                rootId: rid,
                shortTag: String(rid.prefix(4)),
                displayName: "#\(rid.prefix(8))",
                isBlocked: true
            ))
        }
        return list.sorted { lhs, rhs in
            if lhs.isBlocked != rhs.isBlocked { return lhs.isBlocked && !rhs.isBlocked }
            return lhs.blockedAtMs > rhs.blockedAtMs
        }
    }

    public var body: some View {
        let entries = displayAccounts
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        NavigationStack {
            Group {
                if entries.isEmpty {
                    VStack(spacing: 10) {
                        Image(systemName: "hand.raised.slash")
                            .font(.system(size: 32))
                            .foregroundStyle(palette.inkTertiary)
                        Text("No blocked accounts")
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(palette.inkPrimary)
                        Text("Blocked accounts cannot message you, see your future posts, or send introductions. After unblocking someone, there is a 48-hour cooldown before you can block them again.")
                            .font(.system(size: 14))
                            .foregroundStyle(palette.inkSecondary)
                            .multilineTextAlignment(.center)
                    }
                    .padding(24)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(palette.elevated)
                } else {
                    List {
                        Section {
                            ForEach(entries) { acct in
                                blockedAccountRow(acct, nowMs: nowMs)
                            }
                        } footer: {
                            Text("Unblocking an account starts a 48-hour cooldown before you can block that account again.")
                                .font(.system(size: 12.5))
                                .foregroundStyle(palette.inkSecondary)
                        }
                    }
                }
            }
            .navigationTitle("Blocked Accounts")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .alert(
                "48-hour cooldown active",
                isPresented: Binding(
                    get: { cooldownError != nil },
                    set: { if !$0 { cooldownError = nil } }
                ),
                presenting: cooldownError
            ) { _ in
                Button("OK", role: .cancel) { cooldownError = nil }
            } message: { msg in
                Text(msg)
            }
        }
    }

    private func blockedAccountRow(_ acct: MyceliumBlockedAccount, nowMs: UInt64) -> some View {
        let isBusy = busyRootIds.contains(acct.rootId)
        let title = !acct.displayName.isEmpty ? acct.displayName : (!acct.handle.isEmpty ? acct.handle : "#\(acct.rootId.prefix(8))")
        let cooldownText = acct.formattedCooldownLabel(nowMs: nowMs)
        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(palette.inkPrimary)
                if !acct.handle.isEmpty {
                    MyceliumHandleText(handle: acct.handle, shortTag: acct.shortTag.isEmpty ? String(acct.rootId.prefix(4)) : acct.shortTag)
                        .font(.system(size: 13))
                }
                if !acct.isBlocked, let cooldownText {
                    Text("Unblocked · \(cooldownText)")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(palette.inkSecondary)
                }
            }
            Spacer()
            if acct.isBlocked {
                Button(isBusy ? "Unblocking..." : "Unblock") {
                    guard !isBusy, !acct.rootId.isEmpty else { return }
                    busyRootIds.insert(acct.rootId)
                    Task {
                        _ = await store.unblockAccount(rootId: acct.rootId)
                        busyRootIds.remove(acct.rootId)
                    }
                }
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(palette.brandPrimary)
                .disabled(isBusy)
            } else {
                Button("Re-block") {
                    guard !isBusy else { return }
                    if let cooldownText {
                        cooldownError = "You recently unblocked \(title). \(cooldownText.prefix(1).uppercased() + cooldownText.dropFirst())."
                        return
                    }
                    busyRootIds.insert(acct.rootId)
                    Task {
                        if let err = await store.blockAccount(rootId: acct.rootId, handle: acct.handle) {
                            cooldownError = err
                        }
                        busyRootIds.remove(acct.rootId)
                    }
                }
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(cooldownText != nil ? palette.inkTertiary : palette.likeRose)
                .disabled(isBusy)
            }
        }
        .padding(.vertical, 4)
    }
}

// MARK: - 4-Track Report Sheet & Calm Private 988 Crisis Support Card

private struct ReportCategorySpec: Identifiable {
    var id: String { key }
    let key: String
    let title: String
    let subtitle: String
    let icon: String
    let isCompassionateSupport: Bool
}

private struct ReportTrackSpec: Identifiable {
    let id: String
    let title: String
    let categories: [ReportCategorySpec]
}

public struct ReportSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.openURL) private var openURL

    public let target: MyceliumReportTarget
    public var onSwitchToContextNote: (() -> Void)? = nil

    @State private var selectedCategoryKey: String?
    @State private var isSubmitting = false
    @State private var errorMessage: String?
    @State private var showCrisisSupportCard = false

    public init(target: MyceliumReportTarget, onSwitchToContextNote: (() -> Void)? = nil) {
        self.target = target
        self.onSwitchToContextNote = onSwitchToContextNote
    }

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    private static let tracks: [ReportTrackSpec] = [
        ReportTrackSpec(
            id: "severe_safety",
            title: "Severe Safety & Extreme Violence",
            categories: [
                ReportCategorySpec(
                    key: "child_safety",
                    title: "Child safety or exploitation",
                    subtitle: "Immediate account block and safety report",
                    icon: "exclamationmark.shield.fill",
                    isCompassionateSupport: false
                ),
                ReportCategorySpec(
                    key: "terrorism_gore",
                    title: "Terrorism or extreme graphic violence",
                    subtitle: "Immediate block and media protection",
                    icon: "exclamationmark.octagon.fill",
                    isCompassionateSupport: false
                ),
            ]
        ),
        ReportTrackSpec(
            id: "privacy_crisis",
            title: "Privacy & Personal Crisis",
            categories: [
                ReportCategorySpec(
                    key: "ncii",
                    title: "Private or non-consensual intimate media",
                    subtitle: "Immediate block and media removal",
                    icon: "lock.slash.fill",
                    isCompassionateSupport: false
                ),
                ReportCategorySpec(
                    key: "doxxing",
                    title: "Sharing private personal information",
                    subtitle: "Home addresses, phone numbers, or sensitive IDs",
                    icon: "person.text.rectangle",
                    isCompassionateSupport: false
                ),
                ReportCategorySpec(
                    key: "self_harm",
                    title: "Suicide or self-harm concern",
                    subtitle: "View private crisis support resources — non-punitive",
                    icon: "heart.text.square.fill",
                    isCompassionateSupport: true
                ),
            ]
        ),
        ReportTrackSpec(
            id: "labeling_spam",
            title: "Media Labeling & Spam",
            categories: [
                ReportCategorySpec(
                    key: "explicit_media",
                    title: "Unlabeled adult or sensitive media",
                    subtitle: "Adds a hold-to-view blur cover",
                    icon: "eye.slash.fill",
                    isCompassionateSupport: false
                ),
                ReportCategorySpec(
                    key: "spam",
                    title: "Spam or repetitive flooding",
                    subtitle: "Bulk unsolicited messages or links",
                    icon: "tray.full.fill",
                    isCompassionateSupport: false
                ),
            ]
        ),
        ReportTrackSpec(
            id: "community_conduct",
            title: "Community Conduct Review",
            categories: [
                ReportCategorySpec(
                    key: "scam_fraud",
                    title: "Scam or financial fraud",
                    subtitle: "Deceptive links, phishing, or financial scams",
                    icon: "creditcard.trianglebadge.exclamationmark",
                    isCompassionateSupport: false
                ),
                ReportCategorySpec(
                    key: "impersonation",
                    title: "Impersonating someone else",
                    subtitle: "Pretending to be another person or group",
                    icon: "person.crop.circle.badge.questionmark",
                    isCompassionateSupport: false
                ),
                ReportCategorySpec(
                    key: "not_a_human",
                    title: "Automated bot account",
                    subtitle: "Inauthentic automated activity",
                    icon: "gearshape.2.fill",
                    isCompassionateSupport: false
                ),
                ReportCategorySpec(
                    key: "harassment_hate",
                    title: "Harassment, abuse, or hateful threats",
                    subtitle: "Targeted abuse or violent threats",
                    icon: "bubble.left.and.exclamationmark.bubble.right.fill",
                    isCompassionateSupport: false
                ),
                ReportCategorySpec(
                    key: "illegal_behavior",
                    title: "Illegal goods or dangerous activities",
                    subtitle: "Coordinating unlawful harm or prohibited sales",
                    icon: "hand.raised.fill",
                    isCompassionateSupport: false
                ),
                ReportCategorySpec(
                    key: "self_harm_encouragement",
                    title: "Encouraging self-harm",
                    subtitle: "Urging or instructing someone to hurt themselves",
                    icon: "exclamationmark.bubble.fill",
                    isCompassionateSupport: false
                ),
            ]
        ),
    ]

    private var sheetTitle: String {
        if showCrisisSupportCard { return "Crisis Support" }
        switch target.targetKind {
        case "post": return "Report Post"
        case "message": return "Report Message"
        default: return "Report Account"
        }
    }

    public var body: some View {
        NavigationStack {
            Group {
                if showCrisisSupportCard {
                    crisisSupport988Content
                } else {
                    reportCategoryPickerContent
                }
            }
            .background(palette.elevated)
            .navigationTitle(sheetTitle)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(showCrisisSupportCard ? "Done" : "Cancel") { dismiss() }
                }
                if !showCrisisSupportCard {
                    ToolbarItem(placement: .confirmationAction) {
                        Button(isSubmitting ? "Sending..." : "Submit") {
                            submitSelectedCategory()
                        }
                        .disabled(selectedCategoryKey == nil || isSubmitting)
                    }
                }
            }
        }
    }

    private var reportCategoryPickerContent: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                if let onSwitchToContextNote {
                    Button(action: onSwitchToContextNote) {
                        HStack(alignment: .top, spacing: 12) {
                            Circle()
                                .fill(palette.brandTint)
                                .frame(width: 38, height: 38)
                                .overlay(
                                    Image(systemName: "text.badge.plus")
                                        .font(.system(size: 16, weight: .semibold))
                                        .foregroundStyle(palette.brandPrimary)
                                )
                            VStack(alignment: .leading, spacing: 3) {
                                Text("Disagree with a claim? Add a context note")
                                    .font(.system(size: 14.5, weight: .bold))
                                    .foregroundStyle(palette.brandPrimary)
                                Text("Factual disagreements aren't rule violations. Attach source-linked context that readers can rate.")
                                    .font(.system(size: 13))
                                    .foregroundStyle(palette.inkSecondary)
                                    .multilineTextAlignment(.leading)
                            }
                            Spacer(minLength: 4)
                            Image(systemName: "chevron.right")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(palette.brandPrimary)
                                .padding(.top, 4)
                        }
                        .padding(14)
                        .background(RoundedRectangle(cornerRadius: 16).fill(palette.brandTint.opacity(0.45)))
                        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.brandPrimary.opacity(0.35), lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                }

                if let errorMessage {
                    Text(errorMessage)
                        .font(.system(size: 13.5, weight: .medium))
                        .foregroundStyle(palette.likeRose)
                        .padding(.horizontal, 4)
                }

                ForEach(Self.tracks) { track in
                    VStack(alignment: .leading, spacing: 8) {
                        Text(track.title)
                            .font(.system(size: 13, weight: .bold))
                            .foregroundStyle(palette.inkSecondary)
                            .padding(.horizontal, 4)

                        VStack(spacing: 0) {
                            ForEach(Array(track.categories.enumerated()), id: \.element.id) { idx, cat in
                                if idx > 0 {
                                    Rectangle().fill(palette.hairline).frame(height: 1)
                                }
                                categoryRow(cat)
                            }
                        }
                        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                    }
                }
            }
            .padding(20)
        }
    }

    private func categoryRow(_ cat: ReportCategorySpec) -> some View {
        let isSelected = selectedCategoryKey == cat.key
        let accent = cat.isCompassionateSupport ? palette.repostEmerald : palette.brandPrimary
        return Button {
            selectedCategoryKey = cat.key
            errorMessage = nil
        } label: {
            HStack(spacing: 12) {
                Image(systemName: cat.icon)
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(isSelected ? accent : palette.inkSecondary)
                    .frame(width: 26)
                VStack(alignment: .leading, spacing: 2) {
                    Text(cat.title)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(palette.inkPrimary)
                    Text(cat.subtitle)
                        .font(.system(size: 12.5))
                        .foregroundStyle(palette.inkSecondary)
                }
                Spacer(minLength: 6)
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 20))
                    .foregroundStyle(isSelected ? accent : palette.inkTertiary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var crisisSupport988Content: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 12) {
                    Circle()
                        .fill(palette.repostEmerald.opacity(0.16))
                        .frame(width: 48, height: 48)
                        .overlay(
                            Image(systemName: "heart.fill")
                                .font(.system(size: 22))
                                .foregroundStyle(palette.repostEmerald)
                        )
                    VStack(alignment: .leading, spacing: 3) {
                        Text("You are not alone")
                            .font(.system(size: 19, weight: .bold))
                            .foregroundStyle(palette.inkPrimary)
                        Text("Free, confidential support is available 24/7.")
                            .font(.system(size: 14))
                            .foregroundStyle(palette.inkSecondary)
                    }
                }

                Text("If you or someone you care about is going through a difficult time or having thoughts of self-harm, caring people are ready to listen right now. Sharing this concern is private and carries no account penalty.")
                    .font(.system(size: 15))
                    .foregroundStyle(palette.inkPrimary)
                    .lineSpacing(3)

                Button {
                    if let telUrl = URL(string: "tel://988") {
                        openURL(telUrl)
                    }
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: "phone.fill")
                            .font(.system(size: 17, weight: .semibold))
                        Text("Call 988 — Suicide & Crisis Lifeline")
                            .font(.system(size: 15.5, weight: .bold))
                    }
                    .foregroundStyle(Color.white)
                    .frame(maxWidth: .infinity, minHeight: 48)
                    .background(Capsule().fill(palette.brandPrimary))
                }
                .buttonStyle(.plain)

                VStack(alignment: .leading, spacing: 6) {
                    Text("More ways to reach 988")
                        .font(.system(size: 14, weight: .bold))
                        .foregroundStyle(palette.inkPrimary)
                    Text("• Call or text 988 in the United States and Canada anytime, day or night.\n• Outside the US and Canada, please reach out to your local crisis support line or emergency services.")
                        .font(.system(size: 13.5))
                        .foregroundStyle(palette.inkSecondary)
                        .lineSpacing(2)
                }
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))

                Button {
                    dismiss()
                } label: {
                    Text("Close")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(palette.inkPrimary)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .background(Capsule().stroke(palette.hairline, lineWidth: 1))
                }
                .buttonStyle(.plain)
            }
            .padding(22)
        }
    }

    private func submitSelectedCategory() {
        guard let categoryKey = selectedCategoryKey, !isSubmitting else { return }
        isSubmitting = true
        errorMessage = nil
        Task {
            let outcome = await store.submitContentReport(
                targetKind: target.targetKind,
                entityId: target.entityId,
                actorRootId: target.actorRootId,
                channelId: target.channelId,
                category: categoryKey
            )
            isSubmitting = false
            if outcome.crisisSupport {
                withAnimation(.easeInOut(duration: 0.2)) {
                    showCrisisSupportCard = true
                }
                return
            }
            if outcome.ok {
                dismiss()
            } else {
                errorMessage = outcome.errorMessage ?? "Couldn't submit report. Please try again."
            }
        }
    }
}

// MARK: - Two-Phase Blind Community Review Sheet

public struct CommunityReviewSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    @State private var isLoading = true
    @State private var unlockedPhase2Summaries: [String: MyceliumTribunalPriorSummary] = [:]
    @State private var minDurationByCase: [String: Int] = [:]
    @State private var maxDurationByCase: [String: Int] = [:]
    @State private var permanentByCase: [String: Bool] = [:]
    @State private var reachTierByCase: [String: Int] = [:]
    @State private var busyCaseIds: Set<String> = []
    @State private var caseErrorByCase: [String: String] = [:]

    public init() {}

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    private static let durationPresets: [(hours: Int, label: String)] = [
        (24, "1d"),
        (72, "3d"),
        (168, "7d"),
        (720, "30d"),
        (2160, "90d"),
        (8760, "1y"),
    ]

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    accountNoticesSection
                    pendingReviewsSection
                }
                .padding(20)
            }
            .background(palette.elevated)
            .navigationTitle("Community Review")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task {
                            isLoading = true
                            _ = await store.loadTribunalInbox()
                            isLoading = false
                        }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .accessibilityLabel("Refresh reviews")
                }
            }
            .task {
                isLoading = true
                _ = await store.loadTribunalInbox()
                pruneStalePhase2Overrides(against: store.tribunalInbox.pendingReviews)
                isLoading = false
            }
            .onChange(of: store.tribunalInbox.pendingReviews) { reviews in
                pruneStalePhase2Overrides(against: reviews)
            }
        }
    }

    private func pruneStalePhase2Overrides(against reviews: [MyceliumTribunalCase]) {
        let activeCaseIds = Set(reviews.map(\.caseId))
        unlockedPhase2Summaries = unlockedPhase2Summaries.filter { activeCaseIds.contains($0.key) }
    }

    // MARK: Section 1 — Notices About Your Account (Strictly 0 Reply Prose Input)

    private var accountNoticesSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Notices about your account")
                .font(.system(size: 16, weight: .bold))
                .foregroundStyle(palette.inkPrimary)

            if store.myReachRestrictionTier > 0 {
                activeRestrictionBanner(
                    tier: store.myReachRestrictionTier,
                    expiresAtMs: store.myRestrictionExpiresAtMs
                )
            }

            if store.tribunalInbox.accountNotices.isEmpty && store.myReachRestrictionTier == 0 {
                HStack(spacing: 10) {
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: 18))
                        .foregroundStyle(palette.repostEmerald)
                    Text("No active notices about your account.")
                        .font(.system(size: 14))
                        .foregroundStyle(palette.inkSecondary)
                    Spacer()
                }
                .padding(14)
                .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
            } else {
                ForEach(store.tribunalInbox.accountNotices) { notice in
                    accountNoticeCard(notice)
                }
            }
        }
    }

    private func activeRestrictionBanner(tier: Int, expiresAtMs: UInt64) -> some View {
        let tierTitle: String = {
            switch tier {
            case 1: return "Public & Local reach paused"
            case 2: return "Network reach & invitations limited"
            default: return "Network access restricted"
            }
        }()
        let expiryNote: String = {
            guard expiresAtMs > 0 else { return "Active following a community review." }
            let date = Date(timeIntervalSince1970: TimeInterval(expiresAtMs) / 1000.0)
            let fmt = DateFormatter()
            fmt.dateStyle = .medium
            fmt.timeStyle = .short
            return "Active until \(fmt.string(from: date))."
        }()

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.shield.fill")
                    .foregroundStyle(palette.likeRose)
                Text(tierTitle)
                    .font(.system(size: 15, weight: .bold))
                    .foregroundStyle(palette.inkPrimary)
            }
            Text(expiryNote)
                .font(.system(size: 13.5))
                .foregroundStyle(palette.inkSecondary)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.likeRose.opacity(0.35), lineWidth: 1))
    }

    private func accountNoticeCard(_ notice: MyceliumAccountReviewNotice) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("Case #\(String(notice.caseId.prefix(8)))")
                    .font(.system(size: 14, weight: .bold, design: .monospaced))
                    .foregroundStyle(palette.inkPrimary)
                Spacer()
                Text(humanizeCategoryKey(notice.status))
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(palette.brandPrimary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Capsule().fill(palette.brandTint))
            }

            if !notice.categories.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(notice.categories, id: \.self) { cat in
                            Text(humanizeCategoryKey(cat))
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(palette.inkSecondary)
                                .padding(.horizontal, 9)
                                .padding(.vertical, 4)
                                .background(Capsule().fill(palette.canvas))
                                .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
                        }
                    }
                }
            }

            if !notice.summary.isEmpty {
                Text(notice.summary)
                    .font(.system(size: 13.5))
                    .foregroundStyle(palette.inkPrimary)
            }

            if !notice.transcript.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(notice.transcript) { entry in
                        anonymizedTranscriptRow(entry)
                    }
                }
            } else if notice.withheldCount > 0 {
                WithheldMediaPolicyCard(cornerRadius: 10, palette: palette)
            }

            Text("Reviews are decided strictly from signed conversation records. Written statements cannot be submitted.")
                .font(.system(size: 12))
                .foregroundStyle(palette.inkTertiary)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }

    // MARK: Section 2 — Pending Reviews (Two-Phase Blind Fact-Finding -> Sentencing)

    private var pendingReviewsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Pending reviews")
                    .font(.system(size: 16, weight: .bold))
                    .foregroundStyle(palette.inkPrimary)
                if !store.tribunalInbox.pendingReviews.isEmpty {
                    Text("\(store.tribunalInbox.pendingReviews.count)")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(Color.white)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(palette.brandPrimary))
                }
                Spacer()
            }

            HStack(spacing: 12) {
                Text("Help review community reports")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(palette.inkPrimary)
                Spacer()
                Toggle("", isOn: Binding(
                    get: { store.reviewOptedIn },
                    set: { next in Task { _ = await store.setReviewOptIn(enabled: next) } }
                ))
                .labelsHidden()
                .tint(palette.brandPrimary)
            }
            .padding(14)
            .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))

            if isLoading && store.tribunalInbox.pendingReviews.isEmpty {
                HStack(spacing: 10) {
                    ProgressView()
                    Text("Checking review inbox...")
                        .font(.system(size: 14))
                        .foregroundStyle(palette.inkSecondary)
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
            } else if store.tribunalInbox.pendingReviews.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "tray")
                        .font(.system(size: 26))
                        .foregroundStyle(palette.inkTertiary)
                    Text(store.reviewOptedIn ? "No pending reviews right now." : "Community review is off in Settings.")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(palette.inkSecondary)
                        .multilineTextAlignment(.center)
                }
                .padding(22)
                .frame(maxWidth: .infinity)
                .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
            } else {
                ForEach(store.tribunalInbox.pendingReviews) { reviewCase in
                    tribunalCaseCard(reviewCase)
                }
            }
        }
    }

    private func effectiveCasePhase(for reviewCase: MyceliumTribunalCase) -> TribunalCasePhase {
        switch reviewCase.casePhase {
        case .submitted:
            return .submitted
        case .sentencing(let summary):
            return .sentencing(priorSummary: unlockedPhase2Summaries[reviewCase.caseId] ?? summary)
        case .blindFactFinding:
            if let localUnlocked = unlockedPhase2Summaries[reviewCase.caseId] {
                return .sentencing(priorSummary: localUnlocked)
            }
            return .blindFactFinding
        }
    }

    private func resolvedPriorSummary(for reviewCase: MyceliumTribunalCase) -> MyceliumTribunalPriorSummary {
        switch effectiveCasePhase(for: reviewCase) {
        case .sentencing(let summary):
            return summary ?? MyceliumTribunalPriorSummary(priorCount: 0, summaryText: "No prior violations on record.")
        case .blindFactFinding, .submitted:
            return MyceliumTribunalPriorSummary(priorCount: 0, summaryText: "No prior violations on record.")
        }
    }

    private func tribunalCaseCard(_ reviewCase: MyceliumTribunalCase) -> some View {
        let currentPhase = effectiveCasePhase(for: reviewCase)
        let phase2Unlocked: Bool = {
            switch currentPhase {
            case .blindFactFinding: return false
            case .sentencing, .submitted: return true
            }
        }()
        let isBusy = busyCaseIds.contains(reviewCase.caseId)
        let errText = caseErrorByCase[reviewCase.caseId]

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Text("Review #\(String(reviewCase.caseId.prefix(8)))")
                    .font(.system(size: 14.5, weight: .bold, design: .monospaced))
                    .foregroundStyle(palette.inkPrimary)
                Text(humanizeCategoryKey(reviewCase.primaryCategory))
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(palette.brandPrimary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Capsule().fill(palette.brandTint))
                Spacer()
                Text(phase2Unlocked ? "Step 2 of 2" : "Step 1 of 2")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(palette.inkSecondary)
            }

            if reviewCase.transcript.isEmpty {
                WithheldMediaPolicyCard(cornerRadius: 12, palette: palette)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Anonymized conversation context")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(palette.inkSecondary)
                    ForEach(reviewCase.transcript) { entry in
                        anonymizedTranscriptRow(entry)
                    }
                }
            }

            if let errText, !errText.isEmpty {
                Text(errText)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(palette.likeRose)
            }

            Rectangle().fill(palette.hairline).frame(height: 1)

            if !phase2Unlocked {
                phase1BlindFactGate(reviewCase, isBusy: isBusy)
            } else {
                phase2SentencingPanel(reviewCase, isBusy: isBusy)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 18).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 18).stroke(palette.hairline, lineWidth: 1))
    }

    private func anonymizedTranscriptRow(_ item: MyceliumTribunalTranscriptItem) -> some View {
        let speaker = item.speakerLabel.isEmpty ? (item.isRespondent ? "Respondent" : "Participant A") : item.speakerLabel
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text(speaker)
                    .font(.system(size: 12.5, weight: .bold))
                    .foregroundStyle(item.isRespondent ? palette.likeRose : palette.brandPrimary)
                if item.isTarget {
                    Text("Reported item")
                        .font(.system(size: 10.5, weight: .bold))
                        .foregroundStyle(Color.white)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(Capsule().fill(palette.likeRose))
                }
                Spacer(minLength: 4)
                if !item.timestampLabel.isEmpty {
                    Text(item.timestampLabel)
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.inkTertiary)
                }
            }

            if !item.body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Text(item.body)
                    .font(.system(size: 14))
                    .foregroundStyle(palette.inkPrimary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if item.isWithheld || item.mediaLabel == "withheld" {
                WithheldMediaPolicyCard(cornerRadius: 10, palette: palette)
            } else if let mediaUrl = item.mediaDataUrl, !mediaUrl.isEmpty {
                MyceliumLabeledMediaView(
                    mediaLabel: item.mediaLabel,
                    dataUrl: mediaUrl,
                    mime: item.mediaMime,
                    kind: item.mediaKind,
                    filename: item.mediaFilename,
                    maxHeight: 180,
                    cornerRadius: 10,
                    palette: palette,
                    bordered: true
                ) { _ in }
            }
        }
        .padding(11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(palette.canvas))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(item.isTarget ? palette.likeRose.opacity(0.45) : palette.hairline, lineWidth: 1)
        )
    }

    private func phase1BlindFactGate(_ reviewCase: MyceliumTribunalCase, isBusy: Bool) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Did the Respondent break community safety rules in this conversation?")
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(palette.inkPrimary)
            Text("Lock your decision on these messages first. Past violation history remains hidden until a violation is locked.")
                .font(.system(size: 12.5))
                .foregroundStyle(palette.inkSecondary)

            HStack(spacing: 8) {
                Button {
                    submitPhase1(caseId: reviewCase.caseId, choice: "indict")
                } label: {
                    Text("Violation")
                        .font(.system(size: 13.5, weight: .bold))
                        .foregroundStyle(Color.white)
                        .frame(maxWidth: .infinity, minHeight: 40)
                        .background(Capsule().fill(palette.likeRose))
                }
                .buttonStyle(.plain)
                .disabled(isBusy)

                Button {
                    submitPhase1(caseId: reviewCase.caseId, choice: "exonerate")
                } label: {
                    Text("No violation")
                        .font(.system(size: 13.5, weight: .bold))
                        .foregroundStyle(Color.white)
                        .frame(maxWidth: .infinity, minHeight: 40)
                        .background(Capsule().fill(palette.repostEmerald))
                }
                .buttonStyle(.plain)
                .disabled(isBusy)

                Button {
                    submitPhase1(caseId: reviewCase.caseId, choice: "abstain")
                } label: {
                    Text("Skip")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(palette.inkPrimary)
                        .padding(.horizontal, 16)
                        .frame(minHeight: 40)
                        .background(Capsule().fill(palette.canvas))
                        .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
                }
                .buttonStyle(.plain)
                .disabled(isBusy)
            }
        }
    }

    private func phase2SentencingPanel(_ reviewCase: MyceliumTribunalCase, isBusy: Bool) -> some View {
        let caseId = reviewCase.caseId
        let prior = resolvedPriorSummary(for: reviewCase)
        let minH = minDurationByCase[caseId] ?? 24
        let maxH = maxDurationByCase[caseId] ?? 168
        let isPerm = permanentByCase[caseId] ?? false
        let selectedTier = reachTierByCase[caseId] ?? 1

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 6) {
                Image(systemName: "lock.fill")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(palette.likeRose)
                Text("Violation decision locked · Choose restriction range & reach tier")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(palette.likeRose)
            }

            // Unlocked Prior Summary Card
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("Prior violation history")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundStyle(palette.inkPrimary)
                    Spacer()
                    Text(prior.priorCount == 0 ? "0 prior" : (prior.priorCount == 1 ? "1 prior violation" : "\(prior.priorCount) prior violations"))
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(prior.priorCount > 0 ? palette.likeRose : palette.repostEmerald)
                }
                if !prior.summaryText.isEmpty {
                    Text(prior.summaryText)
                        .font(.system(size: 13))
                        .foregroundStyle(palette.inkSecondary)
                } else if prior.priorCount == 0 {
                    Text("No prior violations on record.")
                        .font(.system(size: 13))
                        .foregroundStyle(palette.inkSecondary)
                }
                if !prior.categories.isEmpty {
                    Text("Past categories: \(prior.categories.map(humanizeCategoryKey).joined(separator: ", "))")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(palette.inkSecondary)
                }
                ForEach(prior.records) { rec in
                    HStack(spacing: 6) {
                        Text("•")
                            .foregroundStyle(palette.inkTertiary)
                        Text([humanizeCategoryKey(rec.category), rec.excerpt].filter { !$0.isEmpty }.joined(separator: ": "))
                            .font(.system(size: 12.5))
                            .foregroundStyle(palette.inkPrimary)
                            .lineLimit(2)
                    }
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 12).fill(palette.canvas))
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))

            // Acceptable Minimum Duration Chips
            VStack(alignment: .leading, spacing: 6) {
                Text("Minimum acceptable duration")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(palette.inkPrimary)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(Self.durationPresets, id: \.hours) { preset in
                            let selected = (minH == preset.hours)
                            Button {
                                guard !isBusy else { return }
                                minDurationByCase[caseId] = preset.hours
                                if !isPerm && (maxDurationByCase[caseId] ?? 168) < preset.hours {
                                    maxDurationByCase[caseId] = preset.hours
                                }
                            } label: {
                                durationChipLabel(preset.label, selected: selected)
                            }
                            .buttonStyle(.plain)
                            .disabled(isBusy)
                        }
                    }
                }
            }

            // Acceptable Maximum Duration Chips + Permanent
            VStack(alignment: .leading, spacing: 6) {
                Text("Maximum acceptable duration")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(palette.inkPrimary)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(Self.durationPresets, id: \.hours) { preset in
                            let selected = !isPerm && (maxH == preset.hours)
                            Button {
                                guard !isBusy else { return }
                                permanentByCase[caseId] = false
                                maxDurationByCase[caseId] = preset.hours
                                if (minDurationByCase[caseId] ?? 24) > preset.hours {
                                    minDurationByCase[caseId] = preset.hours
                                }
                            } label: {
                                durationChipLabel(preset.label, selected: selected)
                            }
                            .buttonStyle(.plain)
                            .disabled(isBusy)
                        }
                        Button {
                            guard !isBusy else { return }
                            permanentByCase[caseId] = true
                            maxDurationByCase[caseId] = max(minH, 8760)
                        } label: {
                            durationChipLabel("Permanent", selected: isPerm)
                        }
                        .buttonStyle(.plain)
                        .disabled(isBusy)
                    }
                }
            }

            // Reach Restriction Tier 1 | 2 | 3 Selector
            VStack(alignment: .leading, spacing: 8) {
                Text("Reach restriction tier")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(palette.inkPrimary)
                reachTierOption(
                    tier: 1,
                    selectedTier: selectedTier,
                    title: "Tier 1 · Public & Local pause",
                    subtitle: "Pauses public, extended-circle, and nearby posts. Keeps existing friends, direct messages, and private groups."
                ) { if !isBusy { reachTierByCase[caseId] = 1 } }
                .disabled(isBusy)
                reachTierOption(
                    tier: 2,
                    selectedTier: selectedTier,
                    title: "Tier 2 · Freeze invitations & groups",
                    subtitle: "Also pauses invitations, group invites, and adds a safety notice in existing direct messages."
                ) { if !isBusy { reachTierByCase[caseId] = 2 } }
                .disabled(isBusy)
                reachTierOption(
                    tier: 3,
                    selectedTier: selectedTier,
                    title: "Tier 3 · Full network removal",
                    subtitle: "Removes account access across the network for severe or repeat harm."
                ) { if !isBusy { reachTierByCase[caseId] = 3 } }
                .disabled(isBusy)
            }

            Button {
                submitPhase2(
                    caseId: caseId,
                    minH: minH,
                    maxH: maxH,
                    isPerm: isPerm,
                    tier: selectedTier
                )
            } label: {
                Text(isBusy ? "Submitting..." : "Submit Sentence")
                    .font(.system(size: 14.5, weight: .bold))
                    .foregroundStyle(Color.white)
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .background(Capsule().fill(isBusy ? palette.inkTertiary : palette.brandPrimary))
            }
            .buttonStyle(.plain)
            .disabled(isBusy)
        }
    }

    private func durationChipLabel(_ title: String, selected: Bool) -> some View {
        Text(title)
            .font(.system(size: 12.5, weight: selected ? .bold : .semibold))
            .foregroundStyle(selected ? Color.white : palette.inkPrimary)
            .padding(.horizontal, 12)
            .frame(height: 32)
            .background(Capsule().fill(selected ? palette.brandPrimary : palette.canvas))
            .overlay(Capsule().stroke(selected ? palette.brandPrimary : palette.hairline, lineWidth: 1))
    }

    private func reachTierOption(
        tier: Int,
        selectedTier: Int,
        title: String,
        subtitle: String,
        onSelect: @escaping () -> Void
    ) -> some View {
        let isSelected = (tier == selectedTier)
        return Button(action: onSelect) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 18))
                    .foregroundStyle(isSelected ? palette.brandPrimary : palette.inkTertiary)
                    .padding(.top, 2)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 13.5, weight: .bold))
                        .foregroundStyle(palette.inkPrimary)
                    Text(subtitle)
                        .font(.system(size: 12.5))
                        .foregroundStyle(palette.inkSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(11)
            .background(RoundedRectangle(cornerRadius: 12).fill(palette.canvas))
            .overlay(
                RoundedRectangle(cornerRadius: 12)
                    .stroke(isSelected ? palette.brandPrimary : palette.hairline, lineWidth: isSelected ? 1.5 : 1)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func submitPhase1(caseId: String, choice: String) {
        guard !busyCaseIds.contains(caseId) else { return }
        busyCaseIds.insert(caseId)
        caseErrorByCase[caseId] = nil
        Task {
            let outcome = await store.commitTribunalPhase1Vote(caseId: caseId, choice: choice)
            busyCaseIds.remove(caseId)
            if outcome.ok {
                if outcome.unlockedPhase2 {
                    unlockedPhase2Summaries[caseId] = outcome.priorSummary
                        ?? MyceliumTribunalPriorSummary(priorCount: 0, summaryText: "No prior violations on record.")
                    if minDurationByCase[caseId] == nil { minDurationByCase[caseId] = 24 }
                    if maxDurationByCase[caseId] == nil { maxDurationByCase[caseId] = 168 }
                    if reachTierByCase[caseId] == nil { reachTierByCase[caseId] = 1 }
                }
            } else {
                caseErrorByCase[caseId] = outcome.errorMessage ?? "Couldn't submit decision."
            }
        }
    }

    private func submitPhase2(caseId: String, minH: Int, maxH: Int, isPerm: Bool, tier: Int) {
        guard !busyCaseIds.contains(caseId) else { return }
        busyCaseIds.insert(caseId)
        caseErrorByCase[caseId] = nil
        Task {
            let err = await store.commitTribunalPhase2Sentence(
                caseId: caseId,
                minDurationHours: minH,
                maxDurationHours: max(minH, maxH),
                isPermanent: isPerm,
                reachTier: tier
            )
            busyCaseIds.remove(caseId)
            if let err {
                caseErrorByCase[caseId] = err
            } else {
                // Keep `unlockedPhase2Summaries[caseId]` intact while the case remains in `pendingReviews`
                // so the card never flashes back from Step 2 to Step 1 before inbox refresh removes it.
                pruneStalePhase2Overrides(against: store.tribunalInbox.pendingReviews)
            }
        }
    }

    private func humanizeCategoryKey(_ raw: String) -> String {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "child_safety": return "Child safety"
        case "terrorism_gore": return "Extreme violence"
        case "ncii": return "Private intimate media"
        case "self_harm": return "Self-harm concern"
        case "doxxing": return "Private personal info"
        case "explicit_media": return "Sensitive media"
        case "spam": return "Spam"
        case "scam_fraud": return "Scam or fraud"
        case "impersonation": return "Impersonation"
        case "not_a_human": return "Automated account"
        case "harassment_hate": return "Harassment or threats"
        case "illegal_behavior": return "Illegal activity"
        case "self_harm_encouragement": return "Encouraging self-harm"
        case "under_review", "pending": return "Under review"
        case "active", "restricted", "indicted": return "Restriction active"
        case "resolved", "exonerated": return "Closed"
        default:
            let cleaned = raw.replacingOccurrences(of: "_", with: " ").trimmingCharacters(in: .whitespacesAndNewlines)
            return cleaned.isEmpty ? "Community conduct" : (cleaned.prefix(1).uppercased() + cleaned.dropFirst())
        }
    }
}

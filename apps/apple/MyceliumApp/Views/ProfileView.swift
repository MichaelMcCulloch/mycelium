// SPDX-License-Identifier: AGPL-3.0-or-later
// ProfileView — Profile, 2-Way Wall, Posts, & Settings Sheet

import PhotosUI
import SwiftUI
import UniformTypeIdentifiers
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

public struct ProfileView: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var explicitProfileId: String? = nil, backTitle: String? = nil, onBack: (() -> Void)? = nil
    let onOpenAddFriend: () -> Void
    var onOpenSettings: () -> Void = {}, onToggleSearch: () -> Void = {}, isSearchActive: Bool = false

    private struct PendingProfileConfirm: Identifiable, Equatable {
        enum ActionKind: String, Equatable {
            case unfollow
            case removeFriend
        }
        let kind: ActionKind
        let targetPeerId: String
        let targetRootId: String
        let handle: String
        let displayName: String

        var id: String { "\(kind.rawValue):\(targetRootId.isEmpty ? targetPeerId : targetRootId):\(handle)" }
    }

    @State private var avatarPickerItem: PhotosPickerItem?
    @State private var bannerPickerItem: PhotosPickerItem?
    @State private var wallDraft = ""
    @State private var wallPhotoItem: PhotosPickerItem?
    @State private var wallPhotoData: Data?
    @State private var showEditProfileSheet = false
    @State private var showMyQrQuickSheet = false
    @State private var pendingProfileConfirm: PendingProfileConfirm?
    @State private var pendingOpenAddFriendTask: Task<Void, Never>?
    @State private var trustMenuState = NegativeTrustMenuState()
    @State private var repostMenuPost: MyceliumFeedPost?
    @State private var quoteTargetPost: MyceliumFeedPost?
    @State private var shareSheetPost: MyceliumFeedPost?
    @State private var editTargetPost: MyceliumFeedPost?
    @State private var deleteTargetPost: MyceliumFeedPost?
    @State private var editWallNoteTarget: WallNoteActionTarget?
    @State private var deleteWallNoteTarget: WallNoteActionTarget?
    @FocusState private var isWallComposerFocused: Bool

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var targetProfileId: String { explicitProfileId ?? store.selectedProfileId }
    private var viewingSelf: Bool {
        let tid = targetProfileId.trimmingCharacters(in: .whitespacesAndNewlines)
        return tid == "local"
            || (!store.localPeerId.isEmpty && tid == store.localPeerId)
            || (!store.localRootId.isEmpty && tid == store.localRootId)
    }
    private var activeFriend: MyceliumFriend? { viewingSelf ? nil : store.friendProfile(for: targetProfileId) }
    private var isProfileUnavailable: Bool { !viewingSelf && activeFriend == nil }
    private var activeDisplayName: String { activeFriend?.displayName ?? (store.profile.displayName.isEmpty ? "You" : store.profile.displayName) }
    private var activeHandle: String { activeFriend?.handle ?? (store.profile.handle.isEmpty ? "@you" : store.profile.handle) }
    private var activeShortTag: String {
        if let friend = activeFriend { return friend.shortTag }
        if !store.profile.shortTag.isEmpty { return store.profile.shortTag }
        let rid = store.localRootId.trimmingCharacters(in: .whitespacesAndNewlines)
        return rid.isEmpty ? "" : String(rid.prefix(4))
    }
    private var activeBio: String { activeFriend?.bio ?? store.profile.bio }
    private var activeAvatarUrl: String? { activeFriend?.avatarDataUrl ?? store.profile.avatarDataUrl }
    private var activeBannerUrl: String? { activeFriend?.bannerDataUrl ?? store.profile.bannerDataUrl }

    private func friendPosts(_ friend: MyceliumFriend) -> [MyceliumFeedPost] {
        store.posts.filter { post in
            guard post.isTopLevel else { return false }
            let match = post.peerId == friend.id
                || (!friend.rootId.isEmpty && (post.rootId == friend.rootId || post.peerId == friend.rootId))
                || (friend.rootId.isEmpty && post.rootId.isEmpty && !friend.handle.isEmpty && post.handle == friend.handle)
            return friend.isFriend ? match : (match && MyceliumVisibilityRingSpec.isPublicRing(post.ring))
        }
    }

    private func scrollWallComposerIntoView(using scrollProxy: ScrollViewProxy) {
        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.2)) {
            scrollProxy.scrollTo("wall-composer", anchor: .bottom)
        }
    }

    private var isLeafDetailProfile: Bool {
        !viewingSelf || onBack != nil || backTitle != nil
    }

    public var body: some View {
        VStack(spacing: 0) {
            if !isLeafDetailProfile {
                MyceliumTopAppBar(
                    title: "Profile",
                    palette: palette,
                    isSearchActive: isSearchActive,
                    onToggleSearch: onToggleSearch,
                    onOpenAddFriend: onOpenAddFriend,
                    onOpenSettings: onOpenSettings
                )
            }
            if isProfileUnavailable {
                unavailableProfileSection
            } else {
                ScrollViewReader { scrollProxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            coverAndAvatarHeader
                            if viewingSelf { ownProfileSections }
                            else if let friend = activeFriend { friendProfileSections(friend) }
                        }.padding(.bottom, 32)
                    }
                    .onChange(of: isWallComposerFocused) { focused in
                        guard focused else { return }
                        scrollWallComposerIntoView(using: scrollProxy)
                        Task { @MainActor in
                            try? await Task.sleep(nanoseconds: 180_000_000)
                            guard isWallComposerFocused else { return }
                            scrollWallComposerIntoView(using: scrollProxy)
                        }
                    }
                    .onChange(of: wallDraft) { _ in
                        guard isWallComposerFocused else { return }
                        scrollWallComposerIntoView(using: scrollProxy)
                    }
                }
            }
        }
        .background(palette.canvas)
        .task {
            if viewingSelf && store.currentInviteUri.isEmpty {
                await store.refreshInviteTicket()
            }
        }
        .onChange(of: store.modalDismissEpoch) { _ in
            pendingOpenAddFriendTask?.cancel()
            pendingOpenAddFriendTask = nil
            showEditProfileSheet = false
            showMyQrQuickSheet = false
            pendingProfileConfirm = nil
            trustMenuState.clearAll()
            editTargetPost = nil
            editWallNoteTarget = nil
            repostMenuPost = nil
            quoteTargetPost = nil
            shareSheetPost = nil
            deleteTargetPost = nil
            deleteWallNoteTarget = nil
        }
        .onChange(of: targetProfileId) { _ in
            pendingProfileConfirm = nil
            wallDraft = ""
            wallPhotoData = nil
            wallPhotoItem = nil
        }
        .sheet(isPresented: $showEditProfileSheet) { EditProfileModalSheet().environmentObject(store).presentationDetents([.medium]).presentationDragIndicator(.visible) }
        .sheet(isPresented: $showMyQrQuickSheet) {
            MyProfileQuickQrSheet(onOpenFullAddFriend: {
                let capturedEpoch = store.modalDismissEpoch
                showMyQrQuickSheet = false
                pendingOpenAddFriendTask?.cancel()
                pendingOpenAddFriendTask = Task { @MainActor in
                    try? await Task.sleep(nanoseconds: 200_000_000)
                    guard !Task.isCancelled, store.modalDismissEpoch == capturedEpoch else { return }
                    onOpenAddFriend()
                }
            })
            .environmentObject(store)
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
        .sheet(isPresented: $store.showCommunityReviewSheet) {
            CommunityReviewSheet()
                .environmentObject(store)
                .presentationDetents([.large])
                .presentationDragIndicator(.visible)
        }
        .sheet(item: $editTargetPost) { target in EditPostSheet(post: target).environmentObject(store).presentationDetents([.medium]).presentationDragIndicator(.visible) }
        .sheet(item: $editWallNoteTarget) { target in
            EditWallNoteSheet(note: target.note, targetPeerId: target.targetPeerId).environmentObject(store).presentationDetents([.medium]).presentationDragIndicator(.visible)
        }
        .modifier(PostInteractionSheetsModifier(repostMenuPost: $repostMenuPost, quoteTargetPost: $quoteTargetPost, shareSheetPost: $shareSheetPost))
        .modifier(NegativeTrustSheetsModifier(state: $trustMenuState))
        .alert(
            pendingProfileConfirm?.kind == .removeFriend
                ? "Remove \(pendingProfileConfirm?.displayName ?? "friend")?"
                : "Unfollow \(pendingProfileConfirm?.displayName ?? "friend")?",
            isPresented: Binding(
                get: { pendingProfileConfirm != nil },
                set: { if !$0 { pendingProfileConfirm = nil } }
            ),
            presenting: pendingProfileConfirm
        ) { confirm in
            Button("Cancel", role: .cancel) { pendingProfileConfirm = nil }
            Button(
                confirm.kind == .removeFriend ? "Remove friend" : "Unfollow",
                role: .destructive
            ) {
                let resolvedTargetId = !confirm.targetPeerId.isEmpty ? confirm.targetPeerId : confirm.targetRootId
                let kind = confirm.kind
                pendingProfileConfirm = nil
                guard !resolvedTargetId.isEmpty else { return }
                Task {
                    switch kind {
                    case .unfollow:
                        await store.unfollowFriend(peerId: resolvedTargetId)
                    case .removeFriend:
                        await store.removeFriend(peerId: resolvedTargetId)
                    }
                }
            }
        } message: { confirm in
            switch confirm.kind {
            case .unfollow:
                Text("You'll stop seeing their posts and updates in your main feed.")
            case .removeFriend:
                Text("They will be removed from your friends list. Past messages, replies, and shared groups stay visible.")
            }
        }
        .onChange(of: activeFriend?.isFriend ?? false) { isFriend in
            if !isFriend {
                pendingProfileConfirm = nil
            }
        }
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
                deleteTargetPost = nil
                Task { await store.deleteFeedPost(postId: targetId) }
            }
        } message: { target in
            Text(target.isTopLevel ? "This post will be permanently deleted." : "This reply will be permanently deleted.")
        }
        .alert(
            "Delete wall note?",
            isPresented: Binding(
                get: { deleteWallNoteTarget != nil },
                set: { if !$0 { deleteWallNoteTarget = nil } }
            ),
            presenting: deleteWallNoteTarget
        ) { target in
            Button("Cancel", role: .cancel) { deleteWallNoteTarget = nil }
            Button("Delete", role: .destructive) {
                let noteId = target.note.id
                let peerId = target.targetPeerId
                deleteWallNoteTarget = nil
                Task { await store.deleteWallPost(wallPostId: noteId, targetPeerId: peerId) }
            }
        } message: { _ in
            Text("This wall note will be permanently deleted.")
        }
    }

    private var unavailableProfileSection: some View {
        VStack(spacing: 14) {
            Image(systemName: "person.crop.circle.badge.exclamationmark")
                .font(.system(size: 40))
                .foregroundStyle(palette.inkTertiary)
            Text("Profile unavailable")
                .font(.system(size: 18, weight: .bold))
                .foregroundStyle(palette.inkPrimary)
            Text("This profile could not be loaded.")
                .font(.system(size: 14))
                .foregroundStyle(palette.inkSecondary)
            Button {
                if let onBack { onBack() }
                else if store.canNavigateBack { store.navigateBack() }
                else { store.selectTab(.profile) }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "chevron.left").font(.system(size: 13, weight: .bold))
                    Text(backTitle ?? "Back").font(.system(size: 14, weight: .semibold))
                }
                .foregroundStyle(Color.white)
                .padding(.horizontal, 18)
                .frame(minHeight: 40)
                .background(Capsule().fill(palette.brandPrimary))
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Back to \(backTitle ?? "previous screen")")
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(32)
    }

    private var coverAndAvatarHeader: some View {
        VStack(alignment: .leading, spacing: 0) {
            ZStack(alignment: .topLeading) {
                ZStack(alignment: .topTrailing) {
                    MyceliumCachedImage(dataUrl: activeBannerUrl) { $0.resizable().scaledToFill().frame(height: 140).clipped() } placeholder: {
                        LinearGradient(colors: [Color(hex: 0x1185FE), Color(hex: 0x38BDF8)], startPoint: .topLeading, endPoint: .bottomTrailing).frame(height: 140)
                    }
                    if viewingSelf {
                        PhotosPicker(selection: $bannerPickerItem, matching: .images) {
                            Label("Change cover", systemImage: "camera.fill").font(.system(size: 12, weight: .semibold)).foregroundStyle(Color.white)
                                .padding(.horizontal, 12).padding(.vertical, 6).background(Capsule().fill(Color.black.opacity(0.45)))
                        }.buttonStyle(.plain).padding(12)
                    }
                }
                if let onBack, (!viewingSelf || backTitle != nil) {
                    Button { onBack() } label: {
                        HStack(spacing: 4) { Image(systemName: "chevron.left").font(.system(size: 12, weight: .bold)); Text(backTitle ?? "Back").font(.system(size: 12, weight: .semibold)) }
                            .foregroundStyle(Color.white).padding(.horizontal, 12).padding(.vertical, 6).background(Capsule().fill(Color.black.opacity(0.45)))
                    }.buttonStyle(.plain).padding(12).accessibilityLabel("Back to \(backTitle ?? "previous screen")")
                } else if !viewingSelf {
                    Button {
                        if store.canNavigateBack { store.navigateBack() }
                        else { store.selectTab(.profile) }
                    } label: {
                        HStack(spacing: 4) { Image(systemName: "chevron.left").font(.system(size: 12, weight: .bold)); Text(backTitle ?? "Back").font(.system(size: 12, weight: .semibold)) }
                            .foregroundStyle(Color.white).padding(.horizontal, 12).padding(.vertical, 6).background(Capsule().fill(Color.black.opacity(0.45)))
                    }.buttonStyle(.plain).padding(12).accessibilityLabel("Back to \(backTitle ?? "previous screen")")
                }
                ZStack(alignment: .bottomTrailing) {
                    if viewingSelf {
                        PhotosPicker(selection: $avatarPickerItem, matching: .images) {
                            MyceliumAvatarView(name: activeDisplayName, dataUrl: activeAvatarUrl, colorHex: store.profile.avatarColorHex, rootId: store.profile.rootId, size: 82, palette: palette).overlay(Circle().stroke(palette.canvas, lineWidth: 3))
                        }.buttonStyle(.plain)
                        Circle().fill(palette.brandPrimary).frame(width: 26, height: 26)
                            .overlay(Image(systemName: "camera.fill").font(.system(size: 12)).foregroundStyle(Color.white))
                            .overlay(Circle().stroke(palette.canvas, lineWidth: 2))
                    } else {
                        MyceliumAvatarView(name: activeDisplayName, dataUrl: activeAvatarUrl, colorHex: activeFriend?.avatarColorHex, rootId: activeFriend?.rootId, size: 82,
                                           showOnlineDot: (activeFriend?.isFriend ?? false) && (activeFriend?.isFollowing ?? false) && (activeFriend?.isOnline ?? false), palette: palette)
                            .overlay(Circle().stroke(palette.canvas, lineWidth: 3))
                    }
                }.padding(.top, 98).padding(.leading, 16)

                HStack(spacing: 6) {
                    if viewingSelf {
                        Button { showMyQrQuickSheet = true } label: {
                            Image(systemName: "qrcode")
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(palette.brandPrimary)
                                .frame(width: 36, height: 36)
                                .background(Circle().fill(palette.brandTint))
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("My QR Code")

                        ShareLink(item: store.composedViralInviteShareText()) {
                            Label("Share Invite", systemImage: "square.and.arrow.up")
                                .font(.system(size: 13.5, weight: .semibold))
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .foregroundStyle(palette.brandPrimary)
                                .padding(.horizontal, 12)
                                .frame(height: 36)
                                .background(Capsule().fill(palette.brandTint))
                        }
                        .buttonStyle(.plain)

                        Button { showEditProfileSheet = true } label: {
                            Label("Edit Profile", systemImage: "pencil")
                                .font(.system(size: 13.5, weight: .semibold))
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .foregroundStyle(palette.inkPrimary)
                                .padding(.horizontal, 12)
                                .frame(height: 36)
                                .background(Capsule().stroke(palette.hairline, lineWidth: 1))
                        }.buttonStyle(.plain)
                    } else if let friend = activeFriend {
                        if friend.isFriend {
                            primaryButton("Message") { store.openDirectMessage(with: friend) }
                            if friend.isFollowing {
                                outlineButton("Following") {
                                    pendingProfileConfirm = PendingProfileConfirm(
                                        kind: .unfollow,
                                        targetPeerId: friend.id,
                                        targetRootId: friend.rootId,
                                        handle: friend.handle,
                                        displayName: friend.displayName.isEmpty ? (friend.handle.isEmpty ? "friend" : friend.handle) : friend.displayName
                                    )
                                }
                            }
                            else { outlineButton("Follow") { Task { await store.followFriend(peerId: friend.id) } } }
                            Menu {
                                FiveRungMenuItems(
                                    peerId: friend.id,
                                    rootId: friend.rootId,
                                    handle: friend.handle,
                                    displayName: friend.displayName,
                                    reportTarget: .forAccount(
                                        rootId: friend.rootId,
                                        peerId: friend.id,
                                        handle: friend.handle,
                                        displayName: friend.displayName
                                    ),
                                    menuState: $trustMenuState
                                )
                            } label: {
                                Image(systemName: "ellipsis")
                                    .font(.system(size: 15, weight: .semibold))
                                    .foregroundStyle(palette.inkPrimary)
                                    .frame(width: 36, height: 36)
                                    .background(Circle().stroke(palette.hairline, lineWidth: 1))
                            }.accessibilityLabel("More options for \(friend.displayName)")
                        } else {
                            if let pendingIntro = store.introductions.first(where: {
                                $0.isPending && $0.canAccept && (
                                    (!friend.id.isEmpty && $0.otherPeerId == friend.id)
                                    || (!friend.rootId.isEmpty && $0.otherRootId == friend.rootId)
                                    || (!friend.handle.isEmpty && $0.otherHandle == friend.handle)
                                )
                            }) {
                                primaryButton("Add Friend") { Task { await store.acceptIntroduction(introId: pendingIntro.id) } }
                                if friend.isFollowing {
                                    outlineButton("Following") { Task { await store.unfollowPublicAuthor(friend) } }
                                } else {
                                    outlineButton("Follow") { Task { await store.followPublicAuthor(friend) } }
                                }
                            } else if friend.isFollowing {
                                outlineButton("Following") { Task { await store.unfollowPublicAuthor(friend) } }
                            } else {
                                primaryButton("Follow") { Task { await store.followPublicAuthor(friend) } }
                            }
                            Menu {
                                FiveRungMenuItems(
                                    peerId: friend.id,
                                    rootId: friend.rootId,
                                    handle: friend.handle,
                                    displayName: friend.displayName,
                                    reportTarget: .forAccount(
                                        rootId: friend.rootId,
                                        peerId: friend.id,
                                        handle: friend.handle,
                                        displayName: friend.displayName
                                    ),
                                    menuState: $trustMenuState
                                )
                            } label: {
                                Image(systemName: "ellipsis")
                                    .font(.system(size: 15, weight: .semibold))
                                    .foregroundStyle(palette.inkPrimary)
                                    .frame(width: 36, height: 36)
                                    .background(Circle().stroke(palette.hairline, lineWidth: 1))
                            }.accessibilityLabel("More options for \(friend.displayName)")
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .trailing)
                .padding(.top, 156).padding(.leading, 110).padding(.trailing, 16) // 16pt clearance below 140pt cover banner
            }
            .onChange(of: avatarPickerItem) { item in
                Task {
                    if let d = try? await item?.loadTransferable(type: Data.self) {
                        if d.count > MyceliumMediaHelpers.maxRawMediaBytes {
                            store.showToast("File is too large (max 64 MB).")
                        } else {
                            await store.updateProfileMedia(avatarData: d, bannerData: nil)
                        }
                    }
                }
            }
            .onChange(of: bannerPickerItem) { item in
                Task {
                    if let d = try? await item?.loadTransferable(type: Data.self) {
                        if d.count > MyceliumMediaHelpers.maxRawMediaBytes {
                            store.showToast("File is too large (max 64 MB).")
                        } else {
                            await store.updateProfileMedia(avatarData: nil, bannerData: d)
                        }
                    }
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text(activeDisplayName).font(.system(size: 22, weight: .bold)).foregroundStyle(palette.inkPrimary)
                MyceliumHandleText(handle: activeHandle, shortTag: activeShortTag).font(.system(size: 14))
                if let friend = activeFriend, !viewingSelf {
                    let introducerName = friend.introducedByDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines)
                    let introducerHandle = friend.introducedByHandle?.trimmingCharacters(in: .whitespacesAndNewlines)
                    let resolvedIntroducer = (introducerName?.isEmpty == false ? introducerName : nil)
                        ?? (introducerHandle?.isEmpty == false ? introducerHandle : nil)
                    if let resolvedIntroducer {
                        Button {
                            store.openAuthorProfile(
                                peerId: friend.introducedByPeerId ?? "",
                                handle: friend.introducedByHandle ?? "",
                                displayName: resolvedIntroducer
                            )
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "person.2.wave.2")
                                    .font(.system(size: 12))
                                Text("Introduced by \(resolvedIntroducer)")
                                    .font(.system(size: 12.5, weight: .medium))
                            }
                            .foregroundStyle(palette.brandPrimary)
                        }.buttonStyle(.plain)
                    }
                }
                let trimmedBio = activeBio.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmedBio.isEmpty {
                    Text(trimmedBio).font(.system(size: 15)).foregroundStyle(palette.inkPrimary)
                } else if viewingSelf {
                    Text("No bio").font(.system(size: 14)).foregroundStyle(palette.inkTertiary)
                }
            }.padding(.horizontal, 16).padding(.top, 12).padding(.bottom, 8)
        }
    }

    private func outlineButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Text(title).font(.system(size: 14, weight: .semibold)).lineLimit(1).fixedSize(horizontal: true, vertical: false).foregroundStyle(palette.inkPrimary).padding(.horizontal, 13).frame(height: 36).background(Capsule().stroke(palette.hairline, lineWidth: 1)) }.buttonStyle(.plain)
    }
    private func primaryButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Text(title).font(.system(size: 14, weight: .semibold)).lineLimit(1).fixedSize(horizontal: true, vertical: false).foregroundStyle(Color.white).padding(.horizontal, 14).frame(height: 36).background(Capsule().fill(palette.brandPrimary)) }.buttonStyle(.plain)
    }
    private func sectionHeader(_ title: String) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Rectangle().fill(palette.hairline).frame(height: 1)
            Text(title).font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
        }.padding(.horizontal, 16).padding(.vertical, 10)
    }

    @ViewBuilder
    private var ownProfileSections: some View {
        if !store.localWallNotes.isEmpty {
            sectionHeader("Posts on Your Wall")
            ForEach(store.localWallNotes) { wallNoteCard($0, targetPeerId: store.localPeerId) }
        }
        sectionHeader("Your Posts")
        let mine = store.posts.filter { $0.isTopLevel && $0.isFromMe }
        if mine.isEmpty { emptyBox("No posts yet.") } else { ForEach(mine) { profilePostRow($0) } }
    }

    @ViewBuilder
    private func friendProfileSections(_ friend: MyceliumFriend) -> some View {
        if friend.isFriend {
            if !friend.mutualFriendProfiles.isEmpty || !friend.mutualFriends.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Mutual Friends").font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkSecondary)
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            if !friend.mutualFriendProfiles.isEmpty {
                                ForEach(friend.mutualFriendProfiles) { mutual in
                                    Button {
                                        store.openAuthorProfile(
                                            peerId: mutual.peerId,
                                            handle: mutual.handle,
                                            displayName: mutual.displayName,
                                            avatarDataUrl: mutual.avatarDataUrl,
                                            avatarColorHex: mutual.avatarColorHex
                                        )
                                    } label: {
                                        HStack(spacing: 6) {
                                            MyceliumAvatarView(name: mutual.displayName, dataUrl: mutual.avatarDataUrl, colorHex: mutual.avatarColorHex, rootId: mutual.peerId, size: 22, palette: palette)
                                            Text(mutual.displayName).font(.system(size: 13, weight: .medium)).foregroundStyle(palette.inkPrimary)
                                        }
                                        .padding(.horizontal, 10).padding(.vertical, 5)
                                        .background(Capsule().fill(palette.subtle))
                                        .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
                                    }.buttonStyle(.plain)
                                }
                            } else {
                                ForEach(friend.mutualFriends, id: \.self) { mutualName in
                                    Button {
                                        store.openAuthorProfile(peerId: "", handle: mutualName, displayName: mutualName)
                                    } label: {
                                        Text(mutualName).font(.system(size: 13, weight: .medium)).foregroundStyle(palette.inkPrimary)
                                            .padding(.horizontal, 12).padding(.vertical, 6)
                                            .background(Capsule().fill(palette.subtle))
                                    }.buttonStyle(.plain)
                                }
                            }
                        }
                    }
                }.padding(.horizontal, 16).padding(.vertical, 6)
            }
            VStack(alignment: .leading, spacing: 10) {
                Rectangle().fill(palette.hairline).frame(height: 1)
                Text("Profile Wall").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                if let data = wallPhotoData {
                    HStack(spacing: 10) {
                        MyceliumCachedImage(data: data) { $0.resizable().scaledToFill().frame(width: 44, height: 44).clipShape(RoundedRectangle(cornerRadius: 8)) } placeholder: {
                            RoundedRectangle(cornerRadius: 8).fill(palette.canvas).frame(width: 44, height: 44)
                        }
                        Text("Photo attached").font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                        Spacer()
                        Button { wallPhotoData = nil; wallPhotoItem = nil } label: { Image(systemName: "xmark").foregroundStyle(palette.inkSecondary) }.buttonStyle(.plain)
                    }.padding(.horizontal, 10).padding(.vertical, 8).background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                }
                HStack(alignment: .bottom, spacing: 8) {
                    PhotosPicker(selection: $wallPhotoItem, matching: .images) {
                        Image(systemName: "camera.fill").font(.system(size: 18)).foregroundStyle(palette.brandPrimary).frame(width: 38, height: 38)
                    }.buttonStyle(.plain).onChange(of: wallPhotoItem) { item in
                        Task {
                            if let d = try? await item?.loadTransferable(type: Data.self) {
                                if d.count > MyceliumMediaHelpers.maxRawMediaBytes {
                                    store.showToast("File is too large (max 64 MB).")
                                } else {
                                    wallPhotoData = d
                                }
                            }
                        }
                    }
                    let firstName = friend.displayName.split(separator: " ").first.map(String.init) ?? friend.displayName
                    TextField("Leave a note on \(firstName)'s wall...", text: $wallDraft, axis: .vertical).textFieldStyle(.plain)
                        .lineLimit(1...4)
                        .focused($isWallComposerFocused)
                        .padding(.horizontal, 14).padding(.vertical, 10)
                        .frame(minHeight: 40)
                        .background(RoundedRectangle(cornerRadius: 20).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 20).stroke(palette.hairline, lineWidth: 1))
                        .foregroundStyle(palette.inkPrimary)
                    let canPost = !wallDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || wallPhotoData != nil
                    Button {
                        let text = wallDraft; let photo = wallPhotoData; wallDraft = ""; wallPhotoData = nil; wallPhotoItem = nil
                        Task { await store.writeWallNote(peerId: friend.id, text: text, photoData: photo) }
                    } label: {
                        Text("Post").font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white)
                            .padding(.horizontal, 16).frame(height: 40).background(Capsule().fill(canPost ? palette.brandPrimary : palette.inkTertiary))
                    }.buttonStyle(.plain).disabled(!canPost)
                }
                MentionAutocompleteBar(text: $wallDraft, friends: store.friends, palette: palette)
            }.padding(.horizontal, 16).padding(.vertical, 12).id("wall-composer")
            ForEach(friend.wallNotes) { wallNoteCard($0, targetPeerId: friend.id) }
        }
        let posts = friendPosts(friend)
        if !posts.isEmpty { sectionHeader("\(friend.displayName)'s Posts"); ForEach(posts) { profilePostRow($0) } }
        else if !friend.isFriend { sectionHeader("\(friend.displayName)'s Posts"); emptyBox("No public posts yet.") }
    }

    private func emptyBox(_ message: String) -> some View {
        Text(message).font(.system(size: 14)).foregroundStyle(palette.inkSecondary).padding(16).frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1)).padding(.horizontal, 16)
    }

    private func wallNoteCard(_ note: MyceliumWallNote, targetPeerId: String) -> some View {
        let feedPost = note.toFeedPost()
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 10) {
                Button {
                    store.openAuthorProfile(
                        peerId: note.authorPeerId,
                        handle: note.authorHandle,
                        shortTag: note.authorShortTag,
                        displayName: note.authorName,
                        avatarDataUrl: note.authorAvatarUrl,
                        avatarColorHex: note.avatarColorHex,
                        rootId: note.authorRootId ?? ""
                    )
                } label: {
                    HStack(spacing: 10) {
                        MyceliumAvatarView(name: note.authorName, dataUrl: note.authorAvatarUrl, colorHex: note.avatarColorHex, rootId: note.authorRootId ?? note.authorPeerId, size: 32, palette: palette)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(note.authorName)
                                .font(.system(size: 14, weight: .bold))
                                .foregroundStyle(palette.inkPrimary)
                                .lineLimit(1)
                            MyceliumHandleText(
                                handle: note.authorHandle,
                                shortTag: note.authorShortTag,
                                suffix: note.isEdited && !note.isDeleted ? " · \(note.timestampLabel) · Edited" : " · \(note.timestampLabel)"
                            )
                            .font(.system(size: 12.5))
                            .lineLimit(1)
                        }
                    }
                }.buttonStyle(.plain)
                Spacer(minLength: 4)
                let myRoot = (store.localRootId.isEmpty ? store.profile.rootId : store.localRootId).lowercased()
                let isAuthorMe = note.canEdit
                    || (!store.localPeerId.isEmpty && note.authorPeerId == store.localPeerId)
                    || (!myRoot.isEmpty && (note.authorRootId ?? "").lowercased() == myRoot)
                if !note.isDeleted && (note.canEdit || note.canDelete || !isAuthorMe) {
                    let resolvedTarget = note.targetPeerId.isEmpty ? targetPeerId : note.targetPeerId
                    Menu {
                        if note.canEdit {
                            Button {
                                editWallNoteTarget = WallNoteActionTarget(id: note.id, note: note, targetPeerId: resolvedTarget)
                            } label: {
                                Label("Edit", systemImage: "pencil")
                            }
                        }
                        if note.canDelete {
                            Button(role: .destructive) {
                                deleteWallNoteTarget = WallNoteActionTarget(id: note.id, note: note, targetPeerId: resolvedTarget)
                            } label: {
                                Label("Delete", systemImage: "trash")
                            }
                        }
                        if !isAuthorMe {
                            FiveRungMenuItems(
                                peerId: note.authorPeerId,
                                rootId: note.authorRootId ?? "",
                                handle: note.authorHandle,
                                displayName: note.authorName,
                                reportTarget: .forPost(feedPost),
                                menuState: $trustMenuState
                            )
                        }
                    } label: {
                        Image(systemName: "ellipsis").foregroundStyle(palette.inkSecondary).frame(width: 28, height: 28)
                    }
                }
            }
            if note.isDeleted {
                Text("Wall note deleted")
                    .font(.system(size: 14))
                    .italic()
                    .foregroundStyle(palette.inkSecondary)
            } else {
                if !note.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    MentionRichTextView(
                        spans: note.bodySpans,
                        fallbackText: note.text,
                        font: .system(size: 14),
                        textColor: palette.inkPrimary,
                        mentionColor: palette.brandPrimary,
                        onSelectMention: { span in store.openMention(span) }
                    )
                }
                let wallMediaUrl = note.mediaDataUrl ?? note.mediaUri
                if note.mediaLabel == "withheld" || !(wallMediaUrl ?? "").isEmpty {
                    MyceliumLabeledMediaView(
                        mediaLabel: note.mediaLabel,
                        dataUrl: wallMediaUrl,
                        mime: note.mediaMime,
                        kind: note.mediaKind,
                        filename: note.mediaFilename,
                        sizeBytes: note.mediaSizeBytes.flatMap { Int(exactly: $0) },
                        maxHeight: 360,
                        cornerRadius: 12,
                        palette: palette,
                        bordered: false,
                        isFromMe: note.canEdit
                    ) { store.lightboxMediaUrl = $0 }
                }
                PostActionRow(
                    post: feedPost,
                    showCounts: true,
                    iconSize: 15.5,
                    palette: palette,
                    reduceMotion: reduceMotion,
                    onReply: { store.openPostThread(postId: note.id, seedPost: feedPost) },
                    onRepost: { repostMenuPost = feedPost },
                    onLike: { store.toggleLike(postId: note.id) },
                    onShare: { shareSheetPost = feedPost }
                )
                .padding(.top, 2)
            }
        }
        .padding(14).background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
        .contentShape(Rectangle())
        .onTapGesture {
            if !note.isDeleted {
                store.openPostThread(postId: note.id, seedPost: feedPost)
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 4)
    }

    private func profilePostRow(_ post: MyceliumFeedPost) -> some View {
        PostCardView(
            post: post, palette: palette, reduceMotion: reduceMotion,
            onOpenThread: { store.openPostThread(post) }, onOpenQuotedPost: { store.openPostThreadById($0) },
            onOpenAuthorProfile: { store.openAuthorProfile(peerId: post.peerId, handle: post.handle, shortTag: post.shortTag, displayName: post.displayName, avatarDataUrl: post.avatarDataUrl, avatarColorHex: post.avatarColorHex, rootId: post.rootId) },
            onOpenMedia: { store.lightboxMediaUrl = $0 }, onToggleLike: { store.toggleLike(postId: post.id) },
            onOpenRepost: { repostMenuPost = post }, onOpenShare: { shareSheetPost = post }, onMuteAuthor: { store.toggleMute(handle: post.handle, rootId: post.rootId, peerId: post.peerId) },
            onEdit: { editTargetPost = post },
            onDelete: { deleteTargetPost = post },
            onOpenReposterProfile: {
                store.openAuthorProfile(
                    peerId: post.repostedByPeerId ?? "",
                    handle: post.repostedByHandle ?? "",
                    displayName: post.repostedByDisplayName ?? ""
                )
            },
            onOpenTargetWallProfile: {
                store.openAuthorProfile(
                    peerId: post.targetWallPeerId ?? "",
                    handle: post.targetWallHandle ?? "",
                    displayName: post.targetWallDisplayName ?? ""
                )
            },
            onOpenQuotedAuthorProfile: { quoted in
                store.openAuthorProfile(
                    peerId: quoted.peerId,
                    handle: quoted.handle,
                    shortTag: quoted.shortTag,
                    displayName: quoted.displayName,
                    avatarDataUrl: quoted.avatarDataUrl,
                    rootId: quoted.rootId
                )
            },
            onOpenMention: { span in store.openMention(span) }
        )
    }
}

public struct SettingsSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var showBackupTooltip = false
    @State private var showBackupCodeSheet = false
    @State private var showSignInWithRecoveryConfirm = false
    @State private var showSignInWithRecoverySheet = false
    @State private var showExportBackupSheet = false
    @State private var showBackupFileImporter = false
    @State private var pendingImportBackupFile: PendingBackupImportFile?
    @State private var showMutedAccountsSheet = false
    @State private var showBlockedAccountsSheet = false
    @State private var showCommunityReviewInboxSheet = false
    @State private var pendingRevokeDevice: LinkedDeviceItem?
    @State private var relayDraft = ""
    @State private var isAdvancedConnectionExpanded = false

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 12) {
                    HStack {
                        Text("Automatic backup active.").font(.system(size: 14, weight: .bold)).foregroundStyle(palette.addressUnlockedInk)
                        Spacer()
                        Button { showBackupTooltip.toggle() } label: {
                            Image(systemName: "info.circle").font(.system(size: 18)).foregroundStyle(palette.addressUnlockedInk)
                        }.buttonStyle(.plain).accessibilityLabel("Backup info")
                            .popover(isPresented: $showBackupTooltip) {
                                Text("Automatically backed up across your friends whenever you share a post or update your profile.")
                                    .font(.system(size: 13.5)).foregroundStyle(palette.inkPrimary).padding(14).frame(maxWidth: 280)
                            }
                    }.padding(.horizontal, 14).padding(.vertical, 12).background(RoundedRectangle(cornerRadius: 16).fill(palette.addressUnlockedBg))

                    settingsActionRow(icon: "key.fill", title: "Recovery Key") { showBackupCodeSheet = true }

                    settingsActionRow(icon: "person.badge.key.fill", title: "Sign In with Recovery Key") {
                        showSignInWithRecoveryConfirm = true
                    }

                    settingsActionRow(icon: "square.and.arrow.up.on.square", title: "Export Backup File") {
                        showExportBackupSheet = true
                    }

                    settingsActionRow(icon: "square.and.arrow.down.on.square", title: "Import Backup File") {
                        showBackupFileImporter = true
                    }

                    linkedDevicesSection

                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 10) { Image(systemName: "circle.lefthalf.filled").foregroundStyle(palette.brandPrimary); Text("Appearance").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary) }
                        HStack(spacing: 4) {
                            ForEach(MyceliumAppearanceMode.allCases) { mode in
                                let selected = store.appearanceMode == mode
                                Button { store.appearanceMode = mode } label: {
                                    Text(mode.displayTitle).font(.system(size: 13.5, weight: selected ? .semibold : .medium))
                                        .foregroundStyle(selected ? Color.white : palette.inkSecondary).frame(maxWidth: .infinity, minHeight: 34)
                                        .background(Capsule().fill(selected ? palette.brandPrimary : Color.clear))
                                }.buttonStyle(.plain)
                            }
                        }.padding(3).background(Capsule().fill(palette.elevated)).overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
                    }.padding(14).background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))

                    settingsActionRow(icon: "bell.fill", title: "Notification Settings") {
                        store.showNotificationCategoriesSheet = true
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Privacy").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkSecondary).padding(.horizontal, 4)
                        VStack(spacing: 0) {
                            HStack(spacing: 12) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Read receipts").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                    Text("Share and see when messages are read").font(.system(size: 13.5)).foregroundStyle(palette.inkSecondary)
                                }
                                Spacer()
                                Toggle("", isOn: Binding(
                                    get: { store.privacySettings.readReceiptsEnabled },
                                    set: { next in Task { await store.updatePrivacySettings(readReceiptsEnabled: next) } }
                                )).labelsHidden().tint(palette.brandPrimary)
                            }.padding(.horizontal, 14).padding(.vertical, 12)
                        }.background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Local Board").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkSecondary).padding(.horizontal, 4)
                        VStack(spacing: 0) {
                            HStack(spacing: 12) {
                                Text("Show Local board").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                Spacer()
                                Toggle("", isOn: Binding(
                                    get: { store.localBoardOptedIn },
                                    set: { next in Task { _ = await store.localBoardPrefsUpdate(localBoardOptedIn: next) } }
                                )).labelsHidden().tint(palette.brandPrimary)
                            }.padding(.horizontal, 14).padding(.vertical, 12)
                            Rectangle().fill(palette.hairline).frame(height: 1)
                            HStack(spacing: 12) {
                                Text("Post pseudonymously by default").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                Spacer()
                                Toggle("", isOn: Binding(
                                    get: { store.localDefaultPseudonymous },
                                    set: { next in Task { _ = await store.localBoardPrefsUpdate(localDefaultPseudonymous: next) } }
                                )).labelsHidden().tint(palette.brandPrimary)
                            }.padding(.horizontal, 14).padding(.vertical, 12)
                        }.background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Emoji Reactions").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkSecondary).padding(.horizontal, 4)
                        VStack(alignment: .leading, spacing: 12) {
                            HStack(spacing: 12) {
                                Text("Sex").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                Spacer()
                                Picker("Sex", selection: Binding(
                                    get: { store.emojiPreferences.sex },
                                    set: { nextSex in
                                        let toneIdx = store.emojiPreferences.skinToneIndex
                                        Task { await store.updateEmojiPreferences(sex: nextSex, skinToneIndex: toneIdx) }
                                    }
                                )) {
                                    Text("Male").tag("male")
                                    Text("Female").tag("female")
                                    Text("Prefer Not To Say").tag("neither")
                                }
                                .pickerStyle(.menu)
                                .tint(palette.brandPrimary)
                            }

                            Rectangle().fill(palette.hairline).frame(height: 1)

                            VStack(alignment: .leading, spacing: 8) {
                                Text("Emoji skin tone").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                HStack(spacing: 8) {
                                    let hands = ["🖐️", "🖐🏻", "🖐🏼", "🖐🏽", "🖐🏾", "🖐🏿"]
                                    ForEach(Array(hands.enumerated()), id: \.offset) { idx, hand in
                                        let isSelected = store.emojiPreferences.skinToneIndex == idx
                                        Button {
                                            let currentSex = store.emojiPreferences.sex
                                            Task { await store.updateEmojiPreferences(sex: currentSex, skinToneIndex: idx) }
                                        } label: {
                                            Text(hand)
                                                .font(.system(size: 22))
                                                .frame(maxWidth: .infinity, minHeight: 40)
                                                .background(RoundedRectangle(cornerRadius: 12).fill(isSelected ? palette.brandTint : palette.elevated))
                                                .overlay(
                                                    RoundedRectangle(cornerRadius: 12)
                                                        .stroke(isSelected ? palette.brandPrimary : palette.hairline, lineWidth: isSelected ? 2 : 1)
                                                )
                                        }
                                        .buttonStyle(.plain)
                                        .accessibilityLabel("Emoji skin tone \(idx + 1)")
                                    }
                                }
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 12)
                        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                    }

                    ShareLink(item: store.composedViralInviteShareText()) {
                        settingsActionLabel(icon: "square.and.arrow.up", title: "Invite a Friend")
                    }.buttonStyle(.plain)

                    DisclosureGroup(isExpanded: $isAdvancedConnectionExpanded) {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack(spacing: 8) {
                                Image(systemName: "globe")
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(palette.brandPrimary)
                                Text("Home Relay")
                                    .font(.system(size: 14.5, weight: .semibold))
                                    .foregroundStyle(palette.inkPrimary)
                            }
                            TextField("relay.example.com#code", text: $relayDraft)
                                .textFieldStyle(.plain)
                                .autocorrectionDisabled(true)
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                #endif
                                .padding(.horizontal, 12)
                                .frame(height: 40)
                                .background(RoundedRectangle(cornerRadius: 14).fill(palette.elevated))
                                .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1))
                                .foregroundStyle(palette.inkPrimary)
                            HStack(spacing: 8) {
                                let trimmed = relayDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                                Button { Task { await store.saveHomeRelay(trimmed) } } label: {
                                    Text("Save").font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white).frame(maxWidth: .infinity, minHeight: 38)
                                        .background(Capsule().fill(!trimmed.isEmpty && trimmed != store.homeRelayAddr ? palette.brandPrimary : palette.inkTertiary))
                                }.buttonStyle(.plain).disabled(trimmed.isEmpty || trimmed == store.homeRelayAddr)
                                if !store.homeRelayAddr.isEmpty {
                                    Button { relayDraft = ""; Task { await store.saveHomeRelay("") } } label: {
                                        Text("Clear").font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                            .padding(.horizontal, 16).frame(minHeight: 38).background(Capsule().stroke(palette.hairline, lineWidth: 1))
                                    }.buttonStyle(.plain)
                                }
                            }
                        }
                        .padding(.top, 10)
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "network")
                                .font(.system(size: 17))
                                .foregroundStyle(palette.brandPrimary)
                            Text("Advanced connection")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(palette.inkPrimary)
                        }
                    }
                    .padding(14)
                    .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))

                    settingsActionRow(icon: "speaker.slash", title: "Muted Accounts") { showMutedAccountsSheet = true }

                    settingsActionRow(icon: "hand.raised.slash", title: "Blocked Accounts") { showBlockedAccountsSheet = true }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Community Review").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkSecondary).padding(.horizontal, 4)
                        VStack(spacing: 0) {
                            HStack(spacing: 12) {
                                Text("Help review community reports")
                                    .font(.system(size: 16, weight: .semibold))
                                    .foregroundStyle(palette.inkPrimary)
                                Spacer()
                                Toggle("", isOn: Binding(
                                    get: { store.reviewOptedIn },
                                    set: { next in Task { _ = await store.setReviewOptIn(enabled: next) } }
                                ))
                                .labelsHidden()
                                .tint(palette.brandPrimary)
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 12)

                            Rectangle().fill(palette.hairline).frame(height: 1)

                            Button {
                                showCommunityReviewInboxSheet = true
                            } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: "tray.full")
                                        .font(.system(size: 17))
                                        .foregroundStyle(palette.brandPrimary)
                                    Text("Open Review Inbox")
                                        .font(.system(size: 16, weight: .semibold))
                                        .foregroundStyle(palette.inkPrimary)
                                    Spacer()
                                    if store.pendingReviewCount > 0 {
                                        Text("\(store.pendingReviewCount)")
                                            .font(.system(size: 12, weight: .bold))
                                            .foregroundStyle(Color.white)
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 2.5)
                                            .background(Capsule().fill(palette.brandPrimary))
                                    } else if store.myReachRestrictionTier > 0 {
                                        Text("Notice")
                                            .font(.system(size: 11.5, weight: .bold))
                                            .foregroundStyle(Color.white)
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 2.5)
                                            .background(Capsule().fill(palette.likeRose))
                                    }
                                    Image(systemName: "chevron.right")
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundStyle(palette.inkTertiary)
                                }
                                .padding(.horizontal, 14)
                                .padding(.vertical, 13)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("App Updates").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkSecondary).padding(.horizontal, 4)
                        HStack(spacing: 12) {
                            Image(systemName: "arrow.down.circle").font(.system(size: 20)).foregroundStyle(palette.brandPrimary)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Version \(store.resolvedAppVersion)").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                Text("Up to date · \(store.calmDeviceProtectionStatus)").font(.system(size: 13.5)).foregroundStyle(palette.inkSecondary)
                            }
                            Spacer()
                        }.padding(.horizontal, 14).padding(.vertical, 12).background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("License & Source").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkSecondary).padding(.horizontal, 4)
                        Link(destination: URL(string: "https://gitlab.semanticallyinvalid.net/mycelium/mycelium")!) {
                            HStack(spacing: 12) {
                                Image(systemName: "doc.text").font(.system(size: 19)).foregroundStyle(palette.brandPrimary)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("GNU AGPL-3.0-or-later").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                    Text("No warranty · Copyright © 2026 Michael McCulloch & Contributors · Source Code").font(.system(size: 13)).foregroundStyle(palette.inkSecondary)
                                }
                                Spacer()
                                Image(systemName: "arrow.up.right").font(.system(size: 13, weight: .semibold)).foregroundStyle(palette.inkTertiary)
                            }
                            .padding(.horizontal, 14).padding(.vertical, 12)
                            .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                            .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                        }
                    }
                }.padding(20)
            }
            .background(palette.elevated).navigationTitle("Settings")
            .onAppear {
                relayDraft = store.homeRelayAddr
                if !store.homeRelayAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    isAdvancedConnectionExpanded = true
                }
                Task {
                    await store.refreshFromRuntime()
                    if store.currentInviteUri.isEmpty {
                        await store.refreshInviteTicket()
                    }
                }
            }
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } } }
            .alert("Sign in with a Recovery Key?", isPresented: $showSignInWithRecoveryConfirm) {
                Button("Cancel", role: .cancel) {}
                Button("Continue", role: .destructive) {
                    showSignInWithRecoverySheet = true
                }
            } message: {
                Text("Signing in with a Recovery Key replaces the active account on this device. Make sure you've saved your current Recovery Key first.")
            }
            .sheet(isPresented: $showSignInWithRecoverySheet) {
                SignInWithRecoveryKeySheet(onSignedIn: {
                    showSignInWithRecoverySheet = false
                    dismiss()
                })
                .environmentObject(store)
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $store.showNotificationCategoriesSheet) {
                NotificationCategoriesSheet()
                    .environmentObject(store)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .alert(
                "Remove \(pendingRevokeDevice?.label ?? "this device")?",
                isPresented: Binding(
                    get: { pendingRevokeDevice != nil },
                    set: { if !$0 { pendingRevokeDevice = nil } }
                ),
                presenting: pendingRevokeDevice
            ) { device in
                Button("Cancel", role: .cancel) { pendingRevokeDevice = nil }
                Button("Remove", role: .destructive) {
                    let targetId = device.deviceId
                    pendingRevokeDevice = nil
                    Task { await store.revokeLinkedDevice(deviceId: targetId) }
                }
            } message: { device in
                let idNote = device.shortId.isEmpty ? "" : " (\(device.shortId))"
                Text("This device\(idNote) will no longer be able to access your account until you sign in again with your Recovery Key.")
            }
            .sheet(isPresented: $showBackupCodeSheet) { BackupCodeSettingsSheet().environmentObject(store).presentationDetents([.medium]).presentationDragIndicator(.visible) }
            .sheet(isPresented: $showExportBackupSheet) {
                ExportAccountBackupSheet()
                    .environmentObject(store)
                    .presentationDetents([.medium])
                    .presentationDragIndicator(.visible)
            }
            .fileImporter(
                isPresented: $showBackupFileImporter,
                allowedContentTypes: [.data],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    guard let url = urls.first else { return }
                    do {
                        let data = try readBackupFileData(from: url)
                        pendingImportBackupFile = PendingBackupImportFile(filename: url.lastPathComponent, data: data)
                    } catch {
                        store.showToast("Couldn't read that backup file.")
                    }
                case .failure:
                    break
                }
            }
            .sheet(item: $pendingImportBackupFile) { file in
                ImportAccountBackupSheet(file: file) {
                    pendingImportBackupFile = nil
                    dismiss()
                }
                .environmentObject(store)
                .presentationDetents([.medium])
                .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showMutedAccountsSheet) {
                MutedAccountsSheet(onSelectAccount: { rootId, peerId, handle, shortTag, displayName in
                    showMutedAccountsSheet = false
                    dismiss()
                    store.openAuthorProfile(peerId: peerId, handle: handle, shortTag: shortTag, displayName: displayName, rootId: rootId)
                })
                .environmentObject(store)
                .presentationDetents([.medium])
                .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showBlockedAccountsSheet) {
                BlockedAccountsSheet()
                    .environmentObject(store)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showCommunityReviewInboxSheet) {
                CommunityReviewSheet()
                    .environmentObject(store)
                    .presentationDetents([.large])
                    .presentationDragIndicator(.visible)
            }
        }
    }

    @ViewBuilder
    private var linkedDevicesSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Linked Devices").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkSecondary).padding(.horizontal, 4)
            VStack(spacing: 0) {
                if store.linkedDevices.isEmpty {
                    HStack(spacing: 12) {
                        Image(systemName: deviceSystemIcon(for: MyceliumStore.defaultDeviceLabel))
                            .font(.system(size: 18)).foregroundStyle(palette.brandPrimary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(MyceliumStore.defaultDeviceLabel).font(.system(size: 15.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                            Text(store.deviceId.isEmpty ? "This device" : "\(String(store.deviceId.prefix(8))) · This device")
                                .font(.system(size: 13)).foregroundStyle(palette.inkSecondary)
                        }
                        Spacer()
                    }.padding(.horizontal, 14).padding(.vertical, 12)
                } else {
                    ForEach(Array(store.linkedDevices.enumerated()), id: \.element.id) { index, device in
                        if index > 0 { Rectangle().fill(palette.hairline).frame(height: 1) }
                        linkedDeviceRow(device)
                    }
                }
            }.background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
        }
    }

    private func linkedDeviceRow(_ device: LinkedDeviceItem) -> some View {
        HStack(spacing: 12) {
            Image(systemName: deviceSystemIcon(for: device.label))
                .font(.system(size: 18)).foregroundStyle(device.isCurrent ? palette.brandPrimary : palette.inkSecondary)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(device.label.isEmpty ? "Device" : device.label)
                        .font(.system(size: 15.5, weight: .semibold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                    if device.isCurrent {
                        Text("This device")
                            .font(.system(size: 11.5, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                            .padding(.horizontal, 8).padding(.vertical, 2)
                            .background(Capsule().fill(palette.brandTint))
                    }
                }
                HStack(spacing: 6) {
                    if !device.shortId.isEmpty {
                        Text(device.shortId).font(.system(size: 12.5, design: .monospaced)).foregroundStyle(palette.inkSecondary)
                    }
                    if !device.isCurrent {
                        if !device.shortId.isEmpty {
                            Text("·").font(.system(size: 12.5)).foregroundStyle(palette.inkTertiary)
                        }
                        Circle()
                            .fill(device.online ? palette.onlineGreen : palette.inkTertiary)
                            .frame(width: 7, height: 7)
                        Text(device.online ? "Online" : "Offline")
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundStyle(device.online ? palette.onlineGreen : palette.inkSecondary)
                    }
                }
            }
            Spacer(minLength: 8)
            if !device.isCurrent && !device.revoked {
                Button("Remove", role: .destructive) {
                    pendingRevokeDevice = device
                }
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(palette.likeRose)
                .padding(.horizontal, 10).frame(minHeight: 34)
                .background(Capsule().stroke(palette.likeRose.opacity(0.35), lineWidth: 1))
                .buttonStyle(.plain)
            }
        }.padding(.horizontal, 14).padding(.vertical, 12)
    }

    private func deviceSystemIcon(for label: String) -> String {
        let lower = label.lowercased()
        if lower.contains("mac") || lower.contains("laptop") || lower.contains("desktop") { return "laptopcomputer" }
        if lower.contains("ipad") || lower.contains("tablet") { return "ipad" }
        return "iphone"
    }

    private func openSystemNotificationSettings() {
        #if os(iOS)
        if #available(iOS 16.0, *), let url = URL(string: UIApplication.openNotificationSettingsURLString) {
            UIApplication.shared.open(url)
        } else if let url = URL(string: UIApplication.openSettingsURLString) {
            UIApplication.shared.open(url)
        }
        #elseif os(macOS)
        if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
        #endif
    }

    private func settingsActionRow(icon: String, title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { settingsActionLabel(icon: icon, title: title) }.buttonStyle(.plain)
    }
    private func settingsActionLabel(icon: String, title: String) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon).font(.system(size: 18)).foregroundStyle(palette.brandPrimary)
            Text(title).font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
            Spacer()
            Image(systemName: "chevron.right").font(.system(size: 13, weight: .semibold)).foregroundStyle(palette.inkTertiary)
        }.padding(.horizontal, 14).padding(.vertical, 14).background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }
}

public struct NotificationCategoriesSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    public init() {}

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    ForEach(MyceliumNotificationSection.allCases) { section in
                        VStack(alignment: .leading, spacing: 8) {
                            Text(section.rawValue)
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundStyle(palette.inkSecondary)
                                .padding(.horizontal, 4)
                            VStack(spacing: 0) {
                                let items = MyceliumNotificationCategorySpec.categories(in: section)
                                ForEach(Array(items.enumerated()), id: \.element.id) { idx, spec in
                                    if idx > 0 {
                                        Rectangle().fill(palette.hairline).frame(height: 1)
                                    }
                                    HStack(spacing: 12) {
                                        Text(spec.title)
                                            .font(.system(size: 15.5, weight: .medium))
                                            .foregroundStyle(palette.inkPrimary)
                                        Spacer()
                                        Toggle(
                                            spec.title,
                                            isOn: Binding(
                                                get: { store.isNotificationCategoryEnabled(spec.id) },
                                                set: { store.setNotificationCategoryEnabled(spec.id, enabled: $0) }
                                            )
                                        )
                                        .labelsHidden()
                                        .tint(palette.brandPrimary)
                                    }
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 11)
                                }
                            }
                            .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                            .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                        }
                    }

                    Button {
                        openSystemNotificationSettings()
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "gear")
                                .font(.system(size: 17))
                                .foregroundStyle(palette.brandPrimary)
                            Text("Open System Notification Settings")
                                .font(.system(size: 15.5, weight: .semibold))
                                .foregroundStyle(palette.inkPrimary)
                            Spacer()
                            Image(systemName: "arrow.up.forward")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(palette.inkTertiary)
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 14)
                        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                }
                .padding(20)
            }
            .background(palette.elevated)
            .navigationTitle("Notification Settings")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private func openSystemNotificationSettings() {
        #if os(iOS)
        if #available(iOS 16.0, *), let url = URL(string: UIApplication.openNotificationSettingsURLString) {
            UIApplication.shared.open(url)
        } else if let url = URL(string: UIApplication.openSettingsURLString) {
            UIApplication.shared.open(url)
        }
        #elseif os(macOS)
        if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
        #endif
    }
}

private struct MyProfileQuickQrSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    let onOpenFullAddFriend: () -> Void
    @State private var isRotating = false

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    var body: some View {
        NavigationStack {
            VStack(spacing: 18) {
                VStack(spacing: 12) {
                    MyceliumAvatarView(
                        name: store.profile.displayName.isEmpty ? "You" : store.profile.displayName,
                        dataUrl: store.profile.avatarDataUrl,
                        colorHex: store.profile.avatarColorHex,
                        rootId: store.profile.rootId,
                        size: 52,
                        palette: palette
                    )
                    Text(store.profile.displayName.isEmpty ? "My Code" : store.profile.displayName)
                        .font(.system(size: 18, weight: .bold))
                        .foregroundStyle(Color(hex: 0x0F1419))
                    if let matrix = store.currentInviteQr {
                        MyceliumQrMatrixCanvasView(matrix: matrix, accessibilityLabelText: "Friend QR Code")
                            .frame(width: 215, height: 215)
                    } else {
                        RoundedRectangle(cornerRadius: 12)
                            .fill(Color(hex: 0xF7F9FB))
                            .frame(width: 215, height: 215)
                            .overlay(ProgressView())
                    }
                    Text("Ask a friend to scan with their camera")
                        .font(.system(size: 13))
                        .foregroundStyle(Color(hex: 0x536471))
                }
                .padding(20)
                .frame(maxWidth: .infinity)
                .background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg).fill(Color.white))
                .overlay(RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg).stroke(palette.hairline, lineWidth: 1))

                HStack(spacing: 10) {
                    ShareLink(item: store.composedViralInviteShareText()) {
                        Label("Share Invite", systemImage: "square.and.arrow.up")
                            .font(.system(size: 14.5, weight: .bold))
                            .foregroundStyle(Color.white)
                            .frame(maxWidth: .infinity, minHeight: 44)
                            .background(Capsule().fill(palette.brandPrimary))
                    }
                    .buttonStyle(.plain)

                    Button {
                        onOpenFullAddFriend()
                    } label: {
                        Label("Scan Code", systemImage: "qrcode.viewfinder")
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(palette.brandPrimary)
                            .frame(maxWidth: .infinity, minHeight: 44)
                            .background(Capsule().fill(palette.brandTint))
                    }
                    .buttonStyle(.plain)
                }

                Button {
                    guard !isRotating else { return }
                    isRotating = true
                    Task {
                        _ = await store.rotateInviteTicket()
                        isRotating = false
                    }
                } label: {
                    HStack(spacing: 6) {
                        if isRotating { ProgressView().controlSize(.small) }
                        else { Image(systemName: "arrow.triangle.2.circlepath").font(.system(size: 13, weight: .semibold)) }
                        Text(isRotating ? "Rotating..." : "Rotate Code")
                            .font(.system(size: 13.5, weight: .semibold))
                    }
                    .foregroundStyle(palette.inkSecondary)
                }
                .buttonStyle(.plain)
                .disabled(isRotating)

                Spacer(minLength: 0)
            }
            .padding(20)
            .background(palette.elevated)
            .qrScannerFriendlyBrightness(active: true)
            .navigationTitle("My QR Code")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } } }
            .task {
                if store.currentInviteUri.isEmpty {
                    await store.refreshInviteTicket()
                }
            }
        }
    }
}

private struct SignInWithRecoveryKeySheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    var onSignedIn: () -> Void = {}

    @State private var recoveryKeyInput = ""
    @State private var deviceNameInput = MyceliumStore.defaultDeviceLabel
    @State private var customRelayInput = ""
    @State private var showAdvancedRelay = false
    @State private var isSigningIn = false
    @State private var errorText: String?

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var canSubmit: Bool {
        !recoveryKeyInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !isSigningIn
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Enter your Recovery Key to restore or switch to that account on this device.")
                        .font(.system(size: 14))
                        .foregroundStyle(palette.inkSecondary)

                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Recovery Key").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                            Spacer()
                            Button {
                                #if canImport(UIKit)
                                if let s = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty {
                                    recoveryKeyInput = s
                                    errorText = nil
                                }
                                #elseif canImport(AppKit)
                                if let s = NSPasteboard.general.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty {
                                    recoveryKeyInput = s
                                    errorText = nil
                                }
                                #endif
                            } label: {
                                Label("Paste", systemImage: "doc.on.clipboard")
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .foregroundStyle(palette.brandPrimary)
                                    .padding(.horizontal, 12)
                                    .frame(minHeight: 30)
                                    .background(Capsule().fill(palette.brandTint))
                            }
                            .buttonStyle(.plain)
                        }
                        TextField("MYC-...", text: $recoveryKeyInput)
                            .textFieldStyle(.plain)
                            .font(.system(size: 15, design: .monospaced))
                            .autocorrectionDisabled(true)
                            #if os(iOS)
                            .textInputAutocapitalization(.characters)
                            #endif
                            .padding(12)
                            .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                            .foregroundStyle(palette.inkPrimary)
                            .onChange(of: recoveryKeyInput) { _ in errorText = nil }
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Device Name").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                        TextField(MyceliumStore.defaultDeviceLabel, text: $deviceNameInput)
                            .textFieldStyle(.plain)
                            .padding(12)
                            .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                            .foregroundStyle(palette.inkPrimary)
                    }

                    DisclosureGroup("Advanced connection", isExpanded: $showAdvancedRelay) {
                        TextField("relay.example.com#code", text: $customRelayInput)
                            .textFieldStyle(.plain)
                            .font(.system(size: 14))
                            .autocorrectionDisabled(true)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .padding(12)
                            .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                            .foregroundStyle(palette.inkPrimary)
                            .padding(.top, 8)
                    }
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(palette.inkSecondary)

                    if let errorText {
                        Text(errorText)
                            .font(.system(size: 13))
                            .foregroundStyle(palette.likeRose)
                    }

                    Button {
                        guard canSubmit else { return }
                        isSigningIn = true
                        errorText = nil
                        Task {
                            let ok = await store.restoreProfileBackup(
                                recoveryCode: recoveryKeyInput,
                                deviceLabel: deviceNameInput,
                                customRelay: customRelayInput
                            )
                            isSigningIn = false
                            if ok {
                                store.showToast("Signed in with Recovery Key")
                                onSignedIn()
                            } else {
                                errorText = store.lastRestoreError ?? "Check your Recovery Key and try again."
                            }
                        }
                    } label: {
                        Group {
                            if isSigningIn { ProgressView().tint(Color.white) }
                            else { Text("Sign In").font(.system(size: 15, weight: .bold)).foregroundStyle(Color.white) }
                        }
                        .frame(maxWidth: .infinity, minHeight: 46)
                        .background(Capsule().fill(canSubmit ? palette.brandPrimary : palette.inkTertiary))
                    }
                    .buttonStyle(.plain)
                    .disabled(!canSubmit)
                }
                .padding(20)
            }
            .background(palette.elevated)
            .navigationTitle("Sign In with Recovery Key")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
    }
}

private struct EditProfileModalSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""; @State private var bio = ""
    var body: some View {
        NavigationStack {
            Form { Section("Profile") { TextField("Your Name", text: $name); TextField("Bio", text: $bio, axis: .vertical) } }
                .navigationTitle("Edit Profile").onAppear { name = store.profile.displayName; bio = store.profile.bio }
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Save Changes") { let n = name; let b = bio; dismiss(); Task { await store.updateProfileDetails(displayName: n, bio: b) } }
                            .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
        }
    }
}

private struct BackupCodeSettingsSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var revealedCode: String?
    @State private var copied = false
    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 16) {
                Text("Use your Recovery Key to sign in on another phone or computer, or to recover your account if you lose this device.")
                    .font(.system(size: 15)).foregroundStyle(palette.inkSecondary)
                if let code = revealedCode {
                    ScreenshotProtectedCodeLabel(code: code, palette: palette).frame(minHeight: 72)
                    HStack(spacing: 12) {
                        Button {
                            #if canImport(UIKit)
                            UIPasteboard.general.string = code
                            #elseif canImport(AppKit)
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(code, forType: .string)
                            #endif
                            copied = true
                        } label: {
                            Label(copied ? "Copied" : "Copy Recovery Key", systemImage: copied ? "checkmark" : "doc.on.doc")
                                .font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white)
                                .padding(.horizontal, 16).frame(minHeight: 40)
                                .background(Capsule().fill(palette.brandPrimary))
                        }.buttonStyle(.plain)
                        Button("Hide Recovery Key") { revealedCode = nil; copied = false }
                            .font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkSecondary)
                    }
                } else {
                    Button { Task { revealedCode = await store.fetchRecoveryCodeAuthorized() } } label: {
                        Text("Show Recovery Key").font(.system(size: 15, weight: .bold)).foregroundStyle(Color.white)
                            .frame(maxWidth: .infinity, minHeight: 48).background(Capsule().fill(palette.brandPrimary))
                    }.buttonStyle(.plain)
                }
                Spacer()
            }.padding(20).background(palette.elevated).navigationTitle("Recovery Key")
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { revealedCode = nil; copied = false; dismiss() } } }
        }
    }
}

private struct MutedAccountEntry: Identifiable {
    let id: String
    let rootId: String
    let peerId: String
    let handle: String
    let shortTag: String
    let displayName: String
}

private struct MutedAccountsSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    var onSelectAccount: ((String, String, String, String, String) -> Void)? = nil
    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    private var entries: [MutedAccountEntry] {
        var list: [MutedAccountEntry] = []
        var coveredHandles = Set<String>()
        for rid in store.mutedRootIds.sorted() {
            let match = store.friends.first(where: { $0.rootId.lowercased() == rid || $0.id.lowercased() == rid })
            let handle = match?.handle ?? ""
            let tag = match?.shortTag ?? String(rid.prefix(4))
            let displayName = match?.displayName ?? (handle.isEmpty ? "#\(tag)" : handle)
            if !handle.isEmpty { coveredHandles.insert(handle.lowercased()) }
            list.append(MutedAccountEntry(
                id: "rid:\(rid)",
                rootId: rid,
                peerId: match?.id ?? "",
                handle: handle,
                shortTag: tag,
                displayName: displayName
            ))
        }
        for handle in store.mutedHandles.sorted() where !coveredHandles.contains(handle.lowercased()) {
            let match = store.friends.first(where: { $0.handle.caseInsensitiveCompare(handle) == .orderedSame })
            list.append(MutedAccountEntry(
                id: "h:\(handle)",
                rootId: match?.rootId ?? "",
                peerId: match?.id ?? "",
                handle: handle,
                shortTag: match?.shortTag ?? "",
                displayName: match?.displayName ?? handle
            ))
        }
        return list
    }

    var body: some View {
        NavigationStack {
            Group {
                if entries.isEmpty {
                    VStack(spacing: 10) {
                        Text("No muted accounts").font(.system(size: 17, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                        Text("Accounts you mute won't appear in your Home feed.").font(.system(size: 14)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center)
                    }.padding(24)
                } else {
                    List {
                        ForEach(entries) { entry in
                            HStack {
                                Button {
                                    if let onSelectAccount {
                                        onSelectAccount(entry.rootId, entry.peerId, entry.handle, entry.shortTag, entry.displayName)
                                    } else {
                                        dismiss()
                                        store.openAuthorProfile(peerId: entry.peerId, handle: entry.handle, shortTag: entry.shortTag, displayName: entry.displayName, rootId: entry.rootId)
                                    }
                                } label: {
                                    if entry.handle.isEmpty {
                                        Text(entry.displayName)
                                            .font(.system(size: 15, weight: .medium))
                                            .foregroundStyle(palette.inkPrimary)
                                    } else {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(entry.displayName)
                                                .font(.system(size: 15, weight: .medium))
                                                .foregroundStyle(palette.inkPrimary)
                                            MyceliumHandleText(handle: entry.handle, shortTag: entry.shortTag)
                                                .font(.system(size: 13))
                                        }
                                    }
                                }.buttonStyle(.plain)
                                Spacer()
                                Button("Unmute") {
                                    store.toggleMute(handle: entry.handle, rootId: entry.rootId, peerId: entry.peerId)
                                }.foregroundStyle(palette.brandPrimary)
                            }
                        }
                    }
                }
            }.navigationTitle("Muted Accounts").toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } } }
        }
    }
}

private struct WallNoteActionTarget: Identifiable {
    let id: String
    let note: MyceliumWallNote
    let targetPeerId: String
}

private struct EditWallNoteSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    let note: MyceliumWallNote
    let targetPeerId: String
    @State private var draftText: String

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var canSave: Bool { !draftText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    init(note: MyceliumWallNote, targetPeerId: String) {
        self.note = note
        self.targetPeerId = targetPeerId
        _draftText = State(initialValue: note.text)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    TextField("Edit wall note...", text: $draftText, axis: .vertical)
                        .font(.system(size: 16)).lineLimit(3...10).textFieldStyle(.plain)
                        .padding(14)
                        .background(RoundedRectangle(cornerRadius: 14).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1))
                        .foregroundStyle(palette.inkPrimary)
                    MentionAutocompleteBar(text: $draftText, friends: store.friends, palette: palette)
                }.padding(20)
            }
            .background(palette.elevated)
            .navigationTitle("Edit Wall Note")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        let text = draftText
                        dismiss()
                        Task { await store.editWallPost(wallPostId: note.id, targetPeerId: targetPeerId, body: text) }
                    }.disabled(!canSave)
                }
            }
        }
    }
}

struct PendingBackupImportFile: Identifiable {
    let id = UUID()
    let filename: String
    let data: Data
}

func readBackupFileData(from url: URL) throws -> Data {
    let didAccess = url.startAccessingSecurityScopedResource()
    defer {
        if didAccess { url.stopAccessingSecurityScopedResource() }
    }
    return try Data(contentsOf: url)
}

private struct ExportAccountBackupSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    @State private var passphrase = ""
    @State private var confirmPassphrase = ""
    @State private var isExporting = false
    @State private var errorMessage: String?
    @State private var exportDocument: MyceliumBackupDocument?
    @State private var exportFilename = "mycelium-backup.mycbak"
    @State private var showFileExporter = false

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var canExport: Bool {
        passphrase.count >= 8 && passphrase == confirmPassphrase && !isExporting
    }

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                Text("Save a password-protected copy of your account, friends, and messages as an encrypted backup file.")
                    .font(.system(size: 14))
                    .foregroundStyle(palette.inkSecondary)

                VStack(alignment: .leading, spacing: 6) {
                    Text("Backup password").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                    SecureField("At least 8 characters", text: $passphrase)
                        .textFieldStyle(.plain)
                        .padding(12)
                        .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                        .foregroundStyle(palette.inkPrimary)
                        .onChange(of: passphrase) { _ in errorMessage = nil }
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("Confirm password").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                    SecureField("Re-enter password", text: $confirmPassphrase)
                        .textFieldStyle(.plain)
                        .padding(12)
                        .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                        .foregroundStyle(palette.inkPrimary)
                        .onChange(of: confirmPassphrase) { _ in errorMessage = nil }
                }

                if !confirmPassphrase.isEmpty && passphrase != confirmPassphrase {
                    Text("Passwords do not match.")
                        .font(.system(size: 13))
                        .foregroundStyle(palette.likeRose)
                } else if let errorMessage {
                    Text(errorMessage)
                        .font(.system(size: 13))
                        .foregroundStyle(palette.likeRose)
                }

                Button {
                    guard canExport else { return }
                    isExporting = true
                    errorMessage = nil
                    let pw = passphrase
                    Task {
                        let outcome = await store.exportAccountBackup(passphrase: pw)
                        isExporting = false
                        if let exported = outcome.result {
                            exportFilename = exported.filename
                            exportDocument = MyceliumBackupDocument(data: exported.data)
                            showFileExporter = true
                        } else {
                            errorMessage = outcome.error ?? "Couldn't export backup file."
                        }
                    }
                } label: {
                    Group {
                        if isExporting {
                            ProgressView().tint(Color.white)
                        } else {
                            Text("Export Backup File")
                                .font(.system(size: 15, weight: .bold))
                                .foregroundStyle(Color.white)
                        }
                    }
                    .frame(maxWidth: .infinity, minHeight: 46)
                    .background(Capsule().fill(canExport ? palette.brandPrimary : palette.inkTertiary))
                }
                .buttonStyle(.plain)
                .disabled(!canExport)

                Spacer()
            }
            .padding(20)
            .background(palette.elevated)
            .navigationTitle("Export Backup File")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
            .fileExporter(
                isPresented: $showFileExporter,
                document: exportDocument ?? MyceliumBackupDocument(),
                contentType: .data,
                defaultFilename: exportFilename
            ) { result in
                switch result {
                case .success:
                    store.showToast("Backup file saved")
                    dismiss()
                case .failure:
                    errorMessage = "Couldn't save the backup file."
                }
            }
        }
    }
}

struct ImportAccountBackupSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    let file: PendingBackupImportFile
    var customRelay: String = ""
    var onImported: () -> Void = {}

    @State private var passphrase = ""
    @State private var isImporting = false
    @State private var errorMessage: String?

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var canImport: Bool {
        !passphrase.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !isImporting
    }

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 10) {
                    Image(systemName: "doc.fill")
                        .font(.system(size: 18))
                        .foregroundStyle(palette.brandPrimary)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(file.filename)
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(palette.inkPrimary)
                            .lineLimit(1)
                        Text("Enter the password you used when exporting this backup.")
                            .font(.system(size: 12.5))
                            .foregroundStyle(palette.inkSecondary)
                    }
                    Spacer()
                }
                .padding(12)
                .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))

                VStack(alignment: .leading, spacing: 6) {
                    Text("Backup password").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                    SecureField("Enter backup password", text: $passphrase)
                        .textFieldStyle(.plain)
                        .padding(12)
                        .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                        .foregroundStyle(palette.inkPrimary)
                        .onChange(of: passphrase) { _ in errorMessage = nil }
                }

                if let errorMessage {
                    Text(errorMessage)
                        .font(.system(size: 13))
                        .foregroundStyle(palette.likeRose)
                }

                Button {
                    guard canImport else { return }
                    isImporting = true
                    errorMessage = nil
                    let pw = passphrase
                    let rawData = file.data
                    let relay = customRelay
                    Task {
                        let outcome = await store.importAccountBackup(passphrase: pw, data: rawData, customRelay: relay)
                        isImporting = false
                        if outcome.ok {
                            dismiss()
                            onImported()
                        } else {
                            errorMessage = outcome.error ?? "Couldn't open that backup file. Check your password and try again."
                        }
                    }
                } label: {
                    Group {
                        if isImporting {
                            ProgressView().tint(Color.white)
                        } else {
                            Text("Import Backup File")
                                .font(.system(size: 15, weight: .bold))
                                .foregroundStyle(Color.white)
                        }
                    }
                    .frame(maxWidth: .infinity, minHeight: 46)
                    .background(Capsule().fill(canImport ? palette.brandPrimary : palette.inkTertiary))
                }
                .buttonStyle(.plain)
                .disabled(!canImport)

                Spacer()
            }
            .padding(20)
            .background(palette.elevated)
            .navigationTitle("Import Backup File")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
    }
}

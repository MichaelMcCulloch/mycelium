// SPDX-License-Identifier: AGPL-3.0-or-later
// HomeFeedView — Filter Tabs, Post Cards, & Composer

import AVKit
import PhotosUI
import SwiftUI
import UniformTypeIdentifiers

public struct HomeFeedView: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    let onOpenAddFriend: () -> Void, onOpenComposePost: () -> Void, onOpenSettings: () -> Void, onToggleSearch: () -> Void
    let isSearchActive: Bool

    @State private var selectedFilter: MyceliumFeedFilter = .following
    @State private var repostMenuPost: MyceliumFeedPost?
    @State private var quoteTargetPost: MyceliumFeedPost?
    @State private var shareSheetPost: MyceliumFeedPost?
    @State private var editTargetPost: MyceliumFeedPost?
    @State private var deleteTargetPost: MyceliumFeedPost?

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var visibleFilters: [MyceliumFeedFilter] {
        store.localBoardOptedIn ? [.following, .friends, .local] : [.following, .friends]
    }
    private var filteredPosts: [MyceliumFeedPost] {
        store.visiblePosts.filter { $0.matches(filter: selectedFilter, localBoardOptedIn: store.localBoardOptedIn) }
    }

    public var body: some View {
        VStack(spacing: 0) {
            MyceliumTopAppBar(palette: palette, isSearchActive: isSearchActive, onToggleSearch: onToggleSearch,
                              onOpenAddFriend: onOpenAddFriend, onOpenSettings: onOpenSettings, onOpenComposePost: onOpenComposePost)

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(visibleFilters) { filter in
                        let isSelected = (filter == selectedFilter)
                        Button { selectedFilter = filter } label: {
                            VStack(spacing: 8) {
                                HStack(spacing: 5) {
                                    if filter == .local {
                                        Image(systemName: "wave.3.right")
                                            .font(.system(size: 12, weight: .semibold))
                                    }
                                    Text(filter.rawValue).font(.system(size: 13.5, weight: isSelected ? .bold : .medium))
                                }
                                .foregroundStyle(isSelected ? palette.inkPrimary : palette.inkSecondary)
                                .lineLimit(1).fixedSize(horizontal: true, vertical: false)
                                Capsule().fill(isSelected ? palette.brandPrimary : Color.clear).frame(height: 3)
                            }.padding(.horizontal, 10).padding(.top, 10)
                        }.buttonStyle(.plain)
                    }
                }.padding(.horizontal, 12)
            }.background(palette.canvas)
            .onChange(of: store.localBoardOptedIn) { optedIn in
                if !optedIn && selectedFilter == .local {
                    selectedFilter = .following
                }
            }
            Rectangle().fill(palette.hairline).frame(height: 1)

            ScrollView {
                LazyVStack(spacing: 0) {
                    if store.visiblePosts.isEmpty && selectedFilter != .local {
                        cleanSlateHomeEmptyState
                    } else if filteredPosts.isEmpty {
                        VStack(spacing: 8) {
                            Text(selectedFilter == .local ? "Nothing on the Local board yet" : "No matching posts")
                                .font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                            Text(selectedFilter == .local
                                 ? "Posts shared with nearby people appear here without connecting first."
                                 : "Try switching tabs above or clearing your search.")
                                .font(.system(size: 14)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center)
                            if selectedFilter == .local {
                                Button(action: onOpenComposePost) {
                                    Label("Post Nearby", systemImage: "square.and.pencil")
                                        .font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white)
                                        .padding(.horizontal, 16).frame(minHeight: 40).background(Capsule().fill(palette.brandPrimary))
                                }.buttonStyle(.plain).padding(.top, 6)
                            }
                        }.padding(.vertical, 48).padding(.horizontal, 24)
                    } else {
                        ForEach(filteredPosts) { post in
                            PostCardView(
                                post: post, palette: palette, reduceMotion: reduceMotion,
                                onOpenThread: { store.openPostThread(post) }, onOpenQuotedPost: { store.openPostThreadById($0) },
                                onOpenAuthorProfile: {
                                    guard !post.isPseudonymous else { return }
                                    store.openAuthorProfile(peerId: post.peerId, handle: post.handle, shortTag: post.shortTag, displayName: post.resolvedAuthorName, avatarDataUrl: post.avatarDataUrl, rootId: post.rootId)
                                },
                                onOpenMedia: { store.lightboxMediaUrl = $0 }, onToggleLike: { store.toggleLike(postId: post.id) },
                                onOpenRepost: { repostMenuPost = post }, onOpenShare: { shareSheetPost = post },
                                onMuteAuthor: { store.toggleMute(handle: post.handle, rootId: post.rootId, peerId: post.peerId) },
                                onBlockPurgeLocal: post.isLocal ? {
                                    Task { await store.localActorBlockPurge(postId: post.id, principalId: post.pseudonymPrincipalId) }
                                } : nil,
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
                }
            }
        }
        .background(palette.canvas)
        .onChange(of: store.modalDismissEpoch) { _ in
            repostMenuPost = nil
            quoteTargetPost = nil
            shareSheetPost = nil
            editTargetPost = nil
            deleteTargetPost = nil
        }
        .modifier(PostInteractionSheetsModifier(repostMenuPost: $repostMenuPost, quoteTargetPost: $quoteTargetPost, shareSheetPost: $shareSheetPost))
        .sheet(item: $editTargetPost) { target in
            EditPostSheet(post: target).environmentObject(store).presentationDetents([.medium]).presentationDragIndicator(.visible)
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
    }

    private var cleanSlateHomeEmptyState: some View {
        VStack(spacing: 12) {
            Circle().fill(palette.brandTint).frame(width: 56, height: 56)
                .overlay(Image(systemName: "bubble.left.and.bubble.right.fill").font(.system(size: 24)).foregroundStyle(palette.brandPrimary))
            Text("Your timeline is ready").font(.system(size: 20, weight: .bold)).foregroundStyle(palette.inkPrimary).multilineTextAlignment(.center)
            Text("Share your first post or add a friend with a QR code.").font(.system(size: 14)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center)
            HStack(spacing: 10) {
                Button(action: onOpenAddFriend) {
                    Label("Add a Friend", systemImage: "qrcode").font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                        .padding(.horizontal, 16).frame(minHeight: 40).background(Capsule().stroke(palette.hairline, lineWidth: 1))
                }.buttonStyle(.plain)
                Button(action: onOpenComposePost) {
                    Label("New Post", systemImage: "square.and.pencil").font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white)
                        .padding(.horizontal, 16).frame(minHeight: 40).background(Capsule().fill(palette.brandPrimary))
                }.buttonStyle(.plain)
            }.padding(.top, 4)
        }
        .padding(24).frame(maxWidth: .infinity)
        .background(RoundedRectangle(cornerRadius: 22).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 22).stroke(palette.hairline, lineWidth: 1))
        .padding(.horizontal, 16).padding(.vertical, 24)
    }
}

public struct NewPostComposerSheet: View {
    public enum Destination: Hashable {
        case friends
        case publicRing
        case group(id: String, title: String)
        case local
    }

    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    var quotingPost: MyceliumFeedPost? = nil
    var initialGroupId: String? = nil
    var initialIsLocal: Bool = false

    @State private var postBody = ""
    @State private var destination: Destination = .friends
    @State private var postPseudonymously: Bool = true
    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var selectedAttachment: MyceliumPendingAttachment?

    public init(quotingPost: MyceliumFeedPost? = nil, initialGroupId: String? = nil, initialIsLocal: Bool = false) {
        self.quotingPost = quotingPost
        self.initialGroupId = initialGroupId
        self.initialIsLocal = initialIsLocal
    }

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var canShare: Bool { !postBody.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || selectedAttachment != nil || quotingPost != nil }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    HStack(alignment: .top, spacing: 12) {
                        MyceliumAvatarView(name: store.profile.displayName.isEmpty ? "You" : store.profile.displayName, dataUrl: store.profile.avatarDataUrl, colorHex: store.profile.avatarColorHex, rootId: store.profile.rootId, size: 40, palette: palette)
                        TextField(quotingPost != nil ? "Add your comment..." : "Share a moment with your circle…", text: $postBody, axis: .vertical)
                            .font(.system(size: 16)).lineLimit(4...10).textFieldStyle(.plain).foregroundStyle(palette.inkPrimary)
                    }
                    MentionAutocompleteBar(text: $postBody, friends: store.friends, palette: palette)
                    if let quotingPost { QuotedPostCardView(quoted: quotingPost.toQuotedPreview(), palette: palette, onTap: {}) }
                    if let attachment = selectedAttachment {
                        ZStack(alignment: .topTrailing) {
                            if attachment.kind == "video" {
                                MyceliumVideoPlayerView(
                                    data: attachment.data,
                                    mime: attachment.mime,
                                    filename: attachment.filename,
                                    maxHeight: 200,
                                    cornerRadius: MyceliumTokens.radiusLg,
                                    palette: palette
                                )
                            } else {
                                MyceliumCachedImage(data: attachment.data) {
                                    $0.resizable().scaledToFill().frame(maxWidth: .infinity, maxHeight: 200).clipped().clipShape(RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg))
                                } placeholder: {
                                    RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg).fill(palette.subtle).frame(maxWidth: .infinity, height: 140)
                                }
                            }
                            Button { selectedAttachment = nil; selectedPhotoItem = nil } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.system(size: 22))
                                    .foregroundStyle(Color.white)
                                    .shadow(radius: 2)
                                    .padding(8)
                            }.buttonStyle(.plain).accessibilityLabel("Remove attachment")
                        }
                    }
                    PhotosPicker(selection: $selectedPhotoItem, matching: .any(of: [.images, .videos])) {
                        Label(selectedAttachment == nil ? "Add Photo or Video" : "Change Photo or Video", systemImage: "photo")
                            .font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                            .padding(.horizontal, 14).frame(minHeight: MyceliumTokens.minHitTarget).background(Capsule().fill(palette.brandTint))
                    }.buttonStyle(.plain).onChange(of: selectedPhotoItem) { item in
                        guard let item else { return }
                        Task {
                            switch await MyceliumMediaHelpers.loadPickedAttachmentOutcome(from: item) {
                            case .loaded(let loaded):
                                selectedAttachment = loaded
                            case .tooLarge:
                                store.showToast("File is too large (max 64 MB).")
                            case .failed:
                                store.showToast("Couldn't load that item.")
                            }
                        }
                    }
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            destinationChip(.friends, icon: "person.2.fill", label: "Friends")
                            if quotingPost == nil {
                                destinationChip(.publicRing, icon: "globe", label: "Public")
                                ForEach(store.groups) { grp in
                                    destinationChip(.group(id: grp.id, title: grp.title), icon: "person.3.fill", label: grp.title)
                                }
                                if store.localBoardOptedIn {
                                    destinationChip(.local, icon: "wave.3.right", label: "Local")
                                }
                            }
                        }
                    }
                    if case .local = destination {
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Post pseudonymously")
                                    .font(.system(size: 14.5, weight: .semibold))
                                    .foregroundStyle(palette.inkPrimary)
                                Text("Hide your handle on this nearby post.")
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(palette.inkSecondary)
                            }
                            Spacer()
                            Toggle("", isOn: $postPseudonymously)
                                .labelsHidden()
                                .tint(palette.brandPrimary)
                        }
                        .padding(.horizontal, 12).padding(.vertical, 10)
                        .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                    }
                }.padding(20)
            }
            .onAppear {
                postPseudonymously = store.localDefaultPseudonymous
                if initialIsLocal && store.localBoardOptedIn {
                    destination = .local
                } else if let gid = initialGroupId, let grp = store.groups.first(where: { $0.id == gid }) {
                    destination = .group(id: grp.id, title: grp.title)
                }
            }
            .background(palette.elevated).navigationTitle(quotingPost != nil ? "Quote Post" : "New Post")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Share") {
                        let text = postBody; let media = selectedAttachment; let repostId = quotingPost?.id
                        let chosenDest = destination; let pseudo = postPseudonymously
                        dismiss()
                        Task {
                            switch chosenDest {
                            case .friends:
                                await store.publishPost(
                                    body: text,
                                    ring: MyceliumVisibilityRingSpec.friends.code,
                                    photoData: media?.data,
                                    mediaFilename: media?.filename ?? "photo.jpg",
                                    mediaMime: media?.mime,
                                    repostOfId: repostId
                                )
                            case .publicRing:
                                await store.publishPost(
                                    body: text,
                                    ring: MyceliumVisibilityRingSpec.publicRing.code,
                                    photoData: media?.data,
                                    mediaFilename: media?.filename ?? "photo.jpg",
                                    mediaMime: media?.mime,
                                    repostOfId: repostId
                                )
                            case .group(let gid, _):
                                await store.publishPost(
                                    body: text,
                                    ring: MyceliumVisibilityRingSpec.friends.code,
                                    photoData: media?.data,
                                    mediaFilename: media?.filename ?? "photo.jpg",
                                    mediaMime: media?.mime,
                                    repostOfId: repostId,
                                    groupId: gid
                                )
                            case .local:
                                _ = await store.localPostPublish(
                                    body: text,
                                    pseudonymous: pseudo,
                                    photoData: media?.data,
                                    mediaFilename: media?.filename ?? "photo.jpg",
                                    mediaMime: media?.mime
                                )
                            }
                        }
                    }.disabled(!canShare)
                }
            }
        }
    }

    private func destinationChip(_ dest: Destination, icon: String, label: String) -> some View {
        let selected = destination == dest
        return Button { destination = dest } label: {
            HStack(spacing: 5) {
                Image(systemName: icon).font(.system(size: 12, weight: .semibold))
                Text(label).font(.system(size: 13, weight: .semibold)).lineLimit(1).fixedSize(horizontal: true, vertical: false)
            }
            .foregroundStyle(selected ? palette.brandPrimary : palette.inkSecondary)
            .padding(.horizontal, 12).frame(height: 34)
            .background(Capsule().fill(selected ? palette.brandTint : palette.subtle))
        }.buttonStyle(.plain)
    }
}

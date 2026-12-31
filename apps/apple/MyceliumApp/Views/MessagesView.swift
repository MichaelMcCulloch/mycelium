// SPDX-License-Identifier: AGPL-3.0-or-later
// MessagesView — Thin Presenter Over Rust-Sorted Inbox & HLC-Ordered Message Threads

import AVKit
import PhotosUI
import SwiftUI
import UniformTypeIdentifiers
#if canImport(UIKit)
import UIKit
#endif

public struct MessagesView: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var explicitConversationId: String? = nil
    let onOpenAddFriend: () -> Void
    var onOpenSettings: () -> Void = {}, onToggleSearch: () -> Void = {}, isSearchActive: Bool = false

    private enum ComposerMode: Equatable {
        case normal
        case replying(conversationId: String, message: MyceliumChatMessage)
        case editing(conversationId: String, message: MyceliumChatMessage, priorDraft: String)
    }

    @State private var draftsByConversationId: [String: String] = [:]
    @State private var attachmentsByConversationId: [String: MyceliumPendingAttachment] = [:]
    @State private var composerMode: ComposerMode = .normal
    @State private var deleteTargetMessage: MyceliumChatMessage?
    @State private var deliveryInfoMessage: MyceliumChatMessage?
    @State private var deleteTargetConversation: MyceliumConversation?
    @State private var activeReactionTargetId: String?
    @State private var emojiPickerTargetMessage: MyceliumChatMessage?
    @State private var showNewChatSheet = false
    @State private var selectedMediaItem: PhotosPickerItem?
    @State private var showPhotoVideoPicker = false
    @State private var showAttachSheet = false
    @State private var showFileImporter = false
    @State private var pendingFileImporterTask: Task<Void, Never>?
    @State private var isParticipantsExpanded = false
    @State private var isEventAttendeesExpanded = false
    @State private var isArchivedExpanded = false
    @State private var selectedChannelFilter: MyceliumMessagesFilter = .all
    @State private var trustMenuState = NegativeTrustMenuState()
    @State private var isNearBottom = true
    @State private var lastScrolledChannelId = ""

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var hasFriends: Bool { store.friends.contains(where: \.isFriend) }
    private var filteredConversations: [MyceliumConversation] { store.conversations.filter(matchesChannelFilter) }
    private var filteredArchivedConversations: [MyceliumConversation] { store.archivedConversations.filter(matchesChannelFilter) }
    private func matchesChannelFilter(_ conv: MyceliumConversation) -> Bool {
        switch selectedChannelFilter {
        case .all: return true
        case .dms: return isDmConversation(conv)
        case .groups: return isGroupConversation(conv)
        case .events: return isEventConversation(conv)
        }
    }
    private var activeChannelId: String { explicitConversationId ?? store.selectedConversationId }
    private var activeConversation: MyceliumConversation? { store.conversation(for: activeChannelId) }
    private var activeEditingMessage: MyceliumChatMessage? {
        if case .editing(let cid, let msg, _) = composerMode, cid == activeChannelId {
            return msg
        }
        return nil
    }
    private var activeReplyingMessage: MyceliumChatMessage? {
        if case .replying(let cid, let msg) = composerMode, cid == activeChannelId {
            return msg
        }
        return nil
    }
    private var activePendingAttachment: MyceliumPendingAttachment? {
        activeChannelId.isEmpty ? nil : attachmentsByConversationId[activeChannelId]
    }
    private func setDraft(_ text: String, for conversationId: String) {
        guard !conversationId.isEmpty else { return }
        if text.isEmpty {
            draftsByConversationId.removeValue(forKey: conversationId)
        } else {
            draftsByConversationId[conversationId] = text
        }
    }
    private var composerDraftBinding: Binding<String> {
        let cid = activeChannelId
        return Binding(
            get: { cid.isEmpty ? "" : (draftsByConversationId[cid] ?? "") },
            set: { next in setDraft(next, for: cid) }
        )
    }
    private func resetTransientThreadInteractionState() {
        if case .editing(let editCid, _, let priorDraft) = composerMode {
            setDraft(priorDraft, for: editCid)
        }
        composerMode = .normal
        deleteTargetMessage = nil
        deliveryInfoMessage = nil
        activeReactionTargetId = nil
        emojiPickerTargetMessage = nil
        selectedMediaItem = nil
        pendingFileImporterTask?.cancel()
        pendingFileImporterTask = nil
        isParticipantsExpanded = false
        isEventAttendeesExpanded = false
    }
    private var isActiveConversationPersisted: Bool {
        guard !activeChannelId.isEmpty else { return false }
        return store.conversations.contains(where: { $0.id == activeChannelId })
            || store.archivedConversations.contains(where: { $0.id == activeChannelId })
    }
    private var channelMessages: [MyceliumChatMessage] { activeChannelId.isEmpty ? [] : store.chatMessages.filter { $0.channel == activeChannelId } }

    private var shouldShowThreadView: Bool {
        if let explicitConversationId, !explicitConversationId.isEmpty { return true }
        if case .chatThread = store.navStack.current, !activeChannelId.isEmpty { return true }
        return false
    }

    public var body: some View {
        VStack(spacing: 0) {
            if shouldShowThreadView { threadView } else { inboxListView }
        }
        .background(palette.canvas)
        .onChange(of: store.modalDismissEpoch) { _ in
            pendingFileImporterTask?.cancel()
            pendingFileImporterTask = nil
            showNewChatSheet = false
            trustMenuState.clearAll()
            deliveryInfoMessage = nil
            emojiPickerTargetMessage = nil
            showAttachSheet = false
            showFileImporter = false
            showPhotoVideoPicker = false
            deleteTargetMessage = nil
            deleteTargetConversation = nil
        }
        .onChange(of: activeChannelId) { _ in
            resetTransientThreadInteractionState()
        }
        .onChange(of: store.selectedConversationId) { _ in
            if explicitConversationId == nil {
                resetTransientThreadInteractionState()
            }
        }
        .onChange(of: activeConversation?.id) { _ in
            isParticipantsExpanded = false
            isEventAttendeesExpanded = false
        }
        .alert(
            "Delete message?",
            isPresented: Binding(
                get: { deleteTargetMessage != nil },
                set: { if !$0 { deleteTargetMessage = nil } }
            ),
            presenting: deleteTargetMessage
        ) { target in
            Button("Cancel", role: .cancel) { deleteTargetMessage = nil }
            Button("Delete", role: .destructive) {
                guard target.isFromMe && target.canDelete else {
                    deleteTargetMessage = nil
                    return
                }
                let targetId = target.id
                let channelId = target.channel.isEmpty ? activeChannelId : target.channel
                switch composerMode {
                case .editing(let editCid, let editMsg, let priorDraft) where editMsg.id == targetId:
                    setDraft(priorDraft, for: editCid)
                    composerMode = .normal
                case .replying(_, let repMsg) where repMsg.id == targetId:
                    composerMode = .normal
                default:
                    break
                }
                if activeReactionTargetId == targetId { activeReactionTargetId = nil }
                if emojiPickerTargetMessage?.id == targetId { emojiPickerTargetMessage = nil }
                deleteTargetMessage = nil
                Task { await store.deleteChatMessage(conversationId: channelId, messageId: targetId) }
            }
        } message: { _ in
            Text("This message will be permanently deleted.")
        }
        .alert(
            "Delete conversation?",
            isPresented: Binding(
                get: { deleteTargetConversation != nil },
                set: { if !$0 { deleteTargetConversation = nil } }
            ),
            presenting: deleteTargetConversation
        ) { target in
            Button("Cancel", role: .cancel) { deleteTargetConversation = nil }
            Button("Delete", role: .destructive) {
                let targetId = target.id
                draftsByConversationId.removeValue(forKey: targetId)
                attachmentsByConversationId.removeValue(forKey: targetId)
                switch composerMode {
                case .editing(let cid, _, _) where cid == targetId:
                    composerMode = .normal
                case .replying(let cid, _) where cid == targetId:
                    composerMode = .normal
                default:
                    break
                }
                deleteTargetConversation = nil
                Task { await store.deleteConversation(conversationId: targetId) }
            }
        } message: { target in
            Text("This will remove \"\(target.title)\" and its messages from this device.")
        }
        .sheet(isPresented: $showNewChatSheet) {
            NewConversationSheet(friends: store.friends.filter(\.isFriend), onDismiss: { showNewChatSheet = false }) { selected, title in
                _ = store.startOrSelectConversation(with: selected, groupTitle: title)
                showNewChatSheet = false
            }.presentationDetents([.medium, .large]).presentationDragIndicator(.visible)
        }
        .sheet(item: $deliveryInfoMessage) { target in
            MessageDeliveryInfoSheet(
                message: target,
                palette: palette,
                onOpenProfile: { receipt in
                    deliveryInfoMessage = nil
                    store.openAuthorProfile(
                        peerId: receipt.peerId,
                        handle: receipt.handle,
                        shortTag: receipt.shortTag,
                        displayName: receipt.displayName,
                        avatarDataUrl: receipt.avatarDataUrl,
                        avatarColorHex: receipt.avatarColorHex,
                        rootId: receipt.rootId
                    )
                }
            )
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
        .sheet(item: $emojiPickerTargetMessage) { target in
            FullEmojiReactionPickerSheet(
                message: target,
                palette: palette,
                onSelectEmoji: { emoji in
                    emojiPickerTargetMessage = nil
                    Task { await store.reactToChatMessage(messageId: target.id, emoji: emoji) }
                }
            )
            .environmentObject(store)
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
        .modifier(NegativeTrustSheetsModifier(state: $trustMenuState))
    }

    private var inboxListView: some View {
        VStack(spacing: 0) {
            MyceliumTopAppBar(
                title: "Messages",
                palette: palette,
                isSearchActive: isSearchActive,
                onToggleSearch: onToggleSearch,
                onOpenAddFriend: onOpenAddFriend,
                onOpenSettings: onOpenSettings
            )
            HStack(spacing: 8) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(MyceliumMessagesFilter.allCases) { filter in
                            let isSelected = (filter == selectedChannelFilter)
                            Button { selectedChannelFilter = filter } label: {
                                VStack(spacing: 8) {
                                    Text(filter.rawValue)
                                        .font(.system(size: 13.5, weight: isSelected ? .bold : .medium))
                                        .foregroundStyle(isSelected ? palette.inkPrimary : palette.inkSecondary)
                                        .lineLimit(1).fixedSize(horizontal: true, vertical: false)
                                    Capsule().fill(isSelected ? palette.brandPrimary : Color.clear).frame(height: 3)
                                }.padding(.horizontal, 10).padding(.top, 8)
                            }.buttonStyle(.plain)
                        }
                    }.padding(.leading, 12).padding(.trailing, 4)
                }
                Button { if hasFriends { showNewChatSheet = true } else { onOpenAddFriend() } } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "plus").font(.system(size: 12.5, weight: .bold))
                        Text("New Message").font(.system(size: 13, weight: .semibold)).lineLimit(1)
                    }
                    .foregroundStyle(Color.white)
                    .padding(.horizontal, 12)
                    .frame(minHeight: 34)
                    .background(Capsule().fill(palette.brandPrimary))
                }
                .buttonStyle(.plain)
                .padding(.trailing, 12)
            }
            .background(palette.canvas)
            Rectangle().fill(palette.hairline).frame(height: 1)

            if store.conversations.isEmpty && store.archivedConversations.isEmpty {
                ScrollView { emptyInboxCard.padding(.horizontal, 16).padding(.vertical, 24) }
            } else if filteredConversations.isEmpty && filteredArchivedConversations.isEmpty {
                ScrollView {
                    VStack(spacing: 8) {
                        Text("No \(selectedChannelFilter.rawValue.lowercased()) conversations yet")
                            .font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                        Text("Switch tabs above or start a new conversation.")
                            .font(.system(size: 14)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center)
                    }.frame(maxWidth: .infinity).padding(.vertical, 48).padding(.horizontal, 24)
                }
            } else {
                List {
                    ForEach(filteredConversations) { conv in
                        conversationInboxRow(conv)
                            .listRowInsets(EdgeInsets(top: 10, leading: 16, bottom: 10, trailing: 16))
                            .listRowBackground(palette.canvas).listRowSeparatorTint(palette.hairline)
                            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                Button(role: .destructive) { deleteTargetConversation = conv } label: {
                                    Label("Delete", systemImage: "trash")
                                }
                                Button { Task { await store.toggleArchiveConversation(conversationId: conv.id) } } label: {
                                    Label("Archive", systemImage: "archivebox")
                                }.tint(palette.inkSecondary)
                                Button { store.togglePinConversation(conv.id) } label: {
                                    Label(conv.isPinned ? "Unpin" : "Pin", systemImage: conv.isPinned ? "pin.slash" : "pin")
                                }.tint(palette.brandPrimary)
                            }
                            .contextMenu {
                                Button { store.togglePinConversation(conv.id) } label: {
                                    Label(conv.isPinned ? "Unpin" : "Pin", systemImage: conv.isPinned ? "pin.slash" : "pin")
                                }
                                Button { Task { await store.toggleArchiveConversation(conversationId: conv.id) } } label: {
                                    Label("Archive", systemImage: "archivebox")
                                }
                                Divider()
                                Button(role: .destructive) { deleteTargetConversation = conv } label: {
                                    Label("Delete", systemImage: "trash")
                                }
                            }
                    }

                    if !filteredArchivedConversations.isEmpty {
                        DisclosureGroup(isExpanded: $isArchivedExpanded) {
                            ForEach(filteredArchivedConversations) { conv in
                                conversationInboxRow(conv)
                                    .listRowInsets(EdgeInsets(top: 10, leading: 16, bottom: 10, trailing: 16))
                                    .listRowBackground(palette.canvas).listRowSeparatorTint(palette.hairline)
                                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                        Button(role: .destructive) { deleteTargetConversation = conv } label: {
                                            Label("Delete", systemImage: "trash")
                                        }
                                        Button { Task { await store.toggleArchiveConversation(conversationId: conv.id) } } label: {
                                            Label("Unarchive", systemImage: "tray.and.arrow.up")
                                        }.tint(palette.brandPrimary)
                                    }
                                    .contextMenu {
                                        Button { Task { await store.toggleArchiveConversation(conversationId: conv.id) } } label: {
                                            Label("Unarchive", systemImage: "tray.and.arrow.up")
                                        }
                                        Divider()
                                        Button(role: .destructive) { deleteTargetConversation = conv } label: {
                                            Label("Delete", systemImage: "trash")
                                        }
                                    }
                            }
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "archivebox")
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(palette.inkSecondary)
                                Text("Archived (\(filteredArchivedConversations.count))")
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(palette.inkSecondary)
                            }
                        }
                        .listRowInsets(EdgeInsets(top: 10, leading: 16, bottom: 10, trailing: 16))
                        .listRowBackground(palette.canvas)
                        .listRowSeparatorTint(palette.hairline)
                    }
                }.listStyle(.plain).scrollContentBackground(.hidden)
            }
        }
    }

    private func openConversation(_ conv: MyceliumConversation) {
        resetTransientThreadInteractionState()
        store.openConversation(channelId: conv.id)
    }

    private func conversationInboxRow(_ conv: MyceliumConversation) -> some View {
        let hasUnread = conv.unreadCount > 0
        let displayTitle = resolvedConversationTitle(conv)
        return HStack(spacing: 12) {
            if isDmConversation(conv) {
                Button { openDmPartnerProfile(conv) } label: {
                    conversationAvatar(conv, size: 48)
                }.buttonStyle(.plain)
            } else {
                Button { openConversation(conv) } label: {
                    conversationAvatar(conv, size: 48)
                }.buttonStyle(.plain)
            }
            Button { openConversation(conv) } label: {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text(displayTitle)
                            .font(.system(size: 16, weight: hasUnread ? .bold : .semibold))
                            .foregroundStyle(palette.inkPrimary)
                            .lineLimit(1)
                        Spacer(minLength: 8)
                        if conv.isPinned {
                            Image(systemName: "pin.fill")
                                .font(.system(size: 11.5, weight: .semibold))
                                .rotationEffect(.degrees(45))
                                .foregroundStyle(palette.brandPrimary)
                                .accessibilityLabel("Pinned")
                        }
                        if !conv.relativeTime.isEmpty {
                            Text(conv.relativeTime)
                                .font(.system(size: 12.5, weight: hasUnread ? .semibold : .regular))
                                .foregroundStyle(hasUnread ? palette.brandPrimary : palette.inkTertiary)
                                .monospacedDigit()
                        }
                    }
                    HStack(spacing: 8) {
                        Text(conversationPreviewLine(conv))
                            .font(.system(size: 14, weight: hasUnread ? .semibold : .regular))
                            .foregroundStyle(hasUnread ? palette.inkPrimary : palette.inkSecondary)
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        if hasUnread {
                            Text(conv.unreadCount > 99 ? "99+" : "\(conv.unreadCount)")
                                .font(.system(size: 11.5, weight: .bold))
                                .monospacedDigit()
                                .foregroundStyle(Color.white)
                                .padding(.horizontal, 7)
                                .frame(minWidth: 20, minHeight: 20)
                                .background(Capsule().fill(palette.brandPrimary))
                                .accessibilityLabel("\(conv.unreadCount) unread")
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }.buttonStyle(.plain)
        }
    }

    private func conversationPreviewLine(_ conv: MyceliumConversation) -> String {
        let preview = conv.lastMessagePreview.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !preview.isEmpty else {
            return conv.subtitle ?? "No messages yet"
        }
        if !isDmConversation(conv), let senderName = conv.resolvedLastSenderName, !senderName.isEmpty {
            let prefix = "\(senderName): "
            if !preview.hasPrefix(prefix) {
                return "\(senderName): \(preview)"
            }
        }
        return preview
    }

    private var threadView: some View {
        VStack(spacing: 0) {
            threadToolbar
            Rectangle().fill(palette.hairline).frame(height: 1)

            if let conv = activeConversation, isDmConversation(conv), resolvedPartnerRestrictionTier(for: conv) >= 2 {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.shield")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(palette.inkSecondary)
                    Text("Safety notice: This account has limited network reach following a community review.")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(palette.inkSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(palette.subtle)
                Rectangle().fill(palette.hairline).frame(height: 1)
            }

            if isParticipantsExpanded, let conv = activeConversation, isGroupConversation(conv), !conv.participants.isEmpty {
                groupParticipantsDrawer(conv.participants)
                Rectangle().fill(palette.hairline).frame(height: 1)
            }

            if isEventAttendeesExpanded, let conv = activeConversation, isEventConversation(conv) {
                eventAttendeesDrawer(conv)
                Rectangle().fill(palette.hairline).frame(height: 1)
            }

            GeometryReader { scrollGeo in
                let viewportHeight = scrollGeo.size.height
                ScrollViewReader { scrollProxy in
                    ScrollView {
                        LazyVStack(spacing: 12) {
                            if channelMessages.isEmpty { emptyThreadCard }
                            else {
                                ForEach(channelMessages) { msg in
                                    chatBubbleRow(msg, viewportHeight: viewportHeight) { replyId in
                                        guard channelMessages.contains(where: { $0.id == replyId }) else { return }
                                        withAnimation(.easeInOut(duration: 0.25)) {
                                            scrollProxy.scrollTo(replyId, anchor: .center)
                                        }
                                    }
                                    .id(msg.id)
                                }
                            }
                            Color.clear
                                .frame(height: 1)
                                .id("chat-bottom-anchor")
                                .background(
                                    GeometryReader { anchorGeo in
                                        let anchorMinY = anchorGeo.frame(in: .named("chatThreadScroll")).minY
                                        Color.clear.preference(
                                            key: ChatBottomProximityPreferenceKey.self,
                                            value: anchorMinY <= viewportHeight + 96
                                        )
                                    }
                                )
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 14)
                    }
                    .coordinateSpace(name: "chatThreadScroll")
                    .onPreferenceChange(VisibleMessageTimestampsPreferenceKey.self) { visibleTimestamps in
                        store.setVisibleUpToTimestampMs(visibleTimestamps.max(), forConversation: activeChannelId)
                    }
                    .onPreferenceChange(ChatBottomProximityPreferenceKey.self) { nearBottom in
                        isNearBottom = nearBottom
                    }
                    .onAppear {
                        lastScrolledChannelId = activeChannelId
                        isNearBottom = true
                        DispatchQueue.main.async {
                            var tx = Transaction()
                            tx.disablesAnimations = true
                            withTransaction(tx) {
                                scrollProxy.scrollTo("chat-bottom-anchor", anchor: .bottom)
                            }
                        }
                    }
                    .onChange(of: activeChannelId) { nextChannelId in
                        lastScrolledChannelId = nextChannelId
                        isNearBottom = true
                        DispatchQueue.main.async {
                            var tx = Transaction()
                            tx.disablesAnimations = true
                            withTransaction(tx) {
                                scrollProxy.scrollTo("chat-bottom-anchor", anchor: .bottom)
                            }
                        }
                    }
                    .onChange(of: channelMessages.last?.id) { nextLastId in
                        guard nextLastId != nil, lastScrolledChannelId == activeChannelId else { return }
                        let isOutgoing = channelMessages.last?.isFromMe ?? false
                        guard isOutgoing || isNearBottom else { return }
                        withAnimation(reduceMotion ? .easeOut(duration: 0.14) : .easeOut(duration: 0.22)) {
                            scrollProxy.scrollTo("chat-bottom-anchor", anchor: .bottom)
                        }
                    }
                    .onDisappear {
                        store.setVisibleUpToTimestampMs(nil, forConversation: activeChannelId)
                    }
                }
            }

            if let target = activeEditingMessage {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Editing message").font(.system(size: 12, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                        Text(target.body.isEmpty ? "Message" : target.body).font(.system(size: 13)).foregroundStyle(palette.inkSecondary).lineLimit(1)
                    }
                    Spacer()
                    Button {
                        if case .editing(let cid, _, let priorDraft) = composerMode {
                            setDraft(priorDraft, for: cid)
                        }
                        composerMode = .normal
                    } label: {
                        Image(systemName: "xmark").foregroundStyle(palette.inkSecondary)
                    }.buttonStyle(.plain).accessibilityLabel("Cancel editing")
                }.padding(.horizontal, 16).padding(.vertical, 8).background(palette.subtle)
            } else if let target = activeReplyingMessage {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Button {
                            store.openAuthorProfile(
                                peerId: target.senderPeerId,
                                handle: target.senderHandle,
                                shortTag: target.senderShortTag,
                                displayName: target.senderDisplayName,
                                avatarDataUrl: target.senderAvatarDataUrl,
                                rootId: target.senderRootId ?? ""
                            )
                        } label: {
                            Text("Replying to \(target.senderDisplayName)").font(.system(size: 12, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                        }.buttonStyle(.plain)
                        Text(target.body.isEmpty ? (target.sharedPost != nil ? "Shared post" : (target.mediaFilename ?? "Attachment")) : target.body).font(.system(size: 13)).foregroundStyle(palette.inkSecondary).lineLimit(1)
                    }
                    Spacer()
                    Button { composerMode = .normal } label: { Image(systemName: "xmark").foregroundStyle(palette.inkSecondary) }.buttonStyle(.plain)
                }.padding(.horizontal, 16).padding(.vertical, 8).background(palette.subtle)
            }

            if activeEditingMessage == nil, let attachment = activePendingAttachment {
                stagedAttachmentChip(attachment)
            }

            MentionAutocompleteBar(text: composerDraftBinding, friends: store.friends, palette: palette)

            Rectangle().fill(palette.hairline).frame(height: 1)
            HStack(spacing: 8) {
                let editingNow = activeEditingMessage
                let currentDraft = activeChannelId.isEmpty ? "" : (draftsByConversationId[activeChannelId] ?? "")
                if editingNow == nil {
                    attachmentMenuButton
                }
                TextField(editingNow != nil ? "Edit message..." : "Write a message...", text: composerDraftBinding, axis: .vertical).lineLimit(1...4).textFieldStyle(.plain)
                    .padding(.horizontal, 16).padding(.vertical, 10).background(Capsule().fill(palette.subtle)).foregroundStyle(palette.inkPrimary)
                let hasText = !currentDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                let canSend = editingNow != nil ? hasText : (hasText || activePendingAttachment != nil)
                Button {
                    let targetCid = activeChannelId
                    guard !targetCid.isEmpty else { return }
                    let text = draftsByConversationId[targetCid] ?? ""
                    if let editTarget = editingNow {
                        var savedPrior = ""
                        if case .editing(let cid, _, let prior) = composerMode, cid == targetCid {
                            savedPrior = prior
                        }
                        composerMode = .normal
                        setDraft(savedPrior, for: targetCid)
                        Task {
                            let ok = await store.editChatMessage(conversationId: targetCid, messageId: editTarget.id, body: text)
                            if !ok && activeChannelId == targetCid && composerMode == .normal {
                                let untouched = draftsByConversationId[targetCid] ?? ""
                                composerMode = .editing(conversationId: targetCid, message: editTarget, priorDraft: untouched)
                                setDraft(text, for: targetCid)
                            }
                        }
                    } else {
                        let replyTarget = activeReplyingMessage
                        let attachment = attachmentsByConversationId.removeValue(forKey: targetCid)
                        setDraft("", for: targetCid)
                        composerMode = .normal
                        selectedMediaItem = nil
                        Task {
                            let ok = await store.sendChatMessage(
                                channel: targetCid,
                                body: text,
                                replyToId: replyTarget?.id,
                                attachment: attachment
                            )
                            if !ok {
                                // Restore failed draft strictly keyed to `targetCid`, never into a different active chat.
                                if (draftsByConversationId[targetCid] ?? "").isEmpty && !text.isEmpty {
                                    setDraft(text, for: targetCid)
                                }
                                if attachmentsByConversationId[targetCid] == nil, let attachment {
                                    attachmentsByConversationId[targetCid] = attachment
                                }
                                if activeChannelId == targetCid, composerMode == .normal, let replyTarget {
                                    composerMode = .replying(conversationId: targetCid, message: replyTarget)
                                }
                            } else if targetCid.hasPrefix("draft:"), activeChannelId != targetCid, !activeChannelId.isEmpty {
                                if let followUp = draftsByConversationId.removeValue(forKey: targetCid),
                                   !followUp.isEmpty,
                                   (draftsByConversationId[activeChannelId] ?? "").isEmpty {
                                    draftsByConversationId[activeChannelId] = followUp
                                }
                            }
                        }
                    }
                } label: {
                    Circle().fill(canSend ? palette.brandPrimary : palette.subtle).frame(width: 42, height: 42)
                        .overlay(Image(systemName: editingNow != nil ? "checkmark" : "paperplane.fill").font(.system(size: 17, weight: editingNow != nil ? .bold : .regular)).foregroundStyle(canSend ? Color.white : palette.inkTertiary))
                }.buttonStyle(.plain).disabled(!canSend).accessibilityLabel(editingNow != nil ? "Save Edit" : "Send")
            }.padding(.horizontal, 12).padding(.vertical, 10).background(palette.canvas)
        }
        .onChange(of: selectedMediaItem) { item in
            guard let item else { return }
            let targetCid = activeChannelId
            showAttachSheet = false
            Task {
                switch await MyceliumMediaHelpers.loadPickedAttachmentOutcome(from: item) {
                case .loaded(let loaded):
                    if !targetCid.isEmpty {
                        attachmentsByConversationId[targetCid] = loaded
                    }
                case .tooLarge:
                    store.showToast("File is too large (max 64 MB).")
                case .failed:
                    store.showToast("Couldn't load that item.")
                }
            }
        }
        .fileImporter(isPresented: $showFileImporter, allowedContentTypes: [.item]) { result in
            let targetCid = activeChannelId
            switch result {
            case .success(let url):
                Task {
                    switch await MyceliumMediaHelpers.loadImportedFileOutcome(from: url) {
                    case .loaded(let loaded):
                        if !targetCid.isEmpty {
                            attachmentsByConversationId[targetCid] = loaded
                        }
                    case .tooLarge:
                        store.showToast("File is too large (max 64 MB).")
                    case .failed:
                        store.showToast("Couldn't open that file.")
                    }
                }
            case .failure:
                store.showToast("Couldn't open that file.")
            }
        }
        .sheet(isPresented: $showAttachSheet) {
            VStack(spacing: 12) {
                PhotosPicker(selection: $selectedMediaItem, matching: .any(of: [.images, .videos])) {
                    HStack(spacing: 12) {
                        Circle().fill(palette.brandTint).frame(width: 40, height: 40)
                            .overlay(Image(systemName: "photo.on.rectangle").font(.system(size: 17, weight: .semibold)).foregroundStyle(palette.brandPrimary))
                        Text("Photo or Video").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                        Spacer()
                    }
                    .padding(14)
                    .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                }
                .buttonStyle(.plain)
                Button {
                    let capturedEpoch = store.modalDismissEpoch
                    let capturedCid = activeChannelId
                    showAttachSheet = false
                    pendingFileImporterTask?.cancel()
                    pendingFileImporterTask = Task { @MainActor in
                        try? await Task.sleep(nanoseconds: 250_000_000)
                        guard !Task.isCancelled,
                              store.modalDismissEpoch == capturedEpoch,
                              activeChannelId == capturedCid else {
                            return
                        }
                        showFileImporter = true
                    }
                } label: {
                    HStack(spacing: 12) {
                        Circle().fill(palette.brandTint).frame(width: 40, height: 40)
                            .overlay(Image(systemName: "doc").font(.system(size: 17, weight: .semibold)).foregroundStyle(palette.brandPrimary))
                        Text("File").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                        Spacer()
                    }
                    .padding(14)
                    .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                }
                .buttonStyle(.plain)
                Spacer(minLength: 0)
            }
            .padding(20)
            .background(palette.elevated)
            .presentationDetents([.height(190)])
            .presentationDragIndicator(.visible)
        }
    }

    @ViewBuilder
    private var attachmentMenuButton: some View {
        if #available(iOS 17.0, macOS 14.0, *) {
            Menu {
                Button { showPhotoVideoPicker = true } label: {
                    Label("Photo or Video", systemImage: "photo.on.rectangle")
                }
                Button { showFileImporter = true } label: {
                    Label("File", systemImage: "doc")
                }
            } label: {
                Image(systemName: "paperclip")
                    .font(.system(size: 19, weight: .medium))
                    .foregroundStyle(palette.brandPrimary)
                    .frame(width: 38, height: 38)
                    .contentShape(Rectangle())
            }
            .accessibilityLabel("Attach")
            .photosPicker(isPresented: $showPhotoVideoPicker, selection: $selectedMediaItem, matching: .any(of: [.images, .videos]))
        } else {
            Button { showAttachSheet = true } label: {
                Image(systemName: "paperclip")
                    .font(.system(size: 19, weight: .medium))
                    .foregroundStyle(palette.brandPrimary)
                    .frame(width: 38, height: 38)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Attach")
        }
    }

    private func stagedAttachmentChip(_ attachment: MyceliumPendingAttachment) -> some View {
        HStack(spacing: 10) {
            if attachment.kind == "image" {
                MyceliumCachedImage(data: attachment.data) {
                    $0.resizable().scaledToFill().frame(width: 44, height: 44).clipShape(RoundedRectangle(cornerRadius: 8))
                } placeholder: {
                    RoundedRectangle(cornerRadius: 8).fill(palette.canvas).frame(width: 44, height: 44)
                }
            } else if attachment.kind == "video" {
                RoundedRectangle(cornerRadius: 8).fill(palette.brandTint).frame(width: 44, height: 44)
                    .overlay(Image(systemName: "video.fill").font(.system(size: 17)).foregroundStyle(palette.brandPrimary))
            } else {
                RoundedRectangle(cornerRadius: 8).fill(palette.brandTint).frame(width: 44, height: 44)
                    .overlay(
                        Image(systemName: MyceliumMediaHelpers.fileIconName(mime: attachment.mime, filename: attachment.filename))
                            .font(.system(size: 17))
                            .foregroundStyle(palette.brandPrimary)
                    )
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(attachment.filename)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(palette.inkPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if let sizeLabel = MyceliumMediaHelpers.formattedSize(attachment.sizeBytes) {
                    Text(sizeLabel)
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.inkSecondary)
                }
            }
            Spacer()
            Button {
                attachmentsByConversationId.removeValue(forKey: activeChannelId)
                selectedMediaItem = nil
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .font(.system(size: 20))
                    .foregroundStyle(palette.inkSecondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Remove attachment")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(palette.subtle)
    }

    private var threadToolbar: some View {
        let isPinned = activeConversation?.isPinned ?? false
        let isArchived = activeConversation?.isArchived ?? false
        return HStack(spacing: 10) {
            Button {
                resetTransientThreadInteractionState()
                store.navigateBack()
            } label: {
                HStack(spacing: 4) { Image(systemName: "chevron.left").font(.system(size: 16, weight: .semibold)); Text(store.backButtonLabel).font(.system(size: 15, weight: .semibold)) }
                    .foregroundStyle(palette.brandPrimary).frame(minHeight: MyceliumTokens.minHitTarget).contentShape(Rectangle())
            }.buttonStyle(.plain).accessibilityLabel("Back to \(store.backButtonLabel)")

            if let conv = activeConversation {
                let cleanTitle = resolvedConversationTitle(conv)
                if isEventConversation(conv) {
                    HStack(spacing: 8) {
                        Button {
                            withAnimation(.easeInOut(duration: 0.18)) {
                                isEventAttendeesExpanded.toggle()
                            }
                        } label: {
                            let going = resolvedEventGoingAttendees(for: conv)
                            let evtParticipants = going.isEmpty ? conv.participants : going
                            if !evtParticipants.isEmpty {
                                let visible = Array(evtParticipants.prefix(4))
                                let overflow = max(0, evtParticipants.count - visible.count)
                                HStack(spacing: 4) {
                                    HStack(spacing: -9) {
                                        ForEach(Array(visible.enumerated()), id: \.offset) { idx, participant in
                                            participantAvatarView(participant, size: 26, showOnlineDot: false, dotBorderColor: palette.canvas)
                                                .overlay(Circle().stroke(palette.canvas, lineWidth: 1.5))
                                                .zIndex(Double(visible.count - idx))
                                        }
                                    }
                                    if overflow > 0 {
                                        Text("+\(overflow)")
                                            .font(.system(size: 11, weight: .bold))
                                            .foregroundStyle(palette.inkSecondary)
                                            .padding(.horizontal, 6)
                                            .frame(height: 22)
                                            .background(Capsule().fill(palette.subtle))
                                            .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
                                    }
                                }
                            } else {
                                conversationAvatar(conv, size: 32)
                            }
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(isEventAttendeesExpanded ? "Hide attendees" : "Show attendees")

                        VStack(alignment: .leading, spacing: 1) {
                            Button {
                                openLinkedEvent(for: conv)
                            } label: {
                                Text(cleanTitle)
                                    .font(.system(size: 16.5, weight: .bold))
                                    .foregroundStyle(palette.inkPrimary)
                                    .lineLimit(1)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Open event \(cleanTitle)")

                            Button {
                                withAnimation(.easeInOut(duration: 0.18)) {
                                    isEventAttendeesExpanded.toggle()
                                }
                            } label: {
                                HStack(spacing: 3) {
                                    Text("Attendees")
                                        .font(.system(size: 11, weight: .medium))
                                    Image(systemName: isEventAttendeesExpanded ? "chevron.up" : "chevron.down")
                                        .font(.system(size: 9.5, weight: .semibold))
                                }
                                .foregroundStyle(palette.brandPrimary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                } else if isGroupConversation(conv), !conv.participants.isEmpty {
                    groupParticipantClusterButton(conv)
                    Button {
                        withAnimation(.easeInOut(duration: 0.18)) {
                            isParticipantsExpanded.toggle()
                        }
                    } label: {
                        Text(cleanTitle).font(.system(size: 17, weight: .bold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                    }.buttonStyle(.plain)
                } else if isDmConversation(conv) {
                    Button { openDmPartnerProfile(conv) } label: {
                        HStack(spacing: 8) {
                            conversationAvatar(conv, size: 32)
                            Text(cleanTitle).font(.system(size: 17, weight: .bold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                        }.contentShape(Rectangle())
                    }.buttonStyle(.plain)
                } else {
                    conversationAvatar(conv, size: 32)
                    Text(cleanTitle).font(.system(size: 17, weight: .bold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                }
            } else {
                Text(resolvedThreadTitle).font(.system(size: 17, weight: .bold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
            }

            Spacer(minLength: 4)

            if let conv = activeConversation, isEventConversation(conv) {
                Button {
                    openLinkedEvent(for: conv)
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "calendar")
                            .font(.system(size: 12, weight: .semibold))
                        Text("Event")
                            .font(.system(size: 12.5, weight: .semibold))
                    }
                    .foregroundStyle(palette.brandPrimary)
                    .padding(.horizontal, 11)
                    .frame(minHeight: 32)
                    .background(Capsule().fill(palette.brandTint))
                }
                .buttonStyle(.plain)
                .accessibilityLabel("View event")
            }

            let isDm = activeConversation.map(isDmConversation) ?? false
            if isActiveConversationPersisted || isDm {
                Menu {
                    if isActiveConversationPersisted {
                        if !isArchived {
                            Button { store.togglePinConversation(activeChannelId) } label: {
                                Label(isPinned ? "Unpin" : "Pin", systemImage: isPinned ? "pin.slash" : "pin")
                            }
                        }
                        Button { Task { await store.toggleArchiveConversation(conversationId: activeChannelId) } } label: {
                            Label(isArchived ? "Unarchive" : "Archive", systemImage: isArchived ? "tray.and.arrow.up" : "archivebox")
                        }
                    }
                    if let conv = activeConversation, isDmConversation(conv) {
                        let partner = conv.participants.first(where: { !$0.isMe })
                        let pPeerId = conv.partnerPeerId ?? partner?.peerId ?? ""
                        let pRootId = conv.partnerRootId ?? partner?.rootId ?? ""
                        let pHandle = conv.partnerHandle ?? partner?.handle ?? ""
                        let pDisplayName = partner?.displayName ?? conv.title
                        if isActiveConversationPersisted { Divider() }
                        FiveRungMenuItems(
                            peerId: pPeerId,
                            rootId: pRootId,
                            handle: pHandle,
                            displayName: pDisplayName,
                            reportTarget: .forAccount(
                                rootId: pRootId,
                                peerId: pPeerId,
                                handle: pHandle,
                                displayName: pDisplayName,
                                channelId: conv.id
                            ),
                            menuState: $trustMenuState
                        )
                    }
                    if isActiveConversationPersisted {
                        Divider()
                        Button(role: .destructive) {
                            if let conv = activeConversation {
                                deleteTargetConversation = conv
                            }
                        } label: {
                            Label("Delete Conversation", systemImage: "trash")
                        }
                    }
                } label: {
                    Image(systemName: "ellipsis").font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(palette.inkSecondary).frame(width: 34, height: MyceliumTokens.minHitTarget)
                }.accessibilityLabel("Conversation options")
            }
        }.padding(.horizontal, 14).padding(.vertical, 6).background(palette.canvas)
    }

    private func resolvedPartnerRestrictionTier(for conv: MyceliumConversation) -> Int {
        if conv.partnerRestrictionTier > 0 { return conv.partnerRestrictionTier }
        let partner = conv.participants.first(where: { !$0.isMe })
        let pRoot = (conv.partnerRootId ?? partner?.rootId ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let pPeer = (conv.partnerPeerId ?? partner?.peerId ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let match = store.friends.first(where: {
            (!pRoot.isEmpty && ($0.rootId.lowercased() == pRoot || $0.id.lowercased() == pRoot))
                || (!pPeer.isEmpty && ($0.id.lowercased() == pPeer || (!$0.rootId.isEmpty && $0.rootId.lowercased() == pPeer)))
        }) {
            return match.restrictionTier
        }
        return 0
    }

    private static func isRawChannelIdentifier(_ raw: String) -> Bool {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return t.isEmpty
            || t.hasPrefix("dm:")
            || t.hasPrefix("grp:")
            || t.hasPrefix("evt:")
            || t.hasPrefix("draft:")
    }

    private func resolvedConversationTitle(_ conv: MyceliumConversation) -> String {
        let trimmed = conv.title.trimmingCharacters(in: .whitespacesAndNewlines)
        if !Self.isRawChannelIdentifier(trimmed) {
            return trimmed
        }
        if let gid = conv.groupId, let grp = store.groups.first(where: { $0.id == gid || $0.channelId == conv.id }), !grp.title.isEmpty {
            return grp.title
        }
        if let eid = conv.eventId, let ev = store.events.first(where: { $0.id == eid || $0.conversationId == conv.id }), !ev.title.isEmpty {
            return ev.title
        }
        let pRoot = (conv.partnerRootId ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let pPeer = (conv.partnerPeerId ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let friend = store.friends.first(where: {
            $0.dmChannelId == conv.id
                || (!pRoot.isEmpty && ($0.rootId.lowercased() == pRoot || $0.id.lowercased() == pRoot))
                || (!pPeer.isEmpty && ($0.id.lowercased() == pPeer || (!$0.rootId.isEmpty && $0.rootId.lowercased() == pPeer)))
        }) {
            return friend.displayName.isEmpty ? (friend.canonicalHandle ?? friend.handle) : friend.displayName
        }
        if let partner = conv.participants.first(where: { !$0.isMe }), !partner.displayName.isEmpty, !Self.isRawChannelIdentifier(partner.displayName) {
            return partner.displayName
        }
        return "Conversation"
    }

    private var resolvedThreadTitle: String {
        if let conv = activeConversation {
            return resolvedConversationTitle(conv)
        }
        let cid = activeChannelId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cid.isEmpty else { return "Conversation" }
        if let friend = store.friends.first(where: { $0.dmChannelId == cid }) {
            return friend.displayName.isEmpty ? (friend.canonicalHandle ?? friend.handle) : friend.displayName
        }
        if let grp = store.groups.first(where: { $0.channelId == cid }), !grp.title.isEmpty {
            return grp.title
        }
        if let ev = store.events.first(where: { $0.conversationId == cid }), !ev.title.isEmpty {
            return ev.title
        }
        return Self.isRawChannelIdentifier(cid) ? "Conversation" : cid
    }

    private func openLinkedEvent(for conv: MyceliumConversation) {
        isEventAttendeesExpanded = false
        let evId = resolvedEventId(for: conv)
        if !evId.isEmpty {
            store.openEvent(eventId: evId)
        } else {
            store.selectTab(.events)
        }
    }

    private func isDmConversation(_ conv: MyceliumConversation) -> Bool {
        conv.resolvedChannelKind == "dm"
    }

    private func isGroupConversation(_ conv: MyceliumConversation) -> Bool {
        conv.resolvedChannelKind == "group" || (conv.groupId?.isEmpty == false)
    }

    private func isEventConversation(_ conv: MyceliumConversation) -> Bool {
        conv.resolvedChannelKind == "event" || (conv.eventId?.isEmpty == false)
    }

    private func resolvedEventId(for conv: MyceliumConversation) -> String {
        if let eid = conv.eventId?.trimmingCharacters(in: .whitespacesAndNewlines), !eid.isEmpty {
            return eid
        }
        if let match = store.events.first(where: { $0.conversationId == conv.id }) {
            return match.id
        }
        return ""
    }

    private func resolvedEventGoingAttendees(for conv: MyceliumConversation) -> [MyceliumConversationParticipant] {
        if !conv.goingAttendees.isEmpty {
            return conv.goingAttendees
        }
        let evId = resolvedEventId(for: conv)
        if !evId.isEmpty, let ev = store.events.first(where: { $0.id == evId }), !ev.goingAttendees.isEmpty {
            return ev.goingAttendees.map { $0.toConversationParticipant() }
        }
        return []
    }

    private func openDmPartnerProfile(_ conv: MyceliumConversation) {
        let partner = conv.participants.first(where: { !$0.isMe })
        let peerId = conv.partnerPeerId ?? partner?.peerId ?? ""
        let rootId = conv.partnerRootId ?? partner?.rootId ?? ""
        let handle = conv.partnerHandle ?? partner?.handle ?? ""
        let shortTag = conv.partnerShortTag ?? partner?.shortTag ?? ""
        let displayName = partner?.displayName ?? conv.title
        let avatarUrl = conv.avatarDataUrl ?? partner?.avatarDataUrl
        store.openAuthorProfile(peerId: peerId, handle: handle, shortTag: shortTag, displayName: displayName, avatarDataUrl: avatarUrl, rootId: rootId)
    }

    private func openParticipantProfile(_ participant: MyceliumConversationParticipant) {
        if participant.isMe {
            store.openAuthorProfile(peerId: "local", handle: store.profile.handle, shortTag: store.profile.shortTag, displayName: store.profile.displayName, avatarDataUrl: store.profile.avatarDataUrl, rootId: store.localRootId)
        } else {
            store.openAuthorProfile(
                peerId: participant.peerId,
                handle: participant.handle,
                shortTag: participant.shortTag,
                displayName: participant.displayName,
                avatarDataUrl: participant.avatarDataUrl,
                rootId: participant.rootId
            )
        }
    }

    @ViewBuilder
    private func eventAttendeesDrawer(_ conv: MyceliumConversation) -> some View {
        let going = resolvedEventGoingAttendees(for: conv)
        let rows = VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Attendees (\(going.count))")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(palette.inkPrimary)
                Spacer()
                Button {
                    openLinkedEvent(for: conv)
                } label: {
                    Text("View event")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(palette.brandPrimary)
                }
                .buttonStyle(.plain)
            }
            if going.isEmpty {
                Text("No confirmed attendees yet.")
                    .font(.system(size: 13))
                    .foregroundStyle(palette.inkSecondary)
            } else {
                ForEach(Array(going.enumerated()), id: \.offset) { _, attendee in
                    groupParticipantRow(attendee)
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)

        Group {
            if going.count > 5 {
                ScrollView { rows }
                    .frame(maxHeight: 220)
            } else {
                rows
            }
        }
        .background(palette.subtle)
    }

    private func groupParticipantClusterButton(_ conv: MyceliumConversation) -> some View {
        let visible = Array(conv.participants.prefix(5))
        let overflow = max(0, conv.participants.count - visible.count)
        return Button {
            withAnimation(.easeInOut(duration: 0.18)) {
                isParticipantsExpanded.toggle()
            }
        } label: {
            HStack(spacing: 5) {
                HStack(spacing: -9) {
                    ForEach(Array(visible.enumerated()), id: \.offset) { idx, participant in
                        participantAvatarView(participant, size: 26, showOnlineDot: false, dotBorderColor: palette.canvas)
                            .overlay(Circle().stroke(palette.canvas, lineWidth: 1.5))
                            .zIndex(Double(visible.count - idx))
                    }
                }
                if overflow > 0 {
                    Text("+\(overflow)")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(palette.inkSecondary)
                        .padding(.horizontal, 6)
                        .frame(height: 22)
                        .background(Capsule().fill(palette.subtle))
                        .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
                }
                Image(systemName: isParticipantsExpanded ? "chevron.up" : "chevron.down")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(palette.inkSecondary)
            }
            .frame(minHeight: MyceliumTokens.minHitTarget)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(isParticipantsExpanded ? "Hide group members" : "Show group members (\(conv.participants.count))")
    }

    @ViewBuilder
    private func groupParticipantsDrawer(_ participants: [MyceliumConversationParticipant]) -> some View {
        let rows = VStack(alignment: .leading, spacing: 8) {
            Text("Members (\(participants.count))")
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundStyle(palette.inkSecondary)
            ForEach(Array(participants.enumerated()), id: \.offset) { _, participant in
                groupParticipantRow(participant)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)

        Group {
            if participants.count > 5 {
                ScrollView { rows }
                    .frame(maxHeight: 220)
            } else {
                rows
            }
        }
        .background(palette.subtle)
    }

    private func groupParticipantRow(_ participant: MyceliumConversationParticipant) -> some View {
        let handleText = formattedHandle(participant.handle)
        return Button {
            openParticipantProfile(participant)
        } label: {
            HStack(spacing: 10) {
                participantAvatarView(participant, size: 32, showOnlineDot: participant.isOnline, dotBorderColor: palette.subtle)
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 6) {
                        Text(participant.displayName)
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(palette.inkPrimary)
                            .lineLimit(1)
                        if participant.isMe {
                            Text("You")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(palette.brandPrimary)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(palette.brandTint))
                        }
                    }
                    if !handleText.isEmpty {
                        MyceliumHandleText(handle: handleText, shortTag: participant.shortTag)
                            .font(.system(size: 12.5))
                    }
                }
                Spacer(minLength: 0)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func formattedHandle(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        return trimmed.hasPrefix("@") ? trimmed : "@\(trimmed)"
    }

    private func participantAvatarColor(_ participant: MyceliumConversationParticipant) -> Color {
        let seed = !participant.peerId.isEmpty ? participant.peerId : (participant.displayName.isEmpty ? participant.handle : participant.displayName)
        return MyceliumPalette.avatarColor(hexString: participant.avatarColorHex, fallbackSeed: seed)
    }

    private func participantInitials(_ participant: MyceliumConversationParticipant) -> String {
        let source = participant.displayName.isEmpty ? participant.handle : participant.displayName
        let cleaned = source.trimmingCharacters(in: CharacterSet(charactersIn: "@ "))
        let parts = cleaned.split(separator: " ")
        let raw = parts.count >= 2 ? "\(parts[0].prefix(1))\(parts[1].prefix(1))".uppercased() : String(cleaned.prefix(2)).uppercased()
        return raw.isEmpty ? "M" : raw
    }

    private func participantAvatarView(
        _ participant: MyceliumConversationParticipant,
        size: CGFloat,
        showOnlineDot: Bool,
        dotBorderColor: Color
    ) -> some View {
        ZStack(alignment: .bottomTrailing) {
            MyceliumCachedImage(dataUrl: participant.avatarDataUrl) { img in
                img.resizable().scaledToFill().frame(width: size, height: size).clipShape(Circle())
            } placeholder: {
                Circle().fill(participantAvatarColor(participant)).frame(width: size, height: size)
                    .overlay(Text(participantInitials(participant)).font(.system(size: max(10, size * 0.36), weight: .bold)).foregroundStyle(Color.white))
            }
            if showOnlineDot {
                let dotSize = min(14, max(9, size * 0.28))
                Circle().fill(palette.onlineGreen).frame(width: dotSize, height: dotSize)
                    .overlay(Circle().stroke(dotBorderColor, lineWidth: 1.5))
            }
        }
        .frame(width: size, height: size)
        .accessibilityLabel(participant.displayName)
    }

    @ViewBuilder
    private func conversationAvatar(_ conv: MyceliumConversation, size: CGFloat) -> some View {
        if conv.kind == "event" || conv.eventId != nil {
            Circle().fill(palette.brandTint).frame(width: size, height: size)
                .overlay(Image(systemName: "calendar").font(.system(size: size * 0.44, weight: .semibold)).foregroundStyle(palette.brandPrimary))
        } else {
            MyceliumAvatarView(name: conv.title, dataUrl: conv.avatarDataUrl, colorHex: conv.avatarColorHex, rootId: conv.partnerRootId ?? conv.partnerPeerId, size: size, showOnlineDot: conv.isOnline, palette: palette)
        }
    }

    private var emptyInboxCard: some View {
        VStack(spacing: 12) {
            Circle().fill(palette.brandTint).frame(width: 54, height: 54)
                .overlay(Image(systemName: "bubble.left.and.bubble.right").font(.system(size: 24)).foregroundStyle(palette.brandPrimary))
            Text("No messages yet").font(.system(size: 17, weight: .semibold)).foregroundStyle(palette.inkPrimary)
            Button { if hasFriends { showNewChatSheet = true } else { onOpenAddFriend() } } label: {
                Label(hasFriends ? "New Message" : "Add a Friend", systemImage: hasFriends ? "plus" : "qrcode")
                    .font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white)
                    .padding(.horizontal, 18).frame(minHeight: 40).background(Capsule().fill(palette.brandPrimary))
            }.buttonStyle(.plain)
        }.padding(.horizontal, 24).padding(.vertical, 28).frame(maxWidth: .infinity)
            .background(RoundedRectangle(cornerRadius: 22).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 22).stroke(palette.hairline, lineWidth: 1))
    }

    private var emptyThreadCard: some View {
        VStack(spacing: 10) {
            Circle().fill(palette.brandTint).frame(width: 48, height: 48)
                .overlay(Image(systemName: "bubble.left.and.bubble.right").font(.system(size: 20)).foregroundStyle(palette.brandPrimary))
            Text("Say hello!").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
            Text("Send a message below to start the conversation.").font(.system(size: 13.5)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center)
        }.padding(.horizontal, 24).padding(.vertical, 28).frame(maxWidth: .infinity)
            .background(RoundedRectangle(cornerRadius: 22).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 22).stroke(palette.hairline, lineWidth: 1)).padding(.vertical, 24)
    }

    private func chatBubbleRow(
        _ msg: MyceliumChatMessage,
        viewportHeight: CGFloat,
        onJumpToReply: @escaping (String) -> Void
    ) -> some View {
        let isDeleted = msg.isDeleted
        let hasReactions = !isDeleted && !msg.reactions.isEmpty
        let bubbleColor = isDeleted ? palette.subtle : (msg.isFromMe ? palette.brandPrimary : palette.subtle)
        let trimmedSpacetime = msg.spacetimeTimeLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallbackTimeLabel = trimmedSpacetime.isEmpty ? msg.relativeTime : trimmedSpacetime
        let timeLabel = formatLocalChatTime(displayTimestampMs: msg.displayTimestampMs, fallback: fallbackTimeLabel)
        let receiptStatus: String? = (!isDeleted && msg.isFromMe)
            ? msg.deliveryStatus.flatMap { ($0 == "sending" || $0 == "sent" || $0 == "received" || $0 == "read") ? $0 : nil }
            : nil
        let isGroupOrEvent = activeConversation.map { isGroupConversation($0) || isEventConversation($0) }
            ?? (store.groups.contains(where: { $0.channelId == activeChannelId })
                || store.events.contains(where: { $0.conversationId == activeChannelId }))
        let rowContent = HStack(spacing: 0) {
            if msg.isFromMe { Spacer(minLength: 40) }
            VStack(alignment: msg.isFromMe ? .trailing : .leading, spacing: 0) {
                if !msg.isFromMe && isGroupOrEvent {
                    Button {
                        store.openAuthorProfile(
                            peerId: msg.senderPeerId,
                            handle: msg.senderHandle,
                            shortTag: msg.senderShortTag,
                            displayName: msg.senderDisplayName,
                            avatarDataUrl: msg.senderAvatarDataUrl,
                            avatarColorHex: msg.avatarColorHex,
                            rootId: msg.senderRootId ?? ""
                        )
                    } label: {
                        Text(msg.senderDisplayName)
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(palette.inkSecondary)
                    }
                    .buttonStyle(.plain)
                    .padding(.leading, 44)
                    .padding(.bottom, 3)
                }
                VStack(alignment: msg.isFromMe ? .trailing : .leading, spacing: -6) {
                    HStack(alignment: .bottom, spacing: 8) {
                        if !msg.isFromMe {
                            Button {
                                store.openAuthorProfile(
                                    peerId: msg.senderPeerId,
                                    handle: msg.senderHandle,
                                    shortTag: msg.senderShortTag,
                                    displayName: msg.senderDisplayName,
                                    avatarDataUrl: msg.senderAvatarDataUrl,
                                    avatarColorHex: msg.avatarColorHex,
                                    rootId: msg.senderRootId ?? ""
                                )
                            } label: {
                                MyceliumAvatarView(name: msg.senderDisplayName, dataUrl: msg.senderAvatarDataUrl, colorHex: msg.avatarColorHex, rootId: msg.senderRootId ?? msg.senderPeerId, size: 32, palette: palette)
                            }.buttonStyle(.plain)
                        }
                        let bubble = BubbleContentLayout(spacing: 4) {
                            if isDeleted {
                                Text("Message deleted")
                                    .font(.system(size: 14))
                                    .italic()
                                    .foregroundStyle(palette.inkSecondary)
                                if !timeLabel.isEmpty {
                                    Text(timeLabel)
                                        .font(.system(size: 11))
                                        .foregroundStyle(palette.inkTertiary)
                                        .monospacedDigit()
                                }
                            } else {
                                VStack(alignment: .leading, spacing: 6) {
                                    if msg.replyToId != nil || !(msg.replyPreviewText ?? "").isEmpty {
                                        embeddedQuoteCard(for: msg, onJumpToReply: onJumpToReply)
                                    }
                                    if let shared = msg.sharedPost {
                                        SharedPostChatCardView(
                                            sharedPost: shared,
                                            isFromMe: msg.isFromMe,
                                            palette: palette,
                                            onOpenAuthorProfile: {
                                                store.openAuthorProfile(
                                                    peerId: shared.peerId,
                                                    handle: shared.handle,
                                                    shortTag: shared.shortTag,
                                                    displayName: shared.displayName,
                                                    avatarDataUrl: shared.avatarDataUrl,
                                                    rootId: shared.rootId
                                                )
                                            },
                                            onOpenMention: { span in store.openMention(span) },
                                            onTap: { store.openPostThreadById(shared.id) }
                                        )
                                    }
                                    if msg.mediaLabel == "withheld" || !(msg.mediaDataUrl ?? "").isEmpty {
                                        MyceliumLabeledMediaView(
                                            mediaLabel: msg.mediaLabel,
                                            dataUrl: msg.mediaDataUrl,
                                            mime: msg.mediaMime,
                                            kind: msg.mediaKind,
                                            filename: msg.mediaFilename,
                                            sizeBytes: msg.mediaSizeBytes,
                                            maxHeight: 210,
                                            cornerRadius: 12,
                                            palette: palette,
                                            bordered: false,
                                            isFromMe: msg.isFromMe
                                        ) { store.lightboxMediaUrl = $0 }
                                    }
                                    if !msg.body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                        MentionRichTextView(
                                            spans: msg.bodySpans,
                                            fallbackText: msg.body,
                                            font: .system(size: 15),
                                            textColor: msg.isFromMe ? Color.white : palette.inkPrimary,
                                            mentionColor: msg.isFromMe ? Color.white : palette.brandPrimary,
                                            underlineMentions: msg.isFromMe,
                                            onSelectMention: { span in store.openMention(span) }
                                        )
                                    }
                                }
                                if !timeLabel.isEmpty || msg.isEdited || receiptStatus != nil {
                                    let footerContent = HStack(spacing: 4) {
                                        if msg.isEdited || !timeLabel.isEmpty {
                                            let footerTime = msg.isEdited ? (timeLabel.isEmpty ? "Edited" : "Edited · \(timeLabel)") : timeLabel
                                            Text(footerTime)
                                                .font(.system(size: 11))
                                                .foregroundStyle(msg.isFromMe ? Color.white.opacity(0.78) : palette.inkTertiary)
                                                .monospacedDigit()
                                        }
                                        if let receiptStatus {
                                            SignalReceiptIconView(status: receiptStatus, bubbleColor: bubbleColor)
                                        }
                                    }
                                    if msg.isFromMe && !isDeleted {
                                        Button {
                                            activeReactionTargetId = nil
                                            deliveryInfoMessage = msg
                                        } label: {
                                            footerContent
                                        }
                                        .buttonStyle(.plain)
                                    } else {
                                        footerContent
                                    }
                                }
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.top, 10)
                        .padding(.bottom, 8)
                        .frame(maxWidth: 285, alignment: msg.isFromMe ? .trailing : .leading)
                        .background(RoundedRectangle(cornerRadius: 18).fill(bubbleColor))
                        .overlay(RoundedRectangle(cornerRadius: 18).stroke(palette.hairline, lineWidth: isDeleted ? 1 : 0))
                        .contentShape(RoundedRectangle(cornerRadius: 18))

                        if isDeleted {
                            bubble
                        } else {
                            bubble
                                .onTapGesture { activeReactionTargetId = (activeReactionTargetId == msg.id) ? nil : msg.id }
                                .contextMenu {
                                    if msg.isFromMe && msg.canEdit {
                                        Button {
                                            let cid = activeChannelId
                                            guard !cid.isEmpty else { return }
                                            activeReactionTargetId = nil
                                            attachmentsByConversationId.removeValue(forKey: cid)
                                            selectedMediaItem = nil
                                            let priorDraft: String
                                            if case .editing(let existingCid, _, let existingPrior) = composerMode, existingCid == cid {
                                                priorDraft = existingPrior
                                            } else {
                                                priorDraft = draftsByConversationId[cid] ?? ""
                                            }
                                            composerMode = .editing(conversationId: cid, message: msg, priorDraft: priorDraft)
                                            setDraft(msg.body, for: cid)
                                        } label: {
                                            Label("Edit", systemImage: "pencil")
                                        }
                                    }
                                    Button {
                                        activeReactionTargetId = nil
                                        emojiPickerTargetMessage = msg
                                    } label: {
                                        Label("React", systemImage: "face.smiling")
                                    }
                                    Button {
                                        let cid = activeChannelId
                                        guard !cid.isEmpty else { return }
                                        if case .editing(let editCid, _, let priorDraft) = composerMode {
                                            setDraft(priorDraft, for: editCid)
                                        }
                                        composerMode = .replying(conversationId: cid, message: msg)
                                        activeReactionTargetId = nil
                                    } label: {
                                        Label("Reply", systemImage: "arrowshape.turn.up.left")
                                    }
                                    if msg.isFromMe {
                                        Button {
                                            activeReactionTargetId = nil
                                            deliveryInfoMessage = msg
                                        } label: {
                                            Label("Delivery info", systemImage: "info.circle")
                                        }
                                    }
                                    if msg.isFromMe && msg.canDelete {
                                        Button(role: .destructive) {
                                            activeReactionTargetId = nil
                                            deleteTargetMessage = msg
                                        } label: {
                                            Label("Delete", systemImage: "trash")
                                        }
                                    }
                                    if !msg.isFromMe {
                                        Divider()
                                        FiveRungMenuItems(
                                            peerId: msg.senderPeerId,
                                            rootId: msg.senderRootId ?? "",
                                            handle: msg.senderHandle,
                                            displayName: msg.senderDisplayName,
                                            reportTarget: .forMessage(msg, fallbackChannelId: activeChannelId),
                                            menuState: $trustMenuState
                                        )
                                    }
                                }
                        }
                    }
                    if hasReactions {
                        ReactionFlowLayout(spacing: 5, alignment: msg.isFromMe ? .trailing : .leading) {
                            ForEach(msg.reactions.sorted(by: { $0.key < $1.key }), id: \.key) { emoji, count in
                                let isMine = msg.myReactions.contains(emoji)
                                Button { Task { await store.reactToChatMessage(messageId: msg.id, emoji: emoji) } } label: {
                                    Text(count > 1 ? "\(emoji) \(count)" : emoji)
                                        .font(.system(size: 11.5, weight: isMine ? .semibold : .regular))
                                        .foregroundStyle(isMine ? palette.brandPrimary : palette.inkPrimary)
                                        .padding(.horizontal, 6)
                                        .frame(minHeight: 22)
                                        .background(Capsule().fill(isMine ? palette.brandTint : palette.elevated))
                                        .overlay(Capsule().stroke(isMine ? palette.brandPrimary : palette.canvas, lineWidth: 1.5))
                                }.buttonStyle(.plain)
                            }
                        }
                        .frame(maxWidth: 275, alignment: msg.isFromMe ? .trailing : .leading)
                        .padding(.leading, msg.isFromMe ? 0 : 46)
                        .padding(.trailing, msg.isFromMe ? 6 : 0)
                        .padding(.bottom, 2)
                        .zIndex(1)
                    }
                }
                if !isDeleted && activeReactionTargetId == msg.id {
                    HStack(spacing: 6) {
                        ForEach(store.emojiPreferences.quickReactions, id: \.self) { emoji in
                            let isMine = msg.myReactions.contains(emoji)
                            Button {
                                activeReactionTargetId = nil
                                Task { await store.reactToChatMessage(messageId: msg.id, emoji: emoji) }
                            } label: {
                                Text(emoji)
                                    .font(.system(size: 19))
                                    .frame(width: 30, height: 30)
                                    .background(Circle().fill(isMine ? palette.brandTint : Color.clear))
                            }
                            .buttonStyle(.plain)
                        }
                        Button {
                            activeReactionTargetId = nil
                            emojiPickerTargetMessage = msg
                        } label: {
                            Circle()
                                .fill(palette.subtle)
                                .frame(width: 28, height: 28)
                                .overlay(
                                    Image(systemName: "ellipsis")
                                        .font(.system(size: 12, weight: .bold))
                                        .foregroundStyle(palette.inkSecondary)
                                )
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("More reactions")
                        Button {
                            let cid = activeChannelId
                            guard !cid.isEmpty else { return }
                            if case .editing(let editCid, _, let priorDraft) = composerMode {
                                setDraft(priorDraft, for: editCid)
                            }
                            composerMode = .replying(conversationId: cid, message: msg)
                            activeReactionTargetId = nil
                        } label: {
                            Text("Reply").font(.system(size: 12, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                                .padding(.leading, 2)
                        }.buttonStyle(.plain)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 5)
                    .background(Capsule().fill(palette.elevated))
                    .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
                    .padding(.leading, msg.isFromMe ? 0 : 40)
                    .padding(.top, 4)
                }
            }
            if !msg.isFromMe { Spacer(minLength: 40) }
        }
        .background(
            GeometryReader { rowGeo in
                let frame = rowGeo.frame(in: .named("chatThreadScroll"))
                let isVisible = frame.height > 0 && frame.maxY > 0 && frame.minY < viewportHeight
                Color.clear.preference(
                    key: VisibleMessageTimestampsPreferenceKey.self,
                    value: (isVisible && msg.timestampMs > 0) ? [msg.timestampMs] : []
                )
            }
        )

        return Group {
            if isDeleted {
                rowContent
            } else {
                ChatBubbleSwipeToReplyContainer(
                    palette: palette,
                    onReply: {
                        let cid = activeChannelId
                        guard !cid.isEmpty else { return }
                        if case .editing(let editCid, _, let priorDraft) = composerMode {
                            setDraft(priorDraft, for: editCid)
                        }
                        activeReactionTargetId = nil
                        composerMode = .replying(conversationId: cid, message: msg)
                    }
                ) {
                    rowContent
                }
            }
        }
    }

    @ViewBuilder
    private func embeddedQuoteCard(
        for msg: MyceliumChatMessage,
        onJumpToReply: @escaping (String) -> Void
    ) -> some View {
        let senderHeader = msg.replySenderDisplayName.flatMap { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0 }
            ?? msg.replySenderHandle.flatMap { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0 }
            ?? (msg.replyAuthorIsMe ? "You" : "Reply")
        let rawPreview = msg.replyPreviewText ?? ""
        let previewText = (msg.replyIsDeleted && rawPreview.isEmpty) ? "Message deleted" : rawPreview
        let card = HStack(spacing: 0) {
            Rectangle()
                .fill(msg.isFromMe ? Color.white : palette.brandPrimary)
                .frame(width: 3.5)
            VStack(alignment: .leading, spacing: 2) {
                Text(senderHeader)
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(msg.isFromMe ? Color.white : palette.brandPrimary)
                    .lineLimit(1)
                if !previewText.isEmpty {
                    let previewLabel = Text(previewText)
                        .font(.system(size: 12.5))
                        .foregroundStyle(msg.isFromMe ? Color.white.opacity(0.90) : palette.inkSecondary)
                        .lineLimit(2)
                    if msg.replyIsDeleted {
                        previewLabel.italic()
                    } else {
                        previewLabel
                    }
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
        }
        .fixedSize(horizontal: false, vertical: true)
        .background(msg.isFromMe ? Color.black.opacity(0.24) : palette.canvas)
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .contentShape(RoundedRectangle(cornerRadius: 10))

        if let replyId = msg.replyToId, !replyId.isEmpty {
            Button {
                onJumpToReply(replyId)
            } label: {
                card
            }
            .buttonStyle(.plain)
        } else {
            card
        }
    }
}

private struct VisibleMessageTimestampsPreferenceKey: PreferenceKey {
    static var defaultValue: [Int64] = []
    static func reduce(value: inout [Int64], nextValue: () -> [Int64]) {
        value.append(contentsOf: nextValue())
    }
}

private struct ChatBottomProximityPreferenceKey: PreferenceKey {
    static var defaultValue: Bool = true
    static func reduce(value: inout Bool, nextValue: () -> Bool) {
        value = nextValue()
    }
}

private struct ChatBubbleSwipeToReplyContainer<Content: View>: View {
    private static let replyThresholdPt: CGFloat = 56
    private static let maxSwipeOffsetPt: CGFloat = 72

    let palette: MyceliumPalette
    let onReply: () -> Void
    @ViewBuilder let content: () -> Content

    @State private var swipeOffset: CGFloat = 0
    @State private var didFireThresholdHaptic = false

    var body: some View {
        let progress = min(1.0, abs(swipeOffset) / Self.replyThresholdPt)
        ZStack(alignment: swipeOffset < 0 ? .trailing : .leading) {
            if abs(swipeOffset) > 4 {
                Circle()
                    .fill(progress >= 1.0 ? palette.brandPrimary : palette.brandTint)
                    .frame(width: 32, height: 32)
                    .overlay(
                        Image(systemName: "arrowshape.turn.up.left.fill")
                            .font(.system(size: 13.5, weight: .bold))
                            .foregroundStyle(progress >= 1.0 ? Color.white : palette.brandPrimary)
                    )
                    .scaleEffect(0.75 + 0.25 * progress)
                    .opacity(Double(progress))
                    .padding(.horizontal, 6)
            }

            content()
                .offset(x: swipeOffset)
        }
        .simultaneousGesture(
            DragGesture(minimumDistance: 18)
                .onChanged { value in
                    let dx = value.translation.width
                    let dy = value.translation.height
                    guard abs(dx) > abs(dy) * 1.35 else { return }
                    // Ignore left-edge system back-swipe bezel (0..28pt) when dragging rightward.
                    if dx > 0 && value.startLocation.x < 28 { return }
                    let clamped = min(max(dx, -Self.maxSwipeOffsetPt), Self.maxSwipeOffsetPt)
                    swipeOffset = clamped
                    if abs(clamped) >= Self.replyThresholdPt && !didFireThresholdHaptic {
                        didFireThresholdHaptic = true
                        #if canImport(UIKit) && !os(macOS)
                        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                        #endif
                    } else if abs(clamped) < Self.replyThresholdPt {
                        didFireThresholdHaptic = false
                    }
                }
                .onEnded { _ in
                    let shouldReply = abs(swipeOffset) >= Self.replyThresholdPt
                    didFireThresholdHaptic = false
                    withAnimation(.interpolatingSpring(stiffness: 380, damping: 26)) {
                        swipeOffset = 0
                    }
                    if shouldReply {
                        onReply()
                    }
                }
        )
    }
}

private struct BubbleContentLayout: Layout {
    var spacing: CGFloat = 4

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        guard let content = subviews.first else { return .zero }
        let contentSize = content.sizeThatFits(proposal)
        guard subviews.count > 1 else { return contentSize }
        let footerSize = subviews[1].sizeThatFits(.unspecified)
        let maxAllowedWidth = proposal.width ?? .infinity
        let width = min(maxAllowedWidth, max(contentSize.width, footerSize.width))
        return CGSize(width: width, height: contentSize.height + spacing + footerSize.height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        guard let content = subviews.first else { return }
        let contentProposal = ProposedViewSize(width: bounds.width, height: nil)
        _ = content.sizeThatFits(contentProposal)
        content.place(at: CGPoint(x: bounds.minX, y: bounds.minY), anchor: .topLeading, proposal: contentProposal)
        guard subviews.count > 1 else { return }
        subviews[1].place(at: CGPoint(x: bounds.maxX, y: bounds.maxY), anchor: .bottomTrailing, proposal: .unspecified)
    }
}

private struct ReactionFlowLayout: Layout {
    var spacing: CGFloat = 5
    var alignment: HorizontalAlignment = .leading

    private struct Row {
        var indices: [Int] = []
        var width: CGFloat = 0
        var height: CGFloat = 0
    }

    private func computeRows(maxWidth: CGFloat, subviews: Subviews) -> [Row] {
        var rows: [Row] = []
        var current = Row()
        for idx in subviews.indices {
            let size = subviews[idx].sizeThatFits(.unspecified)
            let nextWidth = current.indices.isEmpty ? size.width : current.width + spacing + size.width
            if !current.indices.isEmpty && nextWidth > maxWidth {
                rows.append(current)
                current = Row(indices: [idx], width: size.width, height: size.height)
            } else {
                current.indices.append(idx)
                current.width = nextWidth
                current.height = max(current.height, size.height)
            }
        }
        if !current.indices.isEmpty { rows.append(current) }
        return rows
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        let rows = computeRows(maxWidth: maxWidth, subviews: subviews)
        let totalWidth = rows.map(\.width).max() ?? 0
        let totalHeight = rows.reduce(CGFloat(0)) { $0 + $1.height } + CGFloat(max(0, rows.count - 1)) * spacing
        return CGSize(width: totalWidth, height: totalHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let rows = computeRows(maxWidth: bounds.width, subviews: subviews)
        var y = bounds.minY
        for row in rows {
            var x = alignment == .trailing ? bounds.maxX - row.width : bounds.minX
            for idx in row.indices {
                let size = subviews[idx].sizeThatFits(.unspecified)
                subviews[idx].place(at: CGPoint(x: x, y: y), anchor: .topLeading, proposal: ProposedViewSize(size))
                x += size.width + spacing
            }
            y += row.height + spacing
        }
    }
}

private struct SignalReceiptIconView: View {
    let status: String
    let bubbleColor: Color
    var foregroundColor: Color = .white

    private var isSingle: Bool { status == "sent" || status == "sending" }

    var body: some View {
        Canvas { context, size in
            let refWidth: CGFloat = isSingle ? 14 : 20
            let u = min(size.width / refWidth, size.height / 14)
            let wireColor = foregroundColor == .white ? Color.white.opacity(0.80) : foregroundColor.opacity(0.85)
            let filledColor = foregroundColor == .white ? Color.white.opacity(0.92) : foregroundColor

            func circleRect(cx: CGFloat, cy: CGFloat, r: CGFloat) -> CGRect {
                CGRect(x: (cx - r) * u, y: (cy - r) * u, width: r * 2 * u, height: r * 2 * u)
            }

            func checkPath(offsetX: CGFloat) -> Path {
                var path = Path()
                path.move(to: CGPoint(x: (4.5 + offsetX) * u, y: 7.2 * u))
                path.addLine(to: CGPoint(x: (6.3 + offsetX) * u, y: 9.0 * u))
                path.addLine(to: CGPoint(x: (9.7 + offsetX) * u, y: 5.3 * u))
                return path
            }

            switch status {
            case "sending":
                context.stroke(
                    Path(ellipseIn: circleRect(cx: 7.0, cy: 7.0, r: 5.5)),
                    with: .color(wireColor.opacity(0.75)),
                    style: StrokeStyle(lineWidth: 1.25 * u, lineCap: .round, dash: [2.2 * u, 2.0 * u])
                )
            case "sent":
                context.stroke(Path(ellipseIn: circleRect(cx: 7.0, cy: 7.0, r: 5.8)), with: .color(wireColor), lineWidth: 1.35 * u)
                context.stroke(checkPath(offsetX: 0), with: .color(wireColor), style: StrokeStyle(lineWidth: 1.35 * u, lineCap: .round, lineJoin: .round))
            case "received":
                context.stroke(Path(ellipseIn: circleRect(cx: 6.8, cy: 7.0, r: 5.8)), with: .color(wireColor), lineWidth: 1.35 * u)
                context.stroke(checkPath(offsetX: -0.2), with: .color(wireColor), style: StrokeStyle(lineWidth: 1.35 * u, lineCap: .round, lineJoin: .round))
                context.fill(Path(ellipseIn: circleRect(cx: 13.0, cy: 7.0, r: 7.0)), with: .color(bubbleColor))
                context.stroke(Path(ellipseIn: circleRect(cx: 13.0, cy: 7.0, r: 5.8)), with: .color(wireColor), lineWidth: 1.35 * u)
                context.stroke(checkPath(offsetX: 6.0), with: .color(wireColor), style: StrokeStyle(lineWidth: 1.35 * u, lineCap: .round, lineJoin: .round))
            case "read":
                context.fill(Path(ellipseIn: circleRect(cx: 6.8, cy: 7.0, r: 5.8)), with: .color(filledColor))
                context.stroke(checkPath(offsetX: -0.2), with: .color(bubbleColor), style: StrokeStyle(lineWidth: 1.45 * u, lineCap: .round, lineJoin: .round))
                context.fill(Path(ellipseIn: circleRect(cx: 13.0, cy: 7.0, r: 7.0)), with: .color(bubbleColor))
                context.fill(Path(ellipseIn: circleRect(cx: 13.0, cy: 7.0, r: 5.8)), with: .color(filledColor))
                context.stroke(checkPath(offsetX: 6.0), with: .color(bubbleColor), style: StrokeStyle(lineWidth: 1.45 * u, lineCap: .round, lineJoin: .round))
            default:
                break
            }
        }
        .frame(width: isSingle ? 14 : 20, height: 14)
        .accessibilityLabel(status == "read" ? "Read" : (status == "received" ? "Delivered" : (status == "sending" ? "Sending" : "Sent")))
    }
}

private struct MessageDeliveryInfoSheet: View {
    let message: MyceliumChatMessage
    let palette: MyceliumPalette
    let onOpenProfile: (MyceliumMessageRecipientReceipt) -> Void
    @Environment(\.dismiss) private var dismiss

    private var readReceipts: [MyceliumMessageRecipientReceipt] {
        message.recipientReceipts.filter { $0.status == "read" }
    }
    private var deliveredReceipts: [MyceliumMessageRecipientReceipt] {
        message.recipientReceipts.filter { $0.status == "received" }
    }
    private var sentReceipts: [MyceliumMessageRecipientReceipt] {
        message.recipientReceipts.filter { $0.status == "sent" }
    }

    private func formattedTime(_ tsMs: Int64) -> String {
        guard tsMs > 0 else { return "" }
        return formatLocalChatTime(displayTimestampMs: UInt64(tsMs), fallback: "")
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    let sentMs = message.sentTimestampMs ?? (message.displayTimestampMs.map { Int64($0) } ?? message.timestampMs)
                    let sentTime = formattedTime(sentMs)
                    if !sentTime.isEmpty {
                        Text("Sent \(sentTime)")
                            .font(.system(size: 13))
                            .foregroundStyle(palette.inkSecondary)
                    }

                    if !readReceipts.isEmpty {
                        receiptSection(title: "Read by", status: "read", receipts: readReceipts, iconTint: palette.brandPrimary)
                    }
                    if !deliveredReceipts.isEmpty {
                        receiptSection(title: "Delivered to", status: "received", receipts: deliveredReceipts, iconTint: palette.inkSecondary)
                    }
                    if !sentReceipts.isEmpty {
                        receiptSection(title: "Sent to", status: "sent", receipts: sentReceipts, iconTint: palette.inkSecondary)
                    }

                    if readReceipts.isEmpty && deliveredReceipts.isEmpty && sentReceipts.isEmpty {
                        let fallbackStatus: String = {
                            if let ds = message.deliveryStatus, ds == "read" || ds == "received" || ds == "sent" { return ds }
                            return "sent"
                        }()
                        let fallbackLabel = fallbackStatus == "read" ? "Read" : (fallbackStatus == "received" ? "Delivered" : "Sent")
                        let fallbackMs: Int64 = {
                            switch fallbackStatus {
                            case "read": return message.readTimestampMs ?? message.statusTimestampMs ?? Int64(message.displayTimestampMs ?? 0)
                            case "received": return message.receivedTimestampMs ?? message.statusTimestampMs ?? Int64(message.displayTimestampMs ?? 0)
                            default: return message.sentTimestampMs ?? message.statusTimestampMs ?? Int64(message.displayTimestampMs ?? 0)
                            }
                        }()
                        let fallbackTime = formattedTime(fallbackMs)
                        HStack(spacing: 10) {
                            SignalReceiptIconView(
                                status: fallbackStatus,
                                bubbleColor: palette.canvas,
                                foregroundColor: fallbackStatus == "read" ? palette.brandPrimary : palette.inkSecondary
                            )
                            Text(fallbackLabel)
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(palette.inkPrimary)
                            Spacer()
                            if !fallbackTime.isEmpty {
                                Text(fallbackTime)
                                    .font(.system(size: 13))
                                    .foregroundStyle(palette.inkSecondary)
                                    .monospacedDigit()
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 12)
                        .background(RoundedRectangle(cornerRadius: 14).fill(palette.canvas))
                        .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1))
                    }
                }
                .padding(20)
            }
            .background(palette.elevated)
            .navigationTitle("Delivery info")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private func receiptSection(title: String, status: String, receipts: [MyceliumMessageRecipientReceipt], iconTint: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                SignalReceiptIconView(status: status, bubbleColor: palette.elevated, foregroundColor: iconTint)
                Text(receipts.count > 1 ? "\(title) (\(receipts.count))" : title)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(palette.inkSecondary)
            }
            VStack(spacing: 0) {
                ForEach(Array(receipts.enumerated()), id: \.element.id) { idx, r in
                    let timeText = formattedTime(r.timestampMs)
                    Button {
                        onOpenProfile(r)
                    } label: {
                        HStack(spacing: 10) {
                            MyceliumAvatarView(
                                name: r.displayName,
                                dataUrl: r.avatarDataUrl,
                                colorHex: r.avatarColorHex,
                                rootId: r.rootId.isEmpty ? r.peerId : r.rootId,
                                size: 34,
                                palette: palette
                            )
                            VStack(alignment: .leading, spacing: 1) {
                                Text(r.displayName)
                                    .font(.system(size: 14.5, weight: .semibold))
                                    .foregroundStyle(palette.inkPrimary)
                                    .lineLimit(1)
                                if !r.handle.isEmpty {
                                    MyceliumHandleText(handle: r.handle, shortTag: r.shortTag)
                                        .font(.system(size: 12))
                                }
                            }
                            Spacer()
                            if !timeText.isEmpty {
                                Text(timeText)
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(palette.inkSecondary)
                                    .monospacedDigit()
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 10)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    if idx < receipts.count - 1 {
                        Divider().padding(.leading, 56)
                    }
                }
            }
            .background(RoundedRectangle(cornerRadius: 14).fill(palette.canvas))
            .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1))
        }
    }
}

private struct NewConversationSheet: View {
    let friends: [MyceliumFriend], onDismiss: () -> Void, onStart: ([MyceliumFriend], String?) -> Void
    @Environment(\.colorScheme) private var colorScheme
    @State private var selectedIds: Set<String> = []
    @State private var groupName = ""
    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var selectedFriends: [MyceliumFriend] { friends.filter { selectedIds.contains($0.id) } }

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                if selectedFriends.count >= 2 {
                    TextField("Group name (optional)", text: $groupName).textFieldStyle(.plain).padding(12)
                        .background(RoundedRectangle(cornerRadius: 14).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1)).foregroundStyle(palette.inkPrimary)
                }
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(friends) { friend in
                            let selected = selectedIds.contains(friend.id)
                            Button { if selected { selectedIds.remove(friend.id) } else { selectedIds.insert(friend.id) } } label: {
                                HStack(spacing: 10) {
                                    MyceliumAvatarView(name: friend.displayName, dataUrl: friend.avatarDataUrl, colorHex: friend.avatarColorHex, rootId: friend.rootId, size: 38, showOnlineDot: friend.isOnline, palette: palette)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(friend.displayName).font(.system(size: 15, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                        MyceliumHandleText(handle: friend.handle, shortTag: friend.shortTag).font(.system(size: 13))
                                    }
                                    Spacer()
                                    Image(systemName: selected ? "checkmark.circle.fill" : "circle").font(.system(size: 20)).foregroundStyle(selected ? palette.brandPrimary : palette.inkTertiary)
                                }.padding(.horizontal, 12).padding(.vertical, 10)
                                    .background(RoundedRectangle(cornerRadius: 14).fill(selected ? palette.brandTint : palette.subtle))
                                    .overlay(RoundedRectangle(cornerRadius: 14).stroke(selected ? palette.brandPrimary : palette.hairline, lineWidth: 1))
                            }.buttonStyle(.plain)
                        }
                    }
                }
                Button {
                    let clean = selectedFriends.count >= 2 ? groupName.trimmingCharacters(in: .whitespacesAndNewlines) : ""
                    onStart(selectedFriends, clean.isEmpty ? nil : clean)
                } label: {
                    Text(selectedFriends.count >= 2 ? "Start Group Chat" : "Start Chat").font(.system(size: 15, weight: .semibold)).foregroundStyle(Color.white)
                        .frame(maxWidth: .infinity, minHeight: 46).background(Capsule().fill(selectedFriends.isEmpty ? palette.inkTertiary : palette.brandPrimary))
                }.buttonStyle(.plain).disabled(selectedFriends.isEmpty)
            }.padding(20).background(palette.elevated).navigationTitle("New Message")
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel", action: onDismiss) } }
        }
    }
}

private struct FullEmojiReactionPickerSheet: View {
    let message: MyceliumChatMessage
    let palette: MyceliumPalette
    let onSelectEmoji: (String) -> Void

    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @State private var searchQuery = ""
    @State private var categories: [MyceliumEmojiCategory] = []
    @State private var selectedCategoryId: String?
    @State private var isLoading = true

    private let gridColumns = [GridItem(.adaptive(minimum: 42), spacing: 6)]

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(palette.inkTertiary)
                    TextField("Search emoji", text: $searchQuery)
                        .textFieldStyle(.plain)
                        .foregroundStyle(palette.inkPrimary)
                    if !searchQuery.isEmpty {
                        Button { searchQuery = "" } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 15))
                                .foregroundStyle(palette.inkTertiary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Clear search")
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .background(RoundedRectangle(cornerRadius: 12).fill(palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                .padding(.horizontal, 16)
                .padding(.top, 10)
                .padding(.bottom, 8)

                if searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    HStack(spacing: 8) {
                        ForEach(store.emojiPreferences.quickReactions, id: \.self) { emoji in
                            let isMine = message.myReactions.contains(emoji)
                            Button { onSelectEmoji(emoji) } label: {
                                Text(emoji)
                                    .font(.system(size: 24))
                                    .frame(maxWidth: .infinity, minHeight: 40)
                                    .background(RoundedRectangle(cornerRadius: 10).fill(isMine ? palette.brandTint : palette.subtle))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 10)
                                            .stroke(isMine ? palette.brandPrimary : Color.clear, lineWidth: 1.5)
                                    )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.bottom, 8)
                }

                ScrollViewReader { categoryProxy in
                    if searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && categories.count > 1 {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 6) {
                                ForEach(categories) { cat in
                                    let isSelected = selectedCategoryId == cat.id
                                    Button {
                                        selectedCategoryId = cat.id
                                        withAnimation(.easeInOut(duration: 0.2)) {
                                            categoryProxy.scrollTo(cat.id, anchor: .top)
                                        }
                                    } label: {
                                        HStack(spacing: 4) {
                                            Text(cat.icon).font(.system(size: 14))
                                            Text(cat.label)
                                                .font(.system(size: 12, weight: isSelected ? .semibold : .medium))
                                                .foregroundStyle(isSelected ? palette.brandPrimary : palette.inkSecondary)
                                        }
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 6)
                                        .background(Capsule().fill(isSelected ? palette.brandTint : palette.subtle))
                                        .overlay(Capsule().stroke(isSelected ? palette.brandPrimary : palette.hairline, lineWidth: 1))
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(.horizontal, 16)
                            .padding(.bottom, 8)
                        }
                    }

                    Rectangle().fill(palette.hairline).frame(height: 1)

                    if isLoading && categories.isEmpty {
                        Spacer()
                        ProgressView()
                        Spacer()
                    } else if categories.isEmpty {
                        Spacer()
                        Text("No matching emoji")
                            .font(.system(size: 14.5))
                            .foregroundStyle(palette.inkSecondary)
                        Spacer()
                    } else {
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 14) {
                                ForEach(categories) { cat in
                                    if !cat.emojis.isEmpty {
                                        VStack(alignment: .leading, spacing: 6) {
                                            Text(cat.label)
                                                .font(.system(size: 12.5, weight: .semibold))
                                                .foregroundStyle(palette.inkSecondary)
                                            LazyVGrid(columns: gridColumns, spacing: 6) {
                                                ForEach(Array(cat.emojis.enumerated()), id: \.offset) { _, emoji in
                                                    let isMine = message.myReactions.contains(emoji)
                                                    Button { onSelectEmoji(emoji) } label: {
                                                        Text(emoji)
                                                            .font(.system(size: 26))
                                                            .frame(width: 42, height: 42)
                                                            .background(
                                                                RoundedRectangle(cornerRadius: 10)
                                                                    .fill(isMine ? palette.brandTint : Color.clear)
                                                            )
                                                            .overlay(
                                                                RoundedRectangle(cornerRadius: 10)
                                                                    .stroke(isMine ? palette.brandPrimary : Color.clear, lineWidth: 1.5)
                                                            )
                                                    }
                                                    .buttonStyle(.plain)
                                                }
                                            }
                                        }
                                        .id(cat.id)
                                    }
                                }
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 12)
                        }
                    }
                }
            }
            .background(palette.elevated)
            .navigationTitle("Reactions")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
        .task(id: searchQuery) {
            let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                try? await Task.sleep(nanoseconds: 120_000_000)
                guard !Task.isCancelled else { return }
            }
            isLoading = categories.isEmpty
            let loaded = await store.loadEmojiCatalog(query: trimmed)
            guard !Task.isCancelled else { return }
            categories = loaded
            isLoading = false
            if selectedCategoryId == nil || !loaded.contains(where: { $0.id == selectedCategoryId }) {
                selectedCategoryId = loaded.first?.id
            }
        }
        .onChange(of: store.emojiPreferences) { _ in
            Task {
                let loaded = await store.loadEmojiCatalog(query: searchQuery)
                categories = loaded
            }
        }
    }
}

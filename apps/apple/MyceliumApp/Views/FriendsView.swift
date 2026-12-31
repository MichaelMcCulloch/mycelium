// SPDX-License-Identifier: AGPL-3.0-or-later
// FriendsView — Friends, Introductions, & Following Directory with In-Tab Profile View & Quick DM

import SwiftUI

private struct IntroduceSheetTarget: Identifiable {
    let id = UUID()
    let initialFriendId: String?
}

public struct FriendsView: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.colorScheme) private var colorScheme

    let onOpenAddFriend: () -> Void
    var onOpenSettings: () -> Void = {}, onToggleSearch: () -> Void = {}, isSearchActive: Bool = false

    @State private var searchText = ""
    @State private var trustMenuState = NegativeTrustMenuState()
    @State private var introduceTarget: IntroduceSheetTarget?
    @State private var busyIntroIds: Set<String> = []
    @State private var busyFriendInviteIds: Set<String> = []
    @State private var busyGroupInductionIds: Set<String> = []
    @State private var showCreateGroupSheet = false
    @State private var selectedGroupId: String?

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var trimmedFilter: String { searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
    private var filteredGroups: [MyceliumGroupSummary] {
        guard !trimmedFilter.isEmpty else { return store.groups }
        return store.groups.filter {
            $0.title.lowercased().contains(trimmedFilter)
                || $0.description.lowercased().contains(trimmedFilter)
        }
    }

    private var filteredFriendInvites: [PendingFriendInviteItem] {
        guard !trimmedFilter.isEmpty else { return store.pendingFriendInvites }
        return store.pendingFriendInvites.filter {
            $0.resolvedName.lowercased().contains(trimmedFilter)
                || $0.handle.lowercased().contains(trimmedFilter)
        }
    }

    private var filteredGroupInductions: [PendingGroupInductionItem] {
        guard !trimmedFilter.isEmpty else { return store.pendingGroupInductions }
        return store.pendingGroupInductions.filter {
            $0.groupTitle.lowercased().contains(trimmedFilter)
                || $0.resolvedInductorName.lowercased().contains(trimmedFilter)
                || $0.resolvedCandidateName.lowercased().contains(trimmedFilter)
                || $0.note.lowercased().contains(trimmedFilter)
        }
    }

    private var allFriends: [MyceliumFriend] {
        store.friends.filter { $0.isFriend && !$0.isBlocked }.sorted {
            if $0.isOnline != $1.isOnline { return $0.isOnline && !$1.isOnline }
            return $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending
        }
    }

    private var allFollowing: [MyceliumFriend] {
        store.friends.filter { !$0.isFriend && $0.isFollowing && !$0.isBlocked }
            .sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
    }

    private var sortedIntroductions: [MyceliumFriendIntroduction] {
        store.introductions.sorted { lhs, rhs in
            let lRank = lhs.isPending ? (lhs.isIntroducer ? 1 : 0) : 2
            let rRank = rhs.isPending ? (rhs.isIntroducer ? 1 : 0) : 2
            if lRank != rRank { return lRank < rRank }
            return lhs.createdAtMs > rhs.createdAtMs
        }
    }

    private func matching(_ list: [MyceliumFriend]) -> [MyceliumFriend] {
        guard !trimmedFilter.isEmpty else { return list }
        return list.filter {
            $0.displayName.lowercased().contains(trimmedFilter)
                || $0.handle.lowercased().contains(trimmedFilter)
                || $0.bio.lowercased().contains(trimmedFilter)
        }
    }

    private func matchingIntroductions(_ list: [MyceliumFriendIntroduction]) -> [MyceliumFriendIntroduction] {
        guard !trimmedFilter.isEmpty else { return list }
        return list.filter {
            $0.otherDisplayName.lowercased().contains(trimmedFilter)
                || $0.otherHandle.lowercased().contains(trimmedFilter)
                || $0.introducerDisplayName.lowercased().contains(trimmedFilter)
                || $0.introducerHandle.lowercased().contains(trimmedFilter)
                || $0.note.lowercased().contains(trimmedFilter)
        }
    }

    public var body: some View {
        directoryBody
    }

    private var directoryBody: some View {
        let filteredFriends = matching(allFriends)
        let filteredFollowing = matching(allFollowing)
        let filteredIntros = matchingIntroductions(sortedIntroductions)
        let selectedSubcategory = store.friendsSubcategory

        return VStack(spacing: 0) {
            MyceliumTopAppBar(
                palette: palette,
                title: store.friendsSection == .friends ? "Friends" : "Groups",
                isSearchActive: isSearchActive,
                onToggleSearch: onToggleSearch,
                onOpenAddFriend: onOpenAddFriend,
                onOpenSettings: onOpenSettings
            )
            VStack(spacing: 10) {
                HStack(spacing: 8) {
                    Picker("Directory", selection: $store.friendsSection) {
                        ForEach(MyceliumFriendsTopSection.allCases) { sec in
                            let label = (sec == .groups && store.pendingInboundGroupInductionCount > 0)
                                ? "Groups (\(store.pendingInboundGroupInductionCount))"
                                : sec.rawValue
                            Text(label).tag(sec)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 210)

                    Spacer(minLength: 4)
                    if store.friendsSection == .friends {
                        Button { introduceTarget = IntroduceSheetTarget(initialFriendId: nil) } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "person.2.wave.2").font(.system(size: 13, weight: .semibold))
                                Text("Introduce").font(.system(size: 13, weight: .semibold)).lineLimit(1)
                            }
                            .foregroundStyle(palette.inkPrimary)
                            .padding(.horizontal, 11).frame(minHeight: 34)
                            .background(Capsule().stroke(palette.hairline, lineWidth: 1))
                        }.buttonStyle(.plain)
                        Button(action: onOpenAddFriend) {
                            HStack(spacing: 4) {
                                Image(systemName: "plus").font(.system(size: 12.5, weight: .bold))
                                Text("Add Friend").font(.system(size: 13, weight: .semibold)).lineLimit(1)
                            }
                            .foregroundStyle(Color.white).padding(.horizontal, 12).frame(minHeight: 34)
                            .background(Capsule().fill(palette.brandPrimary))
                        }.buttonStyle(.plain)
                    } else {
                        Button { showCreateGroupSheet = true } label: {
                            HStack(spacing: 4) {
                                Image(systemName: "plus").font(.system(size: 12.5, weight: .bold))
                                Text("New Group").font(.system(size: 13, weight: .semibold)).lineLimit(1)
                            }
                            .foregroundStyle(Color.white).padding(.horizontal, 13).frame(minHeight: 34)
                            .background(Capsule().fill(palette.brandPrimary))
                        }.buttonStyle(.plain)
                    }
                }
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass").font(.system(size: 14)).foregroundStyle(palette.inkSecondary)
                    TextField(store.friendsSection == .friends ? "Search friends..." : "Search groups...", text: $searchText)
                        .textFieldStyle(.plain).font(.system(size: 15)).foregroundStyle(palette.inkPrimary)
                    if !searchText.isEmpty {
                        Button { searchText = "" } label: {
                            Image(systemName: "xmark.circle.fill").font(.system(size: 15)).foregroundStyle(palette.inkTertiary)
                        }.buttonStyle(.plain).accessibilityLabel("Clear search")
                    }
                }
                .padding(.horizontal, 14).frame(height: 38)
                .background(Capsule().fill(palette.subtle))
                .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
            }
            .padding(.horizontal, 16).padding(.top, 12).padding(.bottom, 6).background(palette.canvas)

            if store.friendsSection == .friends {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(MyceliumFriendsSubcategory.allCases) { sub in
                            let isSelected = (sub == selectedSubcategory)
                            Button { store.friendsSubcategory = sub } label: {
                                VStack(spacing: 8) {
                                    HStack(spacing: 5) {
                                        Text(sub.rawValue)
                                            .font(.system(size: 13.5, weight: isSelected ? .bold : .medium))
                                            .foregroundStyle(isSelected ? palette.inkPrimary : palette.inkSecondary)
                                            .lineLimit(1)
                                            .fixedSize(horizontal: true, vertical: false)
                                        let pendingPeopleCount = store.pendingIntroductionCount + store.pendingInboundFriendInviteCount
                                        if sub == .introductions && pendingPeopleCount > 0 {
                                            Text("\(pendingPeopleCount)")
                                                .font(.system(size: 11, weight: .bold))
                                                .foregroundStyle(Color.white)
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 1.5)
                                                .background(Capsule().fill(palette.brandPrimary))
                                        }
                                    }
                                    Capsule().fill(isSelected ? palette.brandPrimary : Color.clear).frame(height: 3)
                                }
                                .padding(.horizontal, 10).padding(.top, 6)
                            }.buttonStyle(.plain)
                        }
                    }.padding(.horizontal, 12)
                }.background(palette.canvas)
            }
            Rectangle().fill(palette.hairline).frame(height: 1)

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 12) {
                    if store.friendsSection == .groups {
                        if !filteredGroupInductions.isEmpty {
                            sectionHeader("Group Invites", count: filteredGroupInductions.count)
                            ForEach(filteredGroupInductions) { groupInductionCard($0) }
                        }
                        if store.groups.isEmpty {
                            if filteredGroupInductions.isEmpty {
                                emptyGroupsCard
                            } else {
                                emptyGroupsCard.padding(.top, 4)
                            }
                        } else if filteredGroups.isEmpty {
                            noGroupMatchCard
                        } else {
                            sectionHeader("Groups", count: filteredGroups.count)
                                .padding(.top, filteredGroupInductions.isEmpty ? 0 : 6)
                            ForEach(filteredGroups) { groupRow($0) }
                        }
                    } else {
                        switch selectedSubcategory {
                        case .all:
                            if !filteredFriendInvites.isEmpty {
                                sectionHeader("Friend Requests", count: filteredFriendInvites.count)
                                ForEach(filteredFriendInvites) { friendInviteCard($0) }
                            }
                            if !filteredIntros.isEmpty {
                                sectionHeader("Introductions", count: filteredIntros.count)
                                    .padding(.top, filteredFriendInvites.isEmpty ? 0 : 6)
                                ForEach(filteredIntros) { introductionCard($0) }
                            }
                            if allFriends.isEmpty && filteredFriendInvites.isEmpty && filteredIntros.isEmpty && filteredFollowing.isEmpty {
                                emptyFriendsCard
                            } else if !trimmedFilter.isEmpty && filteredFriends.isEmpty && filteredFollowing.isEmpty && filteredIntros.isEmpty && filteredFriendInvites.isEmpty {
                                noSearchMatchCard
                            } else {
                                if allFriends.isEmpty {
                                    emptyFriendsCard.padding(.top, (filteredIntros.isEmpty && filteredFriendInvites.isEmpty) ? 0 : 4)
                                } else if !filteredFriends.isEmpty {
                                    sectionHeader("Friends", count: filteredFriends.count)
                                        .padding(.top, (filteredIntros.isEmpty && filteredFriendInvites.isEmpty) ? 0 : 6)
                                    ForEach(filteredFriends) { friendRow($0) }
                                }
                                if !filteredFollowing.isEmpty {
                                    sectionHeader("Following", count: filteredFollowing.count)
                                        .padding(.top, (allFriends.isEmpty && filteredIntros.isEmpty && filteredFriendInvites.isEmpty) ? 4 : 8)
                                    ForEach(filteredFollowing) { followingRow($0) }
                                }
                            }
                        case .friends:
                            if !filteredFriendInvites.isEmpty {
                                sectionHeader("Friend Requests", count: filteredFriendInvites.count)
                                ForEach(filteredFriendInvites) { friendInviteCard($0) }
                            }
                            if allFriends.isEmpty {
                                emptyFriendsCard.padding(.top, filteredFriendInvites.isEmpty ? 0 : 4)
                            } else if filteredFriends.isEmpty {
                                noSearchMatchCard
                            } else {
                                sectionHeader("Friends", count: filteredFriends.count)
                                    .padding(.top, filteredFriendInvites.isEmpty ? 0 : 6)
                                ForEach(filteredFriends) { friendRow($0) }
                            }
                        case .introductions:
                            if !filteredFriendInvites.isEmpty {
                                sectionHeader("Friend Requests", count: filteredFriendInvites.count)
                                ForEach(filteredFriendInvites) { friendInviteCard($0) }
                            }
                            if sortedIntroductions.isEmpty && filteredFriendInvites.isEmpty {
                                emptyIntroductionsCard
                            } else if filteredIntros.isEmpty && filteredFriendInvites.isEmpty {
                                noSearchMatchCard
                            } else if !filteredIntros.isEmpty {
                                sectionHeader("Introductions", count: filteredIntros.count)
                                    .padding(.top, filteredFriendInvites.isEmpty ? 0 : 6)
                                ForEach(filteredIntros) { introductionCard($0) }
                            }
                        case .following:
                            if allFollowing.isEmpty {
                                Text("You aren't following anyone outside your friends yet.")
                                    .font(.system(size: 14)).foregroundStyle(palette.inkSecondary)
                                    .padding(16).frame(maxWidth: .infinity, alignment: .leading)
                                    .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                            } else if filteredFollowing.isEmpty {
                                noSearchMatchCard
                            } else {
                                sectionHeader("Following", count: filteredFollowing.count)
                                ForEach(filteredFollowing) { followingRow($0) }
                            }
                        }
                    }
                }.padding(.horizontal, 16).padding(.vertical, 14)
            }
        }
        .background(palette.canvas)
        .onChange(of: store.modalDismissEpoch) { _ in
            introduceTarget = nil
            trustMenuState.clearAll()
            showCreateGroupSheet = false
            selectedGroupId = nil
        }
        .sheet(isPresented: $showCreateGroupSheet) {
            CreateGroupSheet()
                .environmentObject(store)
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
        }
        .sheet(isPresented: Binding(
            get: { selectedGroupId != nil },
            set: { if !$0 { selectedGroupId = nil } }
        )) {
            if let gid = selectedGroupId {
                GroupDetailSheet(groupId: gid, onDismiss: { selectedGroupId = nil })
                    .environmentObject(store)
                    .presentationDetents([.large])
                    .presentationDragIndicator(.visible)
            }
        }
        .sheet(item: $introduceTarget) { target in
            IntroduceFriendsSheet(initialFriendId: target.initialFriendId)
                .environmentObject(store)
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
        }
        .modifier(NegativeTrustSheetsModifier(state: $trustMenuState))
    }

    private var noSearchMatchCard: some View {
        Text("No friends match \"\(searchText.trimmingCharacters(in: .whitespacesAndNewlines))\".")
            .font(.system(size: 14)).foregroundStyle(palette.inkSecondary).padding(16).frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }

    private var noGroupMatchCard: some View {
        Text("No groups match \"\(searchText.trimmingCharacters(in: .whitespacesAndNewlines))\".")
            .font(.system(size: 14)).foregroundStyle(palette.inkSecondary).padding(16).frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }

    private func groupRow(_ group: MyceliumGroupSummary) -> some View {
        Button { selectedGroupId = group.id } label: {
            HStack(spacing: 12) {
                Circle().fill(palette.brandTint).frame(width: 46, height: 46)
                    .overlay(Image(systemName: "person.3.fill").font(.system(size: 18)).foregroundStyle(palette.brandPrimary))
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(group.title)
                            .font(.system(size: 15.5, weight: .semibold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                        badgePill(group.displayMyRoleLabel)
                    }
                    Text("\(group.memberCount) \(group.memberCount == 1 ? "member" : "members") · \(group.joinPolicy.displayLabel)")
                        .font(.system(size: 12.5)).foregroundStyle(palette.inkSecondary).lineLimit(1)
                    if !group.description.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        Text(group.description)
                            .font(.system(size: 13)).foregroundStyle(palette.inkTertiary).lineLimit(1)
                    }
                }
                Spacer(minLength: 4)
                Image(systemName: "chevron.right").font(.system(size: 13, weight: .semibold)).foregroundStyle(palette.inkTertiary)
            }
            .padding(.horizontal, 14).padding(.vertical, 12)
            .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
            .contentShape(Rectangle())
        }.buttonStyle(.plain)
    }

    private var emptyGroupsCard: some View {
        VStack(spacing: 12) {
            Circle().fill(palette.brandTint).frame(width: 54, height: 54)
                .overlay(Image(systemName: "person.3.fill").font(.system(size: 22)).foregroundStyle(palette.brandPrimary))
            Text("No groups yet").font(.system(size: 17, weight: .semibold)).foregroundStyle(palette.inkPrimary)
            Text("Create a private group for friends, clubs, or neighborhoods, or accept a group invitation from a friend.")
                .font(.system(size: 14)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center)
            Button { showCreateGroupSheet = true } label: {
                Label("New Group", systemImage: "plus").font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white)
                    .padding(.horizontal, 16).frame(minHeight: 40).background(Capsule().fill(palette.brandPrimary))
            }.buttonStyle(.plain)
        }
        .padding(.horizontal, 24).padding(.vertical, 28).frame(maxWidth: .infinity)
        .background(RoundedRectangle(cornerRadius: 22).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 22).stroke(palette.hairline, lineWidth: 1))
    }

    private func friendInviteCard(_ invite: PendingFriendInviteItem) -> some View {
        let isBusy = busyFriendInviteIds.contains(invite.id)
        let timeLabel = invite.createdAtMs > 0 ? formatLocalChatTime(displayTimestampMs: invite.createdAtMs, fallback: "") : ""
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                MyceliumAvatarView(
                    name: invite.resolvedName,
                    dataUrl: invite.avatarDataUrl,
                    colorHex: invite.avatarColorHex,
                    rootId: invite.rootId,
                    size: 44,
                    palette: palette
                )
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(invite.resolvedName)
                            .font(.system(size: 15.5, weight: .semibold))
                            .foregroundStyle(palette.inkPrimary)
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        if !timeLabel.isEmpty {
                            Text(timeLabel)
                                .font(.system(size: 12))
                                .foregroundStyle(palette.inkTertiary)
                        }
                    }
                    if !invite.handle.isEmpty {
                        MyceliumHandleText(handle: invite.handle, shortTag: invite.shortTag)
                            .font(.system(size: 12.5))
                    }
                    Text(invite.isInbound ? "Sent you a friend request" : "Friend request sent · Waiting for response")
                        .font(.system(size: 13))
                        .foregroundStyle(palette.inkSecondary)
                }
            }
            HStack(spacing: 8) {
                if invite.isInbound {
                    Button {
                        busyFriendInviteIds.insert(invite.id)
                        Task {
                            _ = await store.acceptFriendInvite(rootId: invite.rootId)
                            busyFriendInviteIds.remove(invite.id)
                        }
                    } label: {
                        Text(isBusy ? "Accepting..." : "Accept")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(Color.white)
                            .frame(maxWidth: .infinity, minHeight: 38)
                            .background(Capsule().fill(palette.brandPrimary))
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy)

                    Button {
                        busyFriendInviteIds.insert(invite.id)
                        Task {
                            _ = await store.declineFriendInvite(rootId: invite.rootId)
                            busyFriendInviteIds.remove(invite.id)
                        }
                    } label: {
                        Text("Decline")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(palette.inkPrimary)
                            .frame(maxWidth: .infinity, minHeight: 38)
                            .background(Capsule().stroke(palette.hairline, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy)
                } else {
                    Button {
                        busyFriendInviteIds.insert(invite.id)
                        Task {
                            _ = await store.declineFriendInvite(rootId: invite.rootId)
                            busyFriendInviteIds.remove(invite.id)
                        }
                    } label: {
                        Text(isBusy ? "Cancelling..." : "Cancel")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(palette.inkPrimary)
                            .frame(maxWidth: .infinity, minHeight: 38)
                            .background(Capsule().stroke(palette.hairline, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy)
                }
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }

    private func groupInductionCard(_ induction: PendingGroupInductionItem) -> some View {
        let isBusy = busyGroupInductionIds.contains(induction.id)
        let noteText = induction.note.trimmingCharacters(in: .whitespacesAndNewlines)
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                Circle().fill(palette.brandTint).frame(width: 44, height: 44)
                    .overlay(Image(systemName: "person.3.fill").font(.system(size: 17)).foregroundStyle(palette.brandPrimary))
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(induction.groupTitle.isEmpty ? "Group Invitation" : induction.groupTitle)
                            .font(.system(size: 15.5, weight: .semibold))
                            .foregroundStyle(palette.inkPrimary)
                            .lineLimit(1)
                        if !induction.role.isEmpty {
                            badgePill(MyceliumGroupSummary.displayRoleLabel(induction.role))
                        }
                    }
                    Text(
                        induction.isInbound
                            ? "\(induction.resolvedInductorName) invited you to join"
                            : "Waiting for \(induction.resolvedCandidateName) to accept"
                    )
                    .font(.system(size: 13))
                    .foregroundStyle(palette.inkSecondary)
                    if !noteText.isEmpty {
                        Text("\"\(noteText)\"")
                            .font(.system(size: 13))
                            .foregroundStyle(palette.inkPrimary)
                            .padding(.top, 2)
                    }
                }
                Spacer(minLength: 0)
            }
            if induction.isInbound {
                HStack(spacing: 8) {
                    Button {
                        busyGroupInductionIds.insert(induction.id)
                        Task {
                            _ = await store.acceptGroupInduction(inductionId: induction.inductionId)
                            busyGroupInductionIds.remove(induction.id)
                        }
                    } label: {
                        Text(isBusy ? "Joining..." : "Accept")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(Color.white)
                            .frame(maxWidth: .infinity, minHeight: 38)
                            .background(Capsule().fill(palette.brandPrimary))
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy)

                    Button {
                        busyGroupInductionIds.insert(induction.id)
                        Task {
                            _ = await store.declineGroupInduction(inductionId: induction.inductionId)
                            busyGroupInductionIds.remove(induction.id)
                        }
                    } label: {
                        Text("Decline")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(palette.inkPrimary)
                            .frame(maxWidth: .infinity, minHeight: 38)
                            .background(Capsule().stroke(palette.hairline, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy)
                }
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }

    private func sectionHeader(_ title: String, count: Int) -> some View {
        HStack(spacing: 6) {
            Text(title).font(.system(size: 14, weight: .bold)).foregroundStyle(palette.inkSecondary)
            Text("\(count)").font(.system(size: 12.5, weight: .semibold)).foregroundStyle(palette.inkTertiary)
        }.padding(.horizontal, 2)
    }

    private func introductionCard(_ intro: MyceliumFriendIntroduction) -> some View {
        let isBusy = busyIntroIds.contains(intro.id)
        let noteText = intro.note.trimmingCharacters(in: .whitespacesAndNewlines)
        let timeLabel = intro.createdAtMs > 0 ? formatLocalChatTime(displayTimestampMs: intro.createdAtMs, fallback: "") : ""
        let targetFriend = store.friends.first(where: {
            (!intro.otherPeerId.isEmpty && $0.id == intro.otherPeerId)
                || (!intro.otherRootId.isEmpty && $0.rootId == intro.otherRootId)
                || (!intro.otherHandle.isEmpty && $0.handle == intro.otherHandle)
        }) ?? MyceliumFriend(
            id: intro.otherPeerId.isEmpty ? intro.otherRootId : intro.otherPeerId,
            handle: intro.otherHandle,
            shortTag: intro.otherShortTag,
            displayName: intro.otherDisplayName,
            avatarDataUrl: intro.otherAvatarDataUrl,
            avatarColorHex: intro.otherAvatarColorHex ?? intro.avatarColorHex,
            isOnline: false,
            isFollowing: false,
            isFriend: false,
            rootId: intro.otherRootId,
            introducedByHandle: intro.isIntroducer ? nil : intro.introducerHandle,
            introducedByDisplayName: intro.isIntroducer ? nil : intro.introducerDisplayName
        )

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                Button {
                    store.openAuthorProfile(
                        peerId: intro.otherPeerId,
                        handle: intro.otherHandle,
                        shortTag: intro.otherShortTag,
                        displayName: intro.otherDisplayName,
                        avatarDataUrl: intro.otherAvatarDataUrl,
                        avatarColorHex: intro.otherAvatarColorHex ?? intro.avatarColorHex,
                        rootId: intro.otherRootId,
                        introducedByHandle: intro.isIntroducer ? nil : intro.introducerHandle,
                        introducedByDisplayName: intro.isIntroducer ? nil : intro.introducerDisplayName
                    )
                } label: {
                    MyceliumAvatarView(name: intro.otherDisplayName, dataUrl: intro.otherAvatarDataUrl, colorHex: intro.otherAvatarColorHex ?? intro.avatarColorHex, rootId: intro.otherRootId, size: 46, palette: palette)
                }.buttonStyle(.plain)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Button {
                            store.openAuthorProfile(
                                peerId: intro.otherPeerId,
                                handle: intro.otherHandle,
                                shortTag: intro.otherShortTag,
                                displayName: intro.otherDisplayName,
                                avatarDataUrl: intro.otherAvatarDataUrl,
                                avatarColorHex: intro.otherAvatarColorHex ?? intro.avatarColorHex,
                                rootId: intro.otherRootId,
                                introducedByHandle: intro.isIntroducer ? nil : intro.introducerHandle,
                                introducedByDisplayName: intro.isIntroducer ? nil : intro.introducerDisplayName
                            )
                        } label: {
                            Text(intro.otherDisplayName)
                                .font(.system(size: 15.5, weight: .semibold))
                                .foregroundStyle(palette.inkPrimary)
                                .lineLimit(1)
                        }.buttonStyle(.plain)
                        introStatusPill(for: intro)
                        Spacer(minLength: 4)
                        if !timeLabel.isEmpty {
                            Text(timeLabel)
                                .font(.system(size: 12))
                                .foregroundStyle(palette.inkTertiary)
                        }
                    }
                    if !intro.otherHandle.isEmpty {
                        Button {
                            store.openAuthorProfile(
                                peerId: intro.otherPeerId,
                                handle: intro.otherHandle,
                                shortTag: intro.otherShortTag,
                                displayName: intro.otherDisplayName,
                                avatarDataUrl: intro.otherAvatarDataUrl,
                                avatarColorHex: intro.otherAvatarColorHex ?? intro.avatarColorHex,
                                rootId: intro.otherRootId,
                                introducedByHandle: intro.isIntroducer ? nil : intro.introducerHandle,
                                introducedByDisplayName: intro.isIntroducer ? nil : intro.introducerDisplayName
                            )
                        } label: {
                            MyceliumHandleText(handle: intro.otherHandle, shortTag: intro.otherShortTag)
                                .font(.system(size: 13))
                        }.buttonStyle(.plain)
                    }
                    if intro.isIntroducer {
                        Text("You introduced them")
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundStyle(palette.inkSecondary)
                            .lineLimit(2)
                    } else {
                        Button {
                            store.openAuthorProfile(
                                peerId: "",
                                handle: intro.introducerHandle,
                                shortTag: intro.introducerShortTag,
                                displayName: intro.introducerDisplayName,
                                rootId: intro.introducerRootId
                            )
                        } label: {
                            Text("Introduced by \(intro.introducerDisplayName)")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(palette.brandPrimary)
                                .lineLimit(2)
                        }.buttonStyle(.plain)
                    }
                }
            }

            if !noteText.isEmpty {
                Text("\"\(noteText)\"")
                    .font(.system(size: 13.5))
                    .foregroundStyle(palette.inkPrimary)
                    .padding(.horizontal, 12).padding(.vertical, 8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 12).fill(palette.canvas))
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
            }

            if intro.canAccept || intro.canReject {
                HStack(spacing: 8) {
                    if intro.canAccept {
                        Button {
                            guard !isBusy else { return }
                            busyIntroIds.insert(intro.id)
                            Task {
                                _ = await store.acceptIntroduction(introId: intro.id)
                                busyIntroIds.remove(intro.id)
                            }
                        } label: {
                            Label("Add Friend", systemImage: "person.badge.plus")
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundStyle(Color.white)
                                .frame(maxWidth: .infinity, minHeight: 36)
                                .background(Capsule().fill(palette.brandPrimary))
                        }.buttonStyle(.plain).disabled(isBusy)
                    }
                    if intro.canReject {
                        Button {
                            guard !isBusy else { return }
                            busyIntroIds.insert(intro.id)
                            Task {
                                _ = await store.rejectIntroduction(introId: intro.id)
                                busyIntroIds.remove(intro.id)
                            }
                        } label: {
                            Text("Dismiss")
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundStyle(palette.inkSecondary)
                                .frame(maxWidth: .infinity, minHeight: 36)
                                .background(Capsule().stroke(palette.hairline, lineWidth: 1))
                        }.buttonStyle(.plain).disabled(isBusy)
                    }
                }
            }

            HStack(spacing: 8) {
                Button {
                    store.openAuthorProfile(
                        peerId: intro.otherPeerId,
                        handle: intro.otherHandle,
                        shortTag: intro.otherShortTag,
                        displayName: intro.otherDisplayName,
                        avatarDataUrl: intro.otherAvatarDataUrl,
                        avatarColorHex: intro.otherAvatarColorHex ?? intro.avatarColorHex,
                        rootId: intro.otherRootId,
                        introducedByHandle: intro.isIntroducer ? nil : intro.introducerHandle,
                        introducedByDisplayName: intro.isIntroducer ? nil : intro.introducerDisplayName
                    )
                } label: {
                    Label("Profile", systemImage: "person.crop.circle")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(palette.inkPrimary)
                        .frame(maxWidth: .infinity, minHeight: 34)
                        .background(Capsule().fill(palette.canvas))
                        .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
                }.buttonStyle(.plain)

                Button {
                    store.openDirectMessage(with: targetFriend)
                } label: {
                    Label("Message", systemImage: "bubble.left.and.bubble.right")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(palette.brandPrimary)
                        .frame(maxWidth: .infinity, minHeight: 34)
                        .background(Capsule().fill(palette.brandTint))
                }.buttonStyle(.plain)
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }

    @ViewBuilder
    private func introStatusPill(for intro: MyceliumFriendIntroduction) -> some View {
        switch intro.status {
        case "accepted":
            Text("Connected")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(palette.repostEmerald)
                .padding(.horizontal, 7).padding(.vertical, 2)
                .background(Capsule().fill(palette.repostEmerald.opacity(0.14)))
        case "rejected":
            badgePill("Dismissed")
        default:
            Text(intro.isIntroducer ? "Sent" : "Pending")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(palette.brandPrimary)
                .padding(.horizontal, 7).padding(.vertical, 2)
                .background(Capsule().fill(palette.brandTint))
        }
    }

    private func friendRow(_ friend: MyceliumFriend) -> some View {
        let isMuted = store.isMuted(rootId: friend.rootId, peerId: friend.id, handle: friend.handle)
        let bioSnippet = friend.bio.trimmingCharacters(in: .whitespacesAndNewlines)
        return HStack(spacing: 12) {
            Button { store.openAuthorProfile(peerId: friend.id, handle: friend.handle, shortTag: friend.shortTag, displayName: friend.displayName, avatarDataUrl: friend.avatarDataUrl, avatarColorHex: friend.avatarColorHex, rootId: friend.rootId) } label: {
                HStack(spacing: 12) {
                    MyceliumAvatarView(name: friend.displayName, dataUrl: friend.avatarDataUrl, colorHex: friend.avatarColorHex, rootId: friend.rootId, size: 46, showOnlineDot: friend.isOnline, palette: palette)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(friend.displayName).font(.system(size: 15.5, weight: .semibold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                            if !friend.isFollowing { badgePill("Unfollowed") }
                            if isMuted { badgePill("Muted") }
                        }
                        MyceliumHandleText(handle: friend.handle, shortTag: friend.shortTag).font(.system(size: 13))
                        if !bioSnippet.isEmpty { Text(bioSnippet).font(.system(size: 13)).foregroundStyle(palette.inkSecondary).lineLimit(1) }
                    }
                    Spacer(minLength: 4)
                }.contentShape(Rectangle())
            }.buttonStyle(.plain)

            Button { store.openDirectMessage(with: friend) } label: {
                Image(systemName: "bubble.left.and.bubble.right").font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(palette.brandPrimary).frame(width: 38, height: 38).background(Circle().fill(palette.brandTint))
            }.buttonStyle(.plain).accessibilityLabel("Message \(friend.displayName)")

            Menu {
                if allFriends.count >= 2 {
                    Button {
                        introduceTarget = IntroduceSheetTarget(initialFriendId: friend.id)
                    } label: {
                        Label("Introduce to a friend", systemImage: "person.2.wave.2")
                    }
                    Divider()
                }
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
                Image(systemName: "ellipsis").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkSecondary).frame(width: 36, height: 38).contentShape(Rectangle())
            }.accessibilityLabel("More options for \(friend.displayName)")
        }
        .padding(.horizontal, 14).padding(.vertical, 12)
        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }

    private func badgePill(_ text: String) -> some View {
        Text(text).font(.system(size: 11, weight: .semibold)).foregroundStyle(palette.inkTertiary).padding(.horizontal, 6).padding(.vertical, 2).background(Capsule().fill(palette.canvas))
    }

    private func followingRow(_ author: MyceliumFriend) -> some View {
        let isMuted = store.isMuted(rootId: author.rootId, peerId: author.id, handle: author.handle)
        let bioSnippet = author.bio.trimmingCharacters(in: .whitespacesAndNewlines)
        return HStack(spacing: 12) {
            Button { store.openAuthorProfile(peerId: author.id, handle: author.handle, shortTag: author.shortTag, displayName: author.displayName, avatarDataUrl: author.avatarDataUrl, avatarColorHex: author.avatarColorHex, rootId: author.rootId) } label: {
                HStack(spacing: 12) {
                    MyceliumAvatarView(name: author.displayName, dataUrl: author.avatarDataUrl, colorHex: author.avatarColorHex, rootId: author.rootId, size: 42, palette: palette)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(author.displayName).font(.system(size: 15.5, weight: .semibold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                            if isMuted { badgePill("Muted") }
                        }
                        MyceliumHandleText(handle: author.handle, shortTag: author.shortTag).font(.system(size: 13))
                        if !bioSnippet.isEmpty { Text(bioSnippet).font(.system(size: 13)).foregroundStyle(palette.inkSecondary).lineLimit(1) }
                    }
                    Spacer(minLength: 4)
                }.contentShape(Rectangle())
            }.buttonStyle(.plain)
            Button { Task { await store.unfollowPublicAuthor(author) } } label: {
                Text("Following").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                    .padding(.horizontal, 14).frame(height: 34).background(Capsule().stroke(palette.hairline, lineWidth: 1))
            }.buttonStyle(.plain)
            Menu {
                FiveRungMenuItems(
                    peerId: author.id,
                    rootId: author.rootId,
                    handle: author.handle,
                    displayName: author.displayName,
                    reportTarget: .forAccount(
                        rootId: author.rootId,
                        peerId: author.id,
                        handle: author.handle,
                        displayName: author.displayName
                    ),
                    menuState: $trustMenuState
                )
            } label: {
                Image(systemName: "ellipsis").font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkSecondary).frame(width: 34, height: 36).contentShape(Rectangle())
            }.accessibilityLabel("More options for \(author.displayName)")
        }
        .padding(.horizontal, 14).padding(.vertical, 12)
        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }

    private var emptyFriendsCard: some View {
        VStack(spacing: 12) {
            Circle().fill(palette.brandTint).frame(width: 54, height: 54).overlay(Image(systemName: "person.2.fill").font(.system(size: 22)).foregroundStyle(palette.brandPrimary))
            Text("No friends yet").font(.system(size: 17, weight: .semibold)).foregroundStyle(palette.inkPrimary)
            Text("Connect in person with a QR code, sound, or invite link.").font(.system(size: 14)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center)
            Button(action: onOpenAddFriend) {
                Label("Add Friend", systemImage: "plus").font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white)
                    .padding(.horizontal, 18).frame(minHeight: 40).background(Capsule().fill(palette.brandPrimary))
            }.buttonStyle(.plain)
        }.padding(.horizontal, 24).padding(.vertical, 28).frame(maxWidth: .infinity)
            .background(RoundedRectangle(cornerRadius: 22).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 22).stroke(palette.hairline, lineWidth: 1))
    }

    private var emptyIntroductionsCard: some View {
        VStack(spacing: 12) {
            Circle().fill(palette.brandTint).frame(width: 54, height: 54)
                .overlay(Image(systemName: "person.2.wave.2.fill").font(.system(size: 22)).foregroundStyle(palette.brandPrimary))
            Text("No introductions yet").font(.system(size: 17, weight: .semibold)).foregroundStyle(palette.inkPrimary)
            Text("When friends introduce you to someone new, or you introduce two friends, they'll appear here.")
                .font(.system(size: 14)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center)
            if allFriends.count >= 2 {
                Button { introduceTarget = IntroduceSheetTarget(initialFriendId: nil) } label: {
                    Label("Introduce Two Friends", systemImage: "person.2.wave.2")
                        .font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white)
                        .padding(.horizontal, 18).frame(minHeight: 40)
                        .background(Capsule().fill(palette.brandPrimary))
                }.buttonStyle(.plain)
            }
        }.padding(.horizontal, 24).padding(.vertical, 28).frame(maxWidth: .infinity)
            .background(RoundedRectangle(cornerRadius: 22).fill(palette.subtle))
            .overlay(RoundedRectangle(cornerRadius: 22).stroke(palette.hairline, lineWidth: 1))
    }
}

public struct IntroduceFriendsSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    var initialFriendId: String? = nil

    @State private var friendAId: String
    @State private var friendBId: String = ""
    @State private var note = ""
    @State private var isSubmitting = false

    public init(initialFriendId: String? = nil) {
        self.initialFriendId = initialFriendId
        _friendAId = State(initialValue: initialFriendId ?? "")
    }

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var eligibleFriends: [MyceliumFriend] {
        store.friends.filter(\.isFriend).sorted {
            $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending
        }
    }
    private var selectedFriendA: MyceliumFriend? { eligibleFriends.first(where: { $0.id == friendAId }) }
    private var selectedFriendB: MyceliumFriend? { eligibleFriends.first(where: { $0.id == friendBId }) }
    private var canSubmit: Bool {
        !friendAId.isEmpty && !friendBId.isEmpty && friendAId != friendBId && !isSubmitting
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Help two friends connect directly. They'll each see your note and can choose to add each other.")
                        .font(.system(size: 14))
                        .foregroundStyle(palette.inkSecondary)

                    if eligibleFriends.count < 2 {
                        VStack(spacing: 10) {
                            Image(systemName: "person.2").font(.system(size: 28)).foregroundStyle(palette.brandPrimary)
                            Text("Add at least two friends first")
                                .font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                            Text("Once you're connected with two friends, you can introduce them here.")
                                .font(.system(size: 13.5)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center)
                        }
                        .padding(20)
                        .frame(maxWidth: .infinity)
                        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                    } else {
                        friendPickerSection(title: "First Friend", selected: selectedFriendA, excludingId: nil) { chosen in
                            friendAId = chosen.id
                            if friendBId == chosen.id { friendBId = "" }
                        }

                        friendPickerSection(title: "Second Friend", selected: selectedFriendB, excludingId: friendAId) { chosen in
                            friendBId = chosen.id
                        }

                        VStack(alignment: .leading, spacing: 6) {
                            Text("Note (optional)")
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundStyle(palette.inkSecondary)
                            TextField("How do they know each other?", text: $note, axis: .vertical)
                                .lineLimit(2...5)
                                .textFieldStyle(.plain)
                                .padding(12)
                                .background(RoundedRectangle(cornerRadius: 14).fill(palette.subtle))
                                .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1))
                                .foregroundStyle(palette.inkPrimary)
                        }

                        Button {
                            submitIntroduction()
                        } label: {
                            Text(isSubmitting ? "Sending..." : "Send Introduction")
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(Color.white)
                                .frame(maxWidth: .infinity, minHeight: 44)
                                .background(Capsule().fill(canSubmit ? palette.brandPrimary : palette.inkTertiary))
                        }
                        .buttonStyle(.plain)
                        .disabled(!canSubmit)
                        .padding(.top, 4)
                    }
                }.padding(20)
            }
            .background(palette.elevated)
            .navigationTitle("Introduce Friends")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Send") { submitIntroduction() }
                        .disabled(!canSubmit)
                }
            }
        }
    }

    private func friendPickerSection(
        title: String,
        selected: MyceliumFriend?,
        excludingId: String?,
        onSelect: @escaping (MyceliumFriend) -> Void
    ) -> some View {
        let candidates = eligibleFriends.filter { excludingId == nil || $0.id != excludingId }
        return VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(palette.inkSecondary)
            Menu {
                ForEach(candidates) { friend in
                    Button {
                        onSelect(friend)
                    } label: {
                        Text("\(friend.displayName) (\(friend.handle)\(friend.shortTag.isEmpty ? "" : "#\(friend.shortTag)"))")
                    }
                }
            } label: {
                HStack(spacing: 12) {
                    if let selected {
                        MyceliumAvatarView(name: selected.displayName, dataUrl: selected.avatarDataUrl, colorHex: selected.avatarColorHex, rootId: selected.rootId, size: 36, palette: palette)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(selected.displayName)
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(palette.inkPrimary)
                                .lineLimit(1)
                            MyceliumHandleText(handle: selected.handle, shortTag: selected.shortTag)
                                .font(.system(size: 12.5))
                        }
                    } else {
                        Circle().fill(palette.brandTint).frame(width: 36, height: 36)
                            .overlay(Image(systemName: "person.fill").font(.system(size: 15)).foregroundStyle(palette.brandPrimary))
                        Text("Choose a friend")
                            .font(.system(size: 15, weight: .medium))
                            .foregroundStyle(palette.inkSecondary)
                    }
                    Spacer()
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(palette.inkTertiary)
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
                .background(RoundedRectangle(cornerRadius: 14).fill(palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1))
            }
            .buttonStyle(.plain)
        }
    }

    private func submitIntroduction() {
        guard canSubmit else { return }
        isSubmitting = true
        let a = friendAId, b = friendBId, text = note
        Task {
            let ok = await store.introduceFriends(friendAId: a, friendBId: b, note: text)
            isSubmitting = false
            if ok { dismiss() }
        }
    }
}

// MARK: - Groups Sheets (`CreateGroupSheet`, `GroupDetailSheet`, `GroupInductFriendSheet`)

private struct CreateGroupSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    @State private var title = ""
    @State private var description = ""
    @State private var joinPolicy = "steward_invite_only"
    @State private var maxDelegationDepth = 2
    @State private var chatEnabled = true
    @State private var selectedMemberRoots: Set<String> = []
    @State private var isSubmitting = false

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var friendList: [MyceliumFriend] {
        store.friends.filter(\.isFriend).sorted {
            $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending
        }
    }
    private var canSubmit: Bool {
        !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !isSubmitting
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Group Details") {
                    TextField("Group name", text: $title)
                    TextField("Description (optional)", text: $description, axis: .vertical)
                        .lineLimit(2...5)
                }
                Section("Membership") {
                    Picker("Who can invite", selection: $joinPolicy) {
                        Text("Admin invite only").tag("steward_invite_only")
                        Text("Members can invite").tag("member_vouched")
                        Text("Nearby open").tag("local_proximity_open")
                    }
                    if joinPolicy == "member_vouched" {
                        Stepper("Invite depth: \(maxDelegationDepth)", value: $maxDelegationDepth, in: 1...4)
                    }
                    Toggle("Enable group chat", isOn: $chatEnabled)
                        .tint(palette.brandPrimary)
                }
                if !friendList.isEmpty {
                    Section("Add Friends (Optional)") {
                        ForEach(friendList) { friend in
                            let key = friend.rootId.isEmpty ? friend.id : friend.rootId
                            let selected = selectedMemberRoots.contains(key)
                            Button {
                                if selected { selectedMemberRoots.remove(key) }
                                else { selectedMemberRoots.insert(key) }
                            } label: {
                                HStack(spacing: 10) {
                                    MyceliumAvatarView(name: friend.displayName, dataUrl: friend.avatarDataUrl, colorHex: friend.avatarColorHex, rootId: friend.rootId, size: 32, showOnlineDot: friend.isOnline, palette: palette)
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(friend.displayName).font(.system(size: 14.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                        MyceliumHandleText(handle: friend.handle, shortTag: friend.shortTag).font(.system(size: 12.5))
                                    }
                                    Spacer()
                                    Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                                        .font(.system(size: 20))
                                        .foregroundStyle(selected ? palette.brandPrimary : palette.inkTertiary)
                                }
                            }.buttonStyle(.plain)
                        }
                    }
                }
            }
            .navigationTitle("New Group")
            .background(palette.elevated)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button(isSubmitting ? "Creating..." : "Create") {
                        isSubmitting = true
                        let t = title, d = description, jp = joinPolicy, depth = maxDelegationDepth, ce = chatEnabled
                        let roots = Array(selectedMemberRoots)
                        Task {
                            let created = await store.groupCreate(
                                title: t, description: d, joinPolicy: jp,
                                maxDelegationDepth: depth, chatEnabled: ce, memberRoots: roots
                            )
                            isSubmitting = false
                            if created != nil { dismiss() }
                        }
                    }.disabled(!canSubmit)
                }
            }
        }
    }
}

private struct GroupDetailSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    let groupId: String
    let onDismiss: () -> Void

    @State private var showComposeGroupPost = false
    @State private var showCreateGroupEvent = false
    @State private var showInductSheet = false
    @State private var showLeaveConfirm = false
    @State private var pendingRemoveMember: MyceliumGroupMember?
    @State private var pendingRemoveEvictBranch = false

    @State private var repostMenuPost: MyceliumFeedPost?
    @State private var quoteTargetPost: MyceliumFeedPost?
    @State private var shareSheetPost: MyceliumFeedPost?

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var group: MyceliumGroupSummary? { store.groups.first(where: { $0.id == groupId }) }
    private var groupPosts: [MyceliumFeedPost] {
        store.visiblePosts.filter { $0.groupId == groupId }
    }
    private var myRootLower: String {
        (store.localRootId.isEmpty ? store.profile.rootId : store.localRootId).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    var body: some View {
        NavigationStack {
            Group {
                if let grp = group {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 18) {
                            groupHeaderCard(grp)
                            groupActionsRow(grp)
                            groupFeedSection(grp)
                            groupMembersSection(grp)
                            leaveGroupSection(grp)
                        }
                        .padding(16)
                    }
                    .background(palette.canvas)
                    .navigationTitle(grp.title)
                } else {
                    VStack(spacing: 12) {
                        Text("Group unavailable").font(.system(size: 17, weight: .bold)).foregroundStyle(palette.inkPrimary)
                        Button("Close", action: onDismiss).buttonStyle(.borderedProminent)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(palette.canvas)
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Done", action: onDismiss) }
            }
            .sheet(isPresented: $showComposeGroupPost) {
                NewPostComposerSheet(initialGroupId: groupId)
                    .environmentObject(store)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showCreateGroupEvent) {
                CreateEventSheet(initialGroupId: groupId)
                    .environmentObject(store)
                    .presentationDetents([.large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showInductSheet) {
                if let grp = group {
                    GroupInductFriendSheet(group: grp)
                        .environmentObject(store)
                        .presentationDetents([.medium, .large])
                        .presentationDragIndicator(.visible)
                }
            }
            .modifier(PostInteractionSheetsModifier(repostMenuPost: $repostMenuPost, quoteTargetPost: $quoteTargetPost, shareSheetPost: $shareSheetPost))
            .alert(
                pendingRemoveEvictBranch
                    ? "Remove \(pendingRemoveMember?.displayName ?? "member") & invited guests?"
                    : "Remove \(pendingRemoveMember?.displayName ?? "member")?",
                isPresented: Binding(
                    get: { pendingRemoveMember != nil },
                    set: { if !$0 { pendingRemoveMember = nil } }
                ),
                presenting: pendingRemoveMember
            ) { member in
                Button("Cancel", role: .cancel) { pendingRemoveMember = nil }
                Button("Remove", role: .destructive) {
                    let rootId = member.rootId
                    let evict = pendingRemoveEvictBranch
                    pendingRemoveMember = nil
                    Task { _ = await store.groupMemberRemove(groupId: groupId, memberRootId: rootId, evictSubtree: evict) }
                }
            } message: { _ in
                Text(pendingRemoveEvictBranch
                     ? "This removes them and anyone they invited into this group."
                     : "They will no longer have access to this group.")
            }
            .alert("Leave \(group?.title ?? "group")?", isPresented: $showLeaveConfirm) {
                Button("Cancel", role: .cancel) {}
                Button("Leave", role: .destructive) {
                    Task {
                        if await store.groupLeave(groupId: groupId) {
                            onDismiss()
                        }
                    }
                }
            } message: {
                Text("You'll need a new invite to rejoin this group.")
            }
        }
    }

    private func groupHeaderCard(_ grp: MyceliumGroupSummary) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                Circle().fill(palette.brandTint).frame(width: 48, height: 48)
                    .overlay(Image(systemName: "person.3.fill").font(.system(size: 20)).foregroundStyle(palette.brandPrimary))
                VStack(alignment: .leading, spacing: 3) {
                    Text(grp.title).font(.system(size: 18, weight: .bold)).foregroundStyle(palette.inkPrimary)
                    Text("\(grp.memberCount) \(grp.memberCount == 1 ? "member" : "members") · \(grp.joinPolicy.displayLabel) · \(grp.displayMyRoleLabel)")
                        .font(.system(size: 13)).foregroundStyle(palette.inkSecondary)
                }
                Spacer()
            }
            if !grp.description.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Text(grp.description).font(.system(size: 14)).foregroundStyle(palette.inkPrimary)
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }

    private func groupActionsRow(_ grp: MyceliumGroupSummary) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                if grp.chatEnabled {
                    Button {
                        openGroupChat(grp)
                    } label: {
                        Label("Group Chat", systemImage: "bubble.left.and.bubble.right.fill")
                            .font(.system(size: 13.5, weight: .semibold)).foregroundStyle(Color.white)
                            .padding(.horizontal, 14).frame(minHeight: 38).background(Capsule().fill(palette.brandPrimary))
                    }.buttonStyle(.plain)
                }
                Button { showComposeGroupPost = true } label: {
                    Label("New Post", systemImage: "square.and.pencil")
                        .font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                        .padding(.horizontal, 14).frame(minHeight: 38).background(Capsule().fill(palette.brandTint))
                }.buttonStyle(.plain)
                Button { showCreateGroupEvent = true } label: {
                    Label("Create Group Event", systemImage: "calendar.badge.plus")
                        .font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                        .padding(.horizontal, 14).frame(minHeight: 38).background(Capsule().stroke(palette.hairline, lineWidth: 1))
                }.buttonStyle(.plain)
                if grp.canInviteOrVouch {
                    Button { showInductSheet = true } label: {
                        Label("Invite Friend", systemImage: "person.badge.plus")
                            .font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                            .padding(.horizontal, 14).frame(minHeight: 38).background(Capsule().stroke(palette.hairline, lineWidth: 1))
                    }.buttonStyle(.plain)
                }
            }
        }
    }

    private func groupFeedSection(_ grp: MyceliumGroupSummary) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Group Feed").font(.system(size: 15, weight: .bold)).foregroundStyle(palette.inkPrimary)
            if groupPosts.isEmpty {
                Text("No group posts yet. Share the first update with \(grp.title).")
                    .font(.system(size: 13.5)).foregroundStyle(palette.inkSecondary)
                    .padding(14).frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 14).fill(palette.subtle))
            } else {
                VStack(spacing: 0) {
                    ForEach(groupPosts) { post in
                        PostCardView(
                            post: post, palette: palette, reduceMotion: reduceMotion,
                            onOpenThread: { onDismiss(); store.openPostThread(post) },
                            onOpenQuotedPost: { onDismiss(); store.openPostThreadById($0) },
                            onOpenAuthorProfile: {
                                onDismiss()
                                store.openAuthorProfile(peerId: post.peerId, handle: post.handle, shortTag: post.shortTag, displayName: post.resolvedAuthorName, avatarDataUrl: post.avatarDataUrl, rootId: post.rootId)
                            },
                            onOpenMedia: { store.lightboxMediaUrl = $0 },
                            onToggleLike: { store.toggleLike(postId: post.id) },
                            onOpenRepost: { repostMenuPost = post },
                            onOpenShare: { shareSheetPost = post },
                            onMuteAuthor: { store.toggleMute(handle: post.handle, rootId: post.rootId, peerId: post.peerId) }
                        )
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: 14))
                .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1))
            }
        }
    }

    private func groupMembersSection(_ grp: MyceliumGroupSummary) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Members (\(grp.members.count))").font(.system(size: 15, weight: .bold)).foregroundStyle(palette.inkPrimary)
            VStack(spacing: 8) {
                ForEach(grp.members) { member in
                    let isSelf = !myRootLower.isEmpty && member.rootId.lowercased() == myRootLower
                    HStack(spacing: 10) {
                        MyceliumAvatarView(name: member.displayName, rootId: member.rootId, size: 36, palette: palette)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(member.displayName).font(.system(size: 14.5, weight: .semibold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                                Text(member.displayRoleLabel)
                                    .font(.system(size: 11, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                                    .padding(.horizontal, 6).padding(.vertical, 2)
                                    .background(Capsule().fill(palette.brandTint))
                            }
                            if !member.handle.isEmpty {
                                MyceliumHandleText(handle: member.handle).font(.system(size: 12.5))
                            }
                        }
                        Spacer()
                        if grp.isStewardOrFounder && !member.isFounder && !isSelf {
                            Menu {
                                let nextRole = member.role.lowercased() == "steward" ? "member" : "steward"
                                Button {
                                    Task { _ = await store.groupRoleUpdate(groupId: grp.id, memberRootId: member.rootId, role: nextRole) }
                                } label: {
                                    Label(nextRole == "steward" ? "Make Admin" : "Set as Member", systemImage: "person.badge.key")
                                }
                                Divider()
                                Button(role: .destructive) {
                                    pendingRemoveEvictBranch = false
                                    pendingRemoveMember = member
                                } label: { Label("Remove Member", systemImage: "person.badge.minus") }
                                Button(role: .destructive) {
                                    pendingRemoveEvictBranch = true
                                    pendingRemoveMember = member
                                } label: { Label("Remove & invited guests", systemImage: "person.2.slash") }
                            } label: {
                                Image(systemName: "ellipsis").foregroundStyle(palette.inkSecondary).frame(width: 32, height: 32)
                            }
                        }
                    }
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 14).fill(palette.subtle))
                    .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1))
                }
            }
        }
    }

    private func leaveGroupSection(_ grp: MyceliumGroupSummary) -> some View {
        Button(role: .destructive) { showLeaveConfirm = true } label: {
            Text("Leave Group")
                .font(.system(size: 14.5, weight: .semibold)).foregroundStyle(palette.likeRose)
                .frame(maxWidth: .infinity, minHeight: 42)
                .background(RoundedRectangle(cornerRadius: 14).stroke(palette.likeRose.opacity(0.35), lineWidth: 1))
        }.buttonStyle(.plain)
    }

    private func openGroupChat(_ grp: MyceliumGroupSummary) {
        let chId = grp.channelId
            ?? store.conversations.first(where: { $0.groupId == grp.id })?.id
            ?? "draft:grp:\(grp.id)"
        if store.conversation(for: chId) == nil {
            let participants = grp.members.map { m in
                MyceliumConversationParticipant(
                    peerId: m.rootId,
                    rootId: m.rootId,
                    handle: m.handle,
                    displayName: m.displayName,
                    isMe: !myRootLower.isEmpty && m.rootId.lowercased() == myRootLower
                )
            }
            store.draftConversation = MyceliumConversation(
                id: chId,
                kind: "group",
                channelKind: "group",
                title: grp.title,
                groupId: grp.id,
                participantHandles: participants.map(\.handle),
                participantPeerIds: participants.map(\.peerId),
                participants: participants
            )
        }
        onDismiss()
        store.openConversation(channelId: chId)
    }
}

private struct GroupInductFriendSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    let group: MyceliumGroupSummary
    @State private var selectedRole = "member"
    @State private var note = ""
    @State private var busyRootId: String?

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var eligibleFriends: [MyceliumFriend] {
        let memberRoots = Set(group.members.map { $0.rootId.lowercased() })
        return store.friends.filter { f in
            guard f.isFriend else { return false }
            let key = (f.rootId.isEmpty ? f.id : f.rootId).lowercased()
            return !memberRoots.contains(key)
        }.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
    }

    var body: some View {
        NavigationStack {
            Group {
                if eligibleFriends.isEmpty {
                    VStack(spacing: 10) {
                        Text("All your friends are already in \(group.title).")
                            .font(.system(size: 15, weight: .medium)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center)
                    }.padding(24)
                } else {
                    List {
                        Section("Invitation Options") {
                            if group.isStewardOrFounder {
                                Picker("Role", selection: $selectedRole) {
                                    Text("Member").tag("member")
                                    Text("Admin").tag("steward")
                                }
                            }
                            TextField("Optional welcome note...", text: $note)
                        }
                        Section("Friends") {
                            ForEach(eligibleFriends) { friend in
                                let rootKey = friend.rootId.isEmpty ? friend.id : friend.rootId
                                HStack(spacing: 12) {
                                    MyceliumAvatarView(name: friend.displayName, dataUrl: friend.avatarDataUrl, colorHex: friend.avatarColorHex, rootId: friend.rootId, size: 38, palette: palette)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(friend.displayName).font(.system(size: 15, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                        MyceliumHandleText(handle: friend.handle, shortTag: friend.shortTag).font(.system(size: 12.5))
                                    }
                                    Spacer()
                                    Button(busyRootId == rootKey ? "Sending..." : "Invite") {
                                        busyRootId = rootKey
                                        let role = selectedRole
                                        let inviteNote = note
                                        Task {
                                            let ok = await store.inductGroupMember(
                                                groupId: group.id,
                                                memberRootId: rootKey,
                                                role: role,
                                                note: inviteNote
                                            )
                                            busyRootId = nil
                                            if ok { dismiss() }
                                        }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .disabled(busyRootId != nil)
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Invite Friend")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } } }
        }
    }
}
